//! Architecture-level x86/x86-64 lifting shared by every binary-format frontend.

use std::collections::{BTreeSet, HashMap};
use std::ops::Range;

use iced_x86::{Mnemonic, OpKind, Register};
use tracing::{debug, trace};

use phantom_core::ir::{
    block::{BasicBlock, BlockId, CallTarget, Terminator},
    function::Function,
    instruction::{Instruction, InstructionMeta, Opcode},
    module::{DataSection, Module},
    types::{DataRef, ImmValue, MemOperand, Operand, OperandSize, PhysReg, VReg},
};
use phantom_disasm::iced::DecodedInsn;
use phantom_disasm::IcedDisassembler;

use crate::FrontendError;

/// Where lifted code may reference data.
#[derive(Clone, Copy)]
pub(crate) struct DataScan<'a> {
    pub sections: &'a [DataSection],
    /// Position-dependent code also loads data addresses as immediates
    /// (`mov edi, 0x402008`). In relocatable code such a value is just a number.
    pub absolute_immediates: bool,
}

/// Lift a single function from decoded bytes.
pub(crate) fn lift_function(
    name: &str,
    func_addr: u64,
    func_size: u64,
    code_bytes: &[u8],
    disasm: &IcedDisassembler,
    scan: DataScan,
) -> Result<Function, FrontendError> {
    let decoded = disasm.decode_all(code_bytes, func_addr)?;

    if decoded.is_empty() {
        return Err(FrontendError::Lift(format!(
            "no instructions decoded for function {name}"
        )));
    }

    trace!(
        name,
        insn_count = decoded.len(),
        "decoded instructions for function"
    );

    let mut func = Function::new(name.to_string(), func_addr, func_size);
    let func_end = func_addr.saturating_add(func_size);

    // First pass: find block boundaries (leaders).
    let leaders = find_leaders(&decoded, func_addr, func_end);

    // Second pass: build basic blocks.
    let (blocks, addr_to_block) = build_blocks(&decoded, &leaders, &mut func, scan)?;

    func.blocks = blocks;

    // Third pass: assign terminators.
    assign_terminators(&mut func, &decoded, &addr_to_block, func_end);

    trace!(name, blocks = func.blocks.len(), "built basic blocks");

    Ok(func)
}

/// Find all "leader" addresses (basic block start points) within a function.
fn find_leaders(decoded: &[DecodedInsn], func_addr: u64, func_end: u64) -> Vec<u64> {
    let mut leaders = BTreeSet::new();
    leaders.insert(func_addr);

    for (i, insn) in decoded.iter().enumerate() {
        let mnemonic = insn.mnemonic;
        let next_addr = insn.address.wrapping_add(insn.bytes.len() as u64);

        if is_branch_mnemonic(mnemonic) || mnemonic == Mnemonic::Jmp {
            // The fall-through address is a leader (if within function bounds).
            if next_addr < func_end {
                leaders.insert(next_addr);
            }

            // The branch target is a leader (if within function bounds).
            if let Some(target) = branch_target(&insn.instruction) {
                if target >= func_addr && target < func_end {
                    leaders.insert(target);
                }
            }
        } else if mnemonic == Mnemonic::Call {
            // Instruction after a call is a leader.
            if next_addr < func_end && i + 1 < decoded.len() {
                leaders.insert(next_addr);
            }
        }
    }

    leaders.into_iter().collect()
}

/// Build basic blocks from decoded instructions using the computed leaders.
/// Returns the list of blocks and a map from address to BlockId.
fn build_blocks(
    decoded: &[DecodedInsn],
    leaders: &[u64],
    func: &mut Function,
    scan: DataScan,
) -> Result<(Vec<BasicBlock>, HashMap<u64, BlockId>), FrontendError> {
    let mut blocks = Vec::new();
    let mut addr_to_block: HashMap<u64, BlockId> = HashMap::new();
    let mut reg_cache: HashMap<u32, VReg> = HashMap::new();

    let mut insn_idx = 0;

    for (block_id_counter, (leader_idx, &leader_addr)) in (0_u32..).zip(leaders.iter().enumerate())
    {
        let block_id = BlockId(block_id_counter);
        addr_to_block.insert(leader_addr, block_id);

        // Determine the end of this block: next leader or end of instructions.
        let next_leader = leaders.get(leader_idx + 1).copied();

        let mut instructions = Vec::new();
        let mut block_end_addr = leader_addr;

        while insn_idx < decoded.len() {
            let di = &decoded[insn_idx];

            // If this instruction's address is at or past the next leader, stop.
            if let Some(nl) = next_leader {
                if di.address >= nl {
                    break;
                }
            }

            let phir_insn = translate_instruction(di, func, &mut reg_cache, scan);
            block_end_addr = di.address.wrapping_add(di.bytes.len() as u64);
            instructions.push(phir_insn);
            insn_idx += 1;
        }

        blocks.push(BasicBlock {
            id: block_id,
            start_addr: leader_addr,
            end_addr: block_end_addr,
            instructions,
            terminator: Terminator::Unreachable, // placeholder, set in third pass
        });
    }

    Ok((blocks, addr_to_block))
}

/// Assign terminators to each basic block based on the last instruction.
fn assign_terminators(
    func: &mut Function,
    decoded: &[DecodedInsn],
    addr_to_block: &HashMap<u64, BlockId>,
    func_end: u64,
) {
    // Build a map from address to DecodedInsn for quick lookup.
    let insn_map: HashMap<u64, &DecodedInsn> = decoded.iter().map(|d| (d.address, d)).collect();

    for block in &mut func.blocks {
        let block_id = block.id;
        let block_end = block.end_addr;

        // Find the last instruction in this block.
        let last_insn_addr = match block.instructions.last() {
            Some(insn) => insn.address,
            None => {
                // Empty block — leave as unreachable.
                continue;
            }
        };

        let di = match insn_map.get(&last_insn_addr) {
            Some(di) => di,
            None => continue,
        };

        let mnemonic = di.mnemonic;
        let next_block = addr_to_block.get(&block_end).copied();

        let terminator = if mnemonic == Mnemonic::Ret {
            Terminator::Return
        } else if mnemonic == Mnemonic::Jmp {
            // Unconditional jump.
            if let Some(target) = branch_target(&di.instruction) {
                match addr_to_block.get(&target) {
                    Some(&target_block) => Terminator::Jump(target_block),
                    None => {
                        // Jump target outside function — treat as indirect/external.
                        Terminator::Unreachable
                    }
                }
            } else {
                // Indirect jump (register or memory).
                Terminator::IndirectJump
            }
        } else if is_branch_mnemonic(mnemonic) {
            // Conditional branch.
            let opcode = mnemonic_to_opcode(mnemonic);
            if let Some(target) = branch_target(&di.instruction) {
                let true_target = addr_to_block.get(&target).copied().unwrap_or(block_id);
                let false_target = next_block.unwrap_or(block_id);
                Terminator::Branch {
                    opcode,
                    true_target,
                    false_target,
                }
            } else {
                // Conditional branch with unknown target — shouldn't happen normally.
                Terminator::Unreachable
            }
        } else if mnemonic == Mnemonic::Call {
            let call_target = if let Some(target) = branch_target(&di.instruction) {
                CallTarget::Direct(target)
            } else {
                // Indirect call — use 0 as placeholder.
                CallTarget::Direct(0)
            };
            Terminator::Call {
                target: call_target,
                return_block: next_block,
            }
        } else if block_end < func_end {
            // Normal fallthrough.
            match next_block {
                Some(nb) => Terminator::Fallthrough(nb),
                None => Terminator::Unreachable,
            }
        } else {
            // Last block, no explicit terminator.
            Terminator::Unreachable
        };

        block.terminator = terminator;
    }
}

/// Translate a single decoded instruction into a PhIR instruction.
fn translate_instruction(
    di: &DecodedInsn,
    func: &mut Function,
    reg_cache: &mut HashMap<u32, VReg>,
    scan: DataScan,
) -> Instruction {
    let opcode = mnemonic_to_opcode(di.mnemonic);
    let operand_size = determine_operand_size(&di.instruction);
    let operands = translate_operands(di, func, reg_cache);
    let data_refs = detect_data_refs(&di.instruction, scan);

    Instruction {
        address: di.address,
        original_bytes: di.bytes.clone(),
        opcode,
        operands,
        operand_size,
        data_refs,
        meta: InstructionMeta {
            iced_code: Some(di.code as u16),
            modified: false,
            modified_by: None,
        },
    }
}

/// Translate operands from an iced-x86 instruction to PhIR operands.
fn translate_operands(
    di: &DecodedInsn,
    func: &mut Function,
    reg_cache: &mut HashMap<u32, VReg>,
) -> Vec<Operand> {
    let insn = &di.instruction;
    let mut operands = Vec::new();

    for i in 0..insn.op_count() {
        let op = match insn.op_kind(i) {
            OpKind::Register => {
                let reg = insn.op_register(i);
                let vreg = get_or_alloc_vreg(func, reg as u32, reg_cache);
                Operand::Reg(vreg)
            }
            OpKind::NearBranch16 => Operand::Imm(ImmValue::Imm16(insn.near_branch16())),
            OpKind::NearBranch32 => Operand::Imm(ImmValue::Imm32(insn.near_branch32())),
            OpKind::NearBranch64 => Operand::Imm(ImmValue::Imm64(insn.near_branch64())),
            OpKind::FarBranch16 => Operand::Imm(ImmValue::Imm16(insn.far_branch16())),
            OpKind::FarBranch32 => Operand::Imm(ImmValue::Imm32(insn.far_branch32())),
            OpKind::Immediate8 => Operand::Imm(ImmValue::Imm8(insn.immediate8())),
            OpKind::Immediate8_2nd => Operand::Imm(ImmValue::Imm8(insn.immediate8_2nd())),
            OpKind::Immediate16 => Operand::Imm(ImmValue::Imm16(insn.immediate16())),
            OpKind::Immediate32 => Operand::Imm(ImmValue::Imm32(insn.immediate32())),
            OpKind::Immediate64 => Operand::Imm(ImmValue::Imm64(insn.immediate64())),
            OpKind::Immediate8to16 => Operand::Imm(ImmValue::Imm16(insn.immediate8to16() as u16)),
            OpKind::Immediate8to32 => Operand::Imm(ImmValue::Imm32(insn.immediate8to32() as u32)),
            OpKind::Immediate8to64 => Operand::Imm(ImmValue::Imm64(insn.immediate8to64() as u64)),
            OpKind::Immediate32to64 => Operand::Imm(ImmValue::Imm64(insn.immediate32to64() as u64)),
            OpKind::Memory => {
                if insn.is_ip_rel_memory_operand() {
                    let target = insn.ip_rel_memory_address();
                    Operand::RipRelative(target)
                } else {
                    let base = {
                        let reg = insn.memory_base();
                        if reg != Register::None {
                            Some(get_or_alloc_vreg(func, reg as u32, reg_cache))
                        } else {
                            None
                        }
                    };
                    let index = {
                        let reg = insn.memory_index();
                        if reg != Register::None {
                            Some(get_or_alloc_vreg(func, reg as u32, reg_cache))
                        } else {
                            None
                        }
                    };
                    let segment = {
                        let reg = insn.segment_prefix();
                        if reg != Register::None {
                            Some(get_or_alloc_vreg(func, reg as u32, reg_cache))
                        } else {
                            None
                        }
                    };
                    Operand::Mem(MemOperand {
                        base,
                        index,
                        scale: insn.memory_index_scale() as u8,
                        displacement: insn.memory_displacement64() as i64,
                        segment,
                    })
                }
            }
            _ => {
                // For any unhandled operand kinds, encode as Imm(0).
                Operand::Imm(ImmValue::Imm64(0))
            }
        };
        operands.push(op);
    }

    operands
}

/// Detect data references from RIP-relative memory operands and, when `scan`
/// allows it, string addresses loaded as immediates.
fn detect_data_refs(insn: &iced_x86::Instruction, scan: DataScan) -> Vec<DataRef> {
    let mut data_refs = Vec::new();
    if insn.is_ip_rel_memory_operand() {
        data_refs.extend(data_ref_at(insn.ip_rel_memory_address(), scan.sections));
    }
    if scan.absolute_immediates {
        for i in 0..insn.op_count() {
            let value = match insn.op_kind(i) {
                OpKind::Immediate32 => u64::from(insn.immediate32()),
                OpKind::Immediate32to64 => insn.immediate32to64() as u64,
                OpKind::Immediate64 => insn.immediate64(),
                _ => continue,
            };
            // Unlike a RIP-relative operand, an immediate is only a guess at an
            // address, so keep it only when it lands on printable text.
            data_refs.extend(data_ref_at(value, scan.sections).filter(|d| d.is_string));
        }
    }
    data_refs
}

/// Describe the data at `target`: up to and including the next NUL (at most 256
/// bytes), flagged as a string when it is printable text.
pub(crate) fn data_ref_at(target: u64, data_sections: &[DataSection]) -> Option<DataRef> {
    let section = data_sections
        .iter()
        .find(|s| target >= s.vaddr && target - s.vaddr < s.data.len() as u64)?;
    let slice = &section.data[(target - section.vaddr) as usize..];
    let size = slice
        .iter()
        .position(|&b| b == 0)
        .map(|p| p + 1)
        .unwrap_or(slice.len().min(256));
    let data = slice[..size].to_vec();
    Some(DataRef {
        vaddr: target,
        size,
        is_string: is_printable_string(&data),
        data,
    })
}

/// String candidates for a set of pointer targets found in data, deduplicated.
pub(crate) fn string_refs_for_pointers(
    targets: impl IntoIterator<Item = u64>,
    data_sections: &[DataSection],
) -> Vec<DataRef> {
    let unique: BTreeSet<u64> = targets.into_iter().collect();
    unique
        .into_iter()
        .filter_map(|t| data_ref_at(t, data_sections))
        .filter(|d| d.is_string)
        .collect()
}

/// Drop the string flag from every reference overlapping `ranges`: bytes the
/// loader reads, rewrites or write-protects before the entry point cannot be
/// encrypted and decrypted in place.
pub(crate) fn unmark_loader_owned_strings(module: &mut Module, ranges: &[Range<u64>]) {
    let code_refs = module
        .functions
        .iter_mut()
        .flat_map(|f| f.instructions_mut())
        .flat_map(|insn| insn.data_refs.iter_mut());
    for dref in code_refs.chain(module.data_refs.iter_mut()) {
        if !dref.is_string {
            continue;
        }
        let span = dref.vaddr..dref.vaddr.saturating_add(dref.size as u64);
        if ranges
            .iter()
            .any(|r| r.start < span.end && span.start < r.end)
        {
            debug!(
                vaddr = dref.vaddr,
                "string overlaps loader-owned data; leaving it"
            );
            dref.is_string = false;
        }
    }
}

/// Leave plaintext every string referenced directly by a routine that runs
/// before the protected entry point (TLS callbacks, preinit routines, IFUNC
/// resolvers), wherever else it is referenced, and return how many distinct
/// strings that kept. Strings reached only through their callees are not found.
pub(crate) fn unmark_strings_used_before_entry(module: &mut Module, routines: &[u64]) -> usize {
    let spans: BTreeSet<(u64, u64)> = module
        .functions
        .iter()
        .filter(|f| routines.contains(&f.address))
        .flat_map(|f| f.instructions())
        .flat_map(|insn| &insn.data_refs)
        .filter(|d| d.is_string)
        .map(|d| (d.vaddr, d.vaddr.saturating_add(d.size as u64)))
        .collect();
    let ranges: Vec<_> = spans.iter().map(|&(start, end)| start..end).collect();
    unmark_loader_owned_strings(module, &ranges);
    spans.len()
}

/// Check if a byte slice looks like a printable ASCII string (optionally null-terminated).
fn is_printable_string(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }

    // Strip trailing null if present.
    let content = if data.last() == Some(&0) {
        &data[..data.len() - 1]
    } else {
        data
    };

    if content.is_empty() {
        return false;
    }

    content.iter().all(|&b| {
        (0x20..=0x7e).contains(&b) // printable ASCII
            || b == b'\n'
            || b == b'\r'
            || b == b'\t'
    })
}

/// Get or allocate a VReg for a physical register.
fn get_or_alloc_vreg(
    func: &mut Function,
    phys_reg_id: u32,
    reg_cache: &mut HashMap<u32, VReg>,
) -> VReg {
    *reg_cache
        .entry(phys_reg_id)
        .or_insert_with(|| func.alloc_vreg(PhysReg(phys_reg_id)))
}

/// Map an iced-x86 Mnemonic to a PhIR Opcode.
fn mnemonic_to_opcode(mnemonic: Mnemonic) -> Opcode {
    match mnemonic {
        Mnemonic::Mov => Opcode::Mov,
        Mnemonic::Lea => Opcode::Lea,
        Mnemonic::Push => Opcode::Push,
        Mnemonic::Pop => Opcode::Pop,
        Mnemonic::Add => Opcode::Add,
        Mnemonic::Sub => Opcode::Sub,
        Mnemonic::Imul => Opcode::Imul,
        Mnemonic::Xor => Opcode::Xor,
        Mnemonic::And => Opcode::And,
        Mnemonic::Or => Opcode::Or,
        Mnemonic::Not => Opcode::Not,
        Mnemonic::Neg => Opcode::Neg,
        Mnemonic::Shl => Opcode::Shl,
        Mnemonic::Shr => Opcode::Shr,
        Mnemonic::Sar => Opcode::Sar,
        Mnemonic::Cmp => Opcode::Cmp,
        Mnemonic::Test => Opcode::Test,
        Mnemonic::Jmp => Opcode::Jmp,
        Mnemonic::Je => Opcode::Je,
        Mnemonic::Jne => Opcode::Jne,
        Mnemonic::Jg => Opcode::Jg,
        Mnemonic::Jge => Opcode::Jge,
        Mnemonic::Jl => Opcode::Jl,
        Mnemonic::Jle => Opcode::Jle,
        Mnemonic::Ja => Opcode::Ja,
        Mnemonic::Jae => Opcode::Jae,
        Mnemonic::Jb => Opcode::Jb,
        Mnemonic::Jbe => Opcode::Jbe,
        Mnemonic::Js => Opcode::Js,
        Mnemonic::Jns => Opcode::Jns,
        Mnemonic::Call => Opcode::Call,
        Mnemonic::Ret => Opcode::Ret,
        Mnemonic::Nop => Opcode::Nop,
        Mnemonic::Syscall => Opcode::Syscall,
        Mnemonic::Int => Opcode::Int,
        Mnemonic::Cdq => Opcode::Cdq,
        Mnemonic::Cqo => Opcode::Cqo,
        Mnemonic::Movzx => Opcode::Movzx,
        Mnemonic::Movsx => Opcode::Movsx,
        Mnemonic::Cmove => Opcode::Cmove,
        Mnemonic::Cmovne => Opcode::Cmovne,
        Mnemonic::Cmovg => Opcode::Cmovg,
        Mnemonic::Cmovl => Opcode::Cmovl,
        Mnemonic::Sete => Opcode::Sete,
        Mnemonic::Setne => Opcode::Setne,
        Mnemonic::Setg => Opcode::Setg,
        Mnemonic::Setl => Opcode::Setl,
        Mnemonic::Inc => Opcode::Inc,
        Mnemonic::Dec => Opcode::Dec,
        Mnemonic::Div => Opcode::Div,
        Mnemonic::Idiv => Opcode::Idiv,
        Mnemonic::Mul => Opcode::Mul,
        _ => Opcode::Nop, // fallback — will be replaced by RawBytes below
    }
}

/// Determine the operand size from an iced-x86 instruction.
fn determine_operand_size(insn: &iced_x86::Instruction) -> OperandSize {
    // Try to determine size from the first register operand.
    for i in 0..insn.op_count() {
        if insn.op_kind(i) == OpKind::Register {
            let reg = insn.op_register(i);
            return register_size(reg);
        }
    }

    // Fall back to memory size if available.
    let mem_size = insn.memory_size();
    match mem_size.size() {
        1 => OperandSize::Byte,
        2 => OperandSize::Word,
        4 => OperandSize::Dword,
        8 => OperandSize::Qword,
        16 => OperandSize::Xmm,
        32 => OperandSize::Ymm,
        _ => OperandSize::Qword, // default for 64-bit
    }
}

/// Determine the OperandSize from an iced-x86 Register.
fn register_size(reg: Register) -> OperandSize {
    use Register::*;
    match reg {
        AL | BL | CL | DL | AH | BH | CH | DH | SPL | BPL | SIL | DIL | R8L | R9L | R10L | R11L
        | R12L | R13L | R14L | R15L => OperandSize::Byte,
        AX | BX | CX | DX | SP | BP | SI | DI | R8W | R9W | R10W | R11W | R12W | R13W | R14W
        | R15W => OperandSize::Word,
        EAX | EBX | ECX | EDX | ESP | EBP | ESI | EDI | R8D | R9D | R10D | R11D | R12D | R13D
        | R14D | R15D | EIP => OperandSize::Dword,
        RAX | RBX | RCX | RDX | RSP | RBP | RSI | RDI | R8 | R9 | R10 | R11 | R12 | R13 | R14
        | R15 | RIP => OperandSize::Qword,
        XMM0 | XMM1 | XMM2 | XMM3 | XMM4 | XMM5 | XMM6 | XMM7 | XMM8 | XMM9 | XMM10 | XMM11
        | XMM12 | XMM13 | XMM14 | XMM15 => OperandSize::Xmm,
        YMM0 | YMM1 | YMM2 | YMM3 | YMM4 | YMM5 | YMM6 | YMM7 | YMM8 | YMM9 | YMM10 | YMM11
        | YMM12 | YMM13 | YMM14 | YMM15 => OperandSize::Ymm,
        _ => OperandSize::Qword,
    }
}

/// Check if a mnemonic is a conditional branch (not including unconditional Jmp).
fn is_branch_mnemonic(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Je
            | Mnemonic::Jne
            | Mnemonic::Jg
            | Mnemonic::Jge
            | Mnemonic::Jl
            | Mnemonic::Jle
            | Mnemonic::Ja
            | Mnemonic::Jae
            | Mnemonic::Jb
            | Mnemonic::Jbe
            | Mnemonic::Js
            | Mnemonic::Jns
    )
}

/// Extract the branch/jump target address from an instruction, if it's a direct branch.
fn branch_target(insn: &iced_x86::Instruction) -> Option<u64> {
    if insn.op_count() == 0 {
        return None;
    }
    match insn.op_kind(0) {
        OpKind::NearBranch16 => Some(insn.near_branch16() as u64),
        OpKind::NearBranch32 => Some(insn.near_branch32() as u64),
        OpKind::NearBranch64 => Some(insn.near_branch64()),
        OpKind::FarBranch16 => Some(insn.far_branch16() as u64),
        OpKind::FarBranch32 => Some(insn.far_branch32() as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn strings_used_before_entry_are_unmarked_everywhere() {
        use phantom_core::{Architecture, BasicBlock, BinaryFormat, BlockId, Terminator};

        let string = |vaddr| DataRef {
            vaddr,
            size: 4,
            data: b"abc\0".to_vec(),
            is_string: true,
        };
        let function = |addr, refs| {
            let mut f = Function::new(format!("f{addr:x}"), addr, 1);
            f.blocks.push(BasicBlock {
                id: BlockId(0),
                start_addr: addr,
                end_addr: addr + 1,
                instructions: vec![Instruction {
                    address: addr,
                    original_bytes: vec![0x90],
                    opcode: Opcode::Nop,
                    operands: vec![],
                    operand_size: OperandSize::Byte,
                    data_refs: refs,
                    meta: InstructionMeta::default(),
                }],
                terminator: Terminator::Return,
            });
            f
        };
        let mut module = Module::new("m".into(), Architecture::X86_64, BinaryFormat::Pe);
        module
            .functions
            .push(function(0x1000, vec![string(0x5000)]));
        module
            .functions
            .push(function(0x2000, vec![string(0x5000), string(0x6000)]));
        module.data_refs.push(string(0x5000));

        let kept = unmark_strings_used_before_entry(&mut module, &[0x1000]);

        assert_eq!(kept, 1);
        let late = &module.functions[1].blocks[0].instructions[0].data_refs;
        assert!(!late[0].is_string, "shared string must stay plaintext");
        assert!(
            late[1].is_string,
            "string only used after entry stays eligible"
        );
        assert!(!module.data_refs[0].is_string);
    }

    use super::*;
    use phantom_core::ir::module::SectionPermissions;

    fn rodata(vaddr: u64, data: &[u8]) -> DataSection {
        DataSection {
            name: ".rodata".into(),
            vaddr,
            file_offset: 0,
            data: data.to_vec(),
            permissions: SectionPermissions {
                read: true,
                write: false,
                execute: false,
            },
            relocations: vec![],
        }
    }

    fn lift_refs(code: &[u8], scan: DataScan) -> Vec<DataRef> {
        let disasm = IcedDisassembler::new(64);
        let func =
            lift_function("f", 0x401000, code.len() as u64, code, &disasm, scan).expect("lift");
        func.instructions()
            .flat_map(|insn| insn.data_refs.clone())
            .collect()
    }

    #[test]
    fn absolute_immediates_reference_strings_in_position_dependent_code() {
        let sections = [rodata(0x402000, b"\x01\x02\x03\x04\x05\x06\x07\x08hello\0")];
        // mov edi, 0x402008 ; mov rsi, 0x402008 ; mov eax, 0x402001 ; ret
        let code = [
            0xbf, 0x08, 0x20, 0x40, 0x00, //
            0x48, 0xc7, 0xc6, 0x08, 0x20, 0x40, 0x00, //
            0xb8, 0x01, 0x20, 0x40, 0x00, //
            0xc3,
        ];

        let refs = lift_refs(
            &code,
            DataScan {
                sections: &sections,
                absolute_immediates: true,
            },
        );
        let strings: Vec<_> = refs
            .iter()
            .filter(|d| d.is_string)
            .map(|d| d.vaddr)
            .collect();
        assert_eq!(strings, vec![0x402008, 0x402008]);
        assert_eq!(refs.len(), 2, "non-string immediates are not data refs");

        let relocatable = lift_refs(
            &code,
            DataScan {
                sections: &sections,
                absolute_immediates: false,
            },
        );
        assert!(relocatable.is_empty(), "immediates are numbers in PIE code");
    }

    #[test]
    fn test_is_printable_string() {
        assert!(is_printable_string(b"Hello, World!\0"));
        assert!(is_printable_string(b"test\n\0"));
        assert!(is_printable_string(b"abc"));
        assert!(!is_printable_string(&[0x01, 0x02, 0x03]));
        assert!(!is_printable_string(&[]));
        assert!(!is_printable_string(&[0x00])); // just a null
    }

    #[test]
    fn test_mnemonic_to_opcode_known() {
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Mov), Opcode::Mov));
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Lea), Opcode::Lea));
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Ret), Opcode::Ret));
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Call), Opcode::Call));
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Jmp), Opcode::Jmp));
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Je), Opcode::Je));
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Push), Opcode::Push));
        assert!(matches!(mnemonic_to_opcode(Mnemonic::Pop), Opcode::Pop));
    }

    #[test]
    fn test_register_size_mapping() {
        assert_eq!(register_size(Register::AL), OperandSize::Byte);
        assert_eq!(register_size(Register::AX), OperandSize::Word);
        assert_eq!(register_size(Register::EAX), OperandSize::Dword);
        assert_eq!(register_size(Register::RAX), OperandSize::Qword);
        assert_eq!(register_size(Register::XMM0), OperandSize::Xmm);
        assert_eq!(register_size(Register::YMM0), OperandSize::Ymm);
    }

    #[test]
    fn test_is_branch_mnemonic() {
        assert!(is_branch_mnemonic(Mnemonic::Je));
        assert!(is_branch_mnemonic(Mnemonic::Jne));
        assert!(is_branch_mnemonic(Mnemonic::Jg));
        assert!(!is_branch_mnemonic(Mnemonic::Jmp)); // unconditional
        assert!(!is_branch_mnemonic(Mnemonic::Call));
        assert!(!is_branch_mnemonic(Mnemonic::Ret));
        assert!(!is_branch_mnemonic(Mnemonic::Mov));
    }
}
