# phantom-backends

Published on crates.io as `phantom-protect-backends`. Part of [Phantom](https://github.com/notzenco/phantom), a code protector for security research and education.

Binary emitters that produce protected executables from Phantom IR.

## Approach

The backend uses **patch-based emission** — it starts from the original binary bytes (`module.raw_binary`) and patches in modifications. This preserves the original linker layout, section alignment, and metadata.

Encoding and patching shared by every format live in `common.rs`; `backend_for(format)` picks the emitter.

## PE Emission

`PeBackend` patches functions and data in place, marks sections holding encrypted data writable, appends injected code as a `.phantom` section placed right after the last section (Windows requires contiguous sections), redirects `AddressOfEntryPoint`, strips any Authenticode signature, and recomputes the image checksum.

## ELF Emission Pipeline

1. **Patch existing functions** — Re-encode modified instructions, NOP-pad if smaller, error if larger
2. **Patch data sections** — Write modified data (e.g., encrypted strings) back to file offsets
3. **Make segments writable** — Add PF_W to segments containing encrypted data (for runtime decryption)
4. **Append new functions** — Add new code (decryptor thunks) as a new PT_LOAD segment
5. **Apply raw fixups** — Patch backend-owned immediates in injected raw-code functions after final addresses are assigned
6. **Redirect entry point** — If `__phantom_init` exists, set it as the ELF entry point

The new PT_LOAD header goes in zero-filled space right after the program header table when that space is mapped and clear of every section, segment and the section header table (PT_PHDR is grown to match); otherwise it overwrites a PT_NOTE header, which is not needed for execution. The program header table is never relocated. Header fields read from the input are bounds-checked, so a malformed image produces an error rather than a panic.

Injected code fixups allow the same pass-generated raw machine code to work for both ET_EXEC and ET_DYN/PIE binaries. ET_EXEC can use direct absolute targets where valid, while ET_DYN/PIE computes runtime addresses from load bias plus link-time virtual offsets.

## Usage

```rust
use phantom_backends::backend_for;

let backend = backend_for(module.format).expect("no emitter for this format");
let protected_bytes = backend.emit(&module)?;
std::fs::write("protected", &protected_bytes)?;
```
