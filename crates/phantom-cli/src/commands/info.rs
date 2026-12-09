use std::io::Write;
use std::path::Path;

use anyhow::Result;

/// Display binary metadata.
pub fn run(input: &Path) -> Result<()> {
    let mut out = std::io::stdout().lock();
    let (_, module) = super::load(input)?;

    writeln!(out, "Binary: {}", input.display())?;
    writeln!(out, "Architecture: {:?}", module.arch)?;
    writeln!(out, "Format: {:?}", module.format)?;
    writeln!(out, "Entry point: {:#x}", module.metadata.entry_point)?;
    writeln!(out, "PIE: {}", module.metadata.is_pie)?;
    writeln!(
        out,
        "Program headers: {}",
        module.metadata.program_headers.len()
    )?;
    writeln!(
        out,
        "Section headers: {}",
        module.metadata.section_headers.len()
    )?;
    writeln!(out, "Functions: {}", module.functions.len())?;
    writeln!(out, "Data sections: {}", module.data_sections.len())?;

    for ds in &module.data_sections {
        writeln!(
            out,
            "  {} @ {:#x} ({} bytes, r={} w={} x={})",
            ds.name,
            ds.vaddr,
            ds.data.len(),
            ds.permissions.read,
            ds.permissions.write,
            ds.permissions.execute
        )?;
    }

    Ok(())
}
