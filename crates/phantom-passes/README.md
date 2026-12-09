# phantom-passes

Published on crates.io as `phantom-protect-passes`. Part of [Phantom](https://github.com/notzenco/phantom), a code protector for security research and education.

Transform passes for the Phantom code protector.

## Available Passes

| Pass | Description |
|------|-------------|
| `string_encryption` | XOR-encrypts string literals with runtime decryptor thunks |

## String Encryption

Encrypts all detected string literals in data sections using XOR with random keys. Generates position-independent x86-64 decryptor thunks that run at program startup via entry-point redirection.

**Not cryptographically secure** — uses XOR for obfuscation, not encryption. Sufficient to defeat `strings` and basic static analysis.

### How it works

1. Collect DataRefs marked as strings, from instructions and from `Module::data_refs` (pointer tables in data)
2. XOR-encrypt string bytes in-place in data sections
3. Generate per-string decryptor thunks (self-contained x86-64 machine code)
4. Attach backend-patchable raw fixups to injected code so final addresses can be resolved after layout
5. Generate `__phantom_init` function that calls all thunks then jumps to original entry
6. Backend redirects entry point to `__phantom_init`

The injected code path now supports both ET_EXEC and ET_DYN/PIE outputs. PIE binaries recover runtime addresses from load bias rather than assuming fixed absolute addresses.

The pass refuses to run on a module it has already processed (one that contains `__phantom_init`): each run's initializer only removes its own layer of encryption. Zero-length string references are skipped, and a module with nothing to encrypt is left unchanged.

### Deterministic output

Pass `with_seed(u64)` for reproducible builds:

```rust
use phantom_passes::StringEncryptionPass;
let pass = StringEncryptionPass::with_seed(42);
```

## Pass Registry

```rust
use phantom_passes::{available_passes, get_pass, get_seeded_pass};

let pass = get_pass("string_encryption").unwrap();
let seeded = get_seeded_pass("string_encryption", Some(42)).unwrap();
let names = available_passes(); // ["string_encryption"]
```
