# Changelog

All notable changes to Phantom are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-09

First release. Phantom is a code protector for security research and
education: it lifts x86-64 executables to an intermediate representation
(PhIR), runs protection passes over it, and emits a working protected binary.
Only protect software you own or are authorized to modify.

### Added

- `phantom-cli protect` lifts, transforms and re-emits x86-64 Linux ELF
  (static, dynamic non-PIE and PIE) and Windows PE32+ executables, and prints
  a summary of what changed. It fails without writing output when the
  requested passes find nothing to protect.
- `string_encryption` pass: XOR-encrypts printable strings referenced from
  code (RIP-relative operands, and absolute immediates in non-PIE ELF code) or
  from pointers stored in data, and decrypts them at start-up through an
  injected `__phantom_init` routine.
- Protection profiles: the built-in `strings` profile, profiles defined in a
  TOML file (`--profile-file`), and `phantom-cli profiles` to list them.
- `--seed` for reproducible output, and `-v`/`-vv`/`-vvv` for more logging.
- `phantom-cli info` shows binary metadata and `phantom-cli inspect` dumps
  the IR of one or all functions, as text or JSON.
- Prebuilt binaries for Linux (x86-64, arm64; static musl), macOS (Apple
  silicon, Intel) and Windows (x86-64), with SHA-256 checksums.
- Published on crates.io as `phantom-protect`: `cargo install --locked
  phantom-protect` installs the `phantom-cli` command. The libraries use the
  `phantom-protect-` prefix.

### Security

- Data the loader reads or rewrites before the entry point stays plaintext:
  ELF relocated slots and `PT_GNU_RELRO` data; PE data directories, import,
  export and TLS data; and strings used directly by TLS callbacks, preinit
  routines and IFUNC resolvers.
- Malformed input returns an error instead of panicking, 32-bit and non-x86-64
  ELF input is refused, Windows DLLs are refused, and a second string
  encryption run on one module is refused.

See the README's "Security Model and Limitations" for what string encryption
does and does not protect against.

[0.1.0]: https://github.com/notzenco/phantom/releases/tag/v0.1.0
