<div align="center">

# ● sigcraft
### *PE Signature Checker, Generator & Cross-Build Migrator*

[![Release](https://github.com/an1zy/sigcraft/actions/workflows/release.yml/badge.svg?style=for-the-badge)](https://github.com/an1zy/sigcraft/actions/workflows/release.yml)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-18181b.svg?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-win32%20%7C%20win64-18181b.svg?style=for-the-badge)](README.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-18181b.svg?style=for-the-badge)](LICENSE)

**English** · [Русский](README.ru.md)

<br/>

<img src="assets/demo.svg" alt="sigcraft demo" width="880" />

</div>

---

Standalone CLI for checking, generating, and migrating PE32/PE64 byte signatures across builds without IDA Pro or x64dbg. Single static binary (~1.1 MB stripped on MSVC).

## Commands

- **`check`**: Validates every pattern in `sigs.toml` against a PE (`OK` / `DUP` / `MISS`), prints RVA and delta, exits `1` on broken or duplicated patterns (CI-friendly). Supports `--ida` and `--x64dbg` label export.
- **`make`**: Generates the shortest unique signature at an RVA via `iced-x86` instruction decoding, `.reloc` base relocation checks, and PE64 `.pdata` function bounds (wildcards branch targets, RIP-relative displacements, `disp32`, and relocated immediates; never spills past the function end; trims trailing wildcards).
- **`migrate`**: Compares `old.dll` and `new.dll`. Relocates `MISS` and `DUP` entries using normalized opcode-skeleton n-grams, positional + LCS similarity, string anchors (`.rdata`/`.data` ASCII & UTF-16LE), and PE64 `.pdata` function-entry snapping, then re-synthesizes and verifies a unique pattern in the new build. Low-confidence or ambiguous hits are reported as `CHECK` with candidates instead of guessing. Supports `--ida` and `--x64dbg` label export.
- **`scan`**: Ad-hoc scan for IDA (`?`), x64dbg (`??`), compact hex, or `\x..|mask` patterns.
- **`init`**: Creates a starter `sigs.toml`, optionally seeded from executable exports (`--from-exports`).

## Install

Download the latest release binary from [Releases](https://github.com/an1zy/sigcraft/releases), or build from source:

```bash
git clone https://github.com/an1zy/sigcraft
cd sigcraft
cargo build --release
```

## Usage

```bash
# Seed signatures from PE exports (or write sigs.toml manually)
sigcraft init sigs.toml --from-exports old.dll --limit 20

# Verify signatures against a build
sigcraft check new.dll sigs.toml

# Relocate broken/duplicated signatures, save TOML, and export labels
sigcraft migrate old.dll new.dll sigs.toml --write updated.toml --ida labels.py --x64dbg labels.dd64

# Generate a single signature at an RVA
sigcraft make app.dll 0x142A0 --fmt x64dbg
sigcraft make app.dll 0x142A0 --fmt cpp --stack

# One-off pattern scan
sigcraft scan app.dll "48 89 5C 24 ? 57 48 83 EC 20"
```

All commands accept `--json` and `--no-color`.

## `sigs.toml`

```toml
format = "ida"

[[sig]]
name = "find_target"
pattern = "48 89 5C 24 08 57 48 83 EC 20 E8 ? ? ? ?"
rva = "0x142A0"
section = ".text"
```

Output formats: `ida` (`?`), `x64dbg` (`??`), `cpp` (`"\x..", "x?"`), `rust` (`&[Some(0x..), None]`).

## Options (`make` / `migrate`)

| Flag | Default | Description |
| --- | --- | --- |
| `--fmt` | `ida` | Output pattern format |
| `--min-bytes` | `5` | Minimum pattern length before uniqueness check |
| `--max-bytes` | `96` | Maximum bytes decoded |
| `--stack` | off | Wildcard `[rsp+disp]` / `[rbp+disp]` |
| `--imm32` | off | Wildcard non-branch 32-bit immediates |
| `--min-score` | `0.60` | (`migrate`) Minimum confidence to auto-fix |

## Limitations

- Static analysis only; packed or virtualized code sections must be unpacked/dumped first.
- `migrate` uses linear disassembly of executable sections and string xrefs. Heavily obfuscated or completely rewritten functions are reported as `CHECK` or `LOST`.

## Development

```bash
cargo test
```

## License

MIT © 2026 [an1zy](https://github.com/an1zy)
