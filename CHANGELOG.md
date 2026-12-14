# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Improved function matching accuracy in the diff engine.

### Fixed
- Use the last `ret` instead of the first to avoid early-return truncation
  when matching functions.
- Keep suggested signature output valid JSON.
- Scan all-wildcard AOB patterns.
- Validate diff scores and serialize releases.
- Keep signature tests before "no items" cases.

### Changed
- Documentation and AI skill guide updates.

## [0.1.1] - 2026-11-30

### Added
- macOS CI coverage, cargo-fuzz target, and real-PE smoke test.
- Real-world `jq` diff measurement documentation.

### Changed
- README and error-handling polish; removed the separate report crate.

### Fixed
- Release packaging: ship both CLI and MCP binaries with executable
  permissions.

## [0.1.0] - 2026-11-15

### Added
- Initial release of Patchlens
- Binary diffing with staged matching (exact → string/import → call graph → fuzzy)
- AOB and export-name signature engine with status reporting
- Automatic signature migration for broken signatures
- Line-by-line disassembly diff with pagination
- CI reports: SARIF 2.1.0, JSON, C header, Cheat Engine .CT
- MCP server with 5 tools via stdio transport
- PE32+ (x64) support with mmap-based loading
- Cross-platform: Linux, Windows, macOS
- Comprehensive test suite with synthetic PE fixtures
- Criterion benchmarks (`crates/patchlens-core/benches/diff_bench.rs`)
- cargo-fuzz target (`fuzz/fuzz_targets/fuzz_pe_parse.rs`)
- Release workflow (`.github/workflows/release.yml`) for `v*` tags
- Demo script (`docs/demo-script.md`)
- Ignored real-PE smoke test (`PATCHLENS_OLD` / `PATCHLENS_NEW`)
- Benchmark suite with Criterion

### Security
- Static analysis only (no binary execution)
- Read-only mmap access
- Path traversal protection
- No anti-cheat/DRM bypass features

[Unreleased]: https://github.com/RivaExits0/patchlens/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/RivaExits0/patchlens/releases/tag/v0.1.1
[0.1.0]: https://github.com/RivaExits0/patchlens/releases/tag/v0.1.0