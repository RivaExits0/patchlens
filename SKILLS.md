# AI Usage Guide for patchlens

This file explains how an AI agent should use `patchlens` for PE x64 comparison, signature workflows, MCP tools, format boundaries, and safe reporting.

## 1. Mission

`patchlens` statically compares two authorized Windows PE32+ / x64 builds. It provides function diffs, AOB/export signature checks, broken-signature suggestions, explanations, SARIF/JSON reports, offset exports, and MCP server tools.

Patchlens supports only PE32+ / x64. APK, ZIP, ELF, Mach-O, DEX, PE32/x86, and other formats must be rejected. It does not execute or modify input binaries.

## 2. First decision

- Use `patchlens` for two PE x64 builds.
- Use Henry for one APK’s package, SDK, permissions, or native ABI metadata.
- Use Forge for APK unpacking/repacking, smali, resources, or authorized mutation.
- Use emu-mcp for one function inside ELF/PE/Mach-O and crash-mcp for cores/minidumps.

Do not give a real APK to `diff`, `sigs`, `explain`, or `export` as if it were a PE binary. A `Not a PE file` error is the expected safe rejection.

## 3. Standard diff workflow

1. Confirm authorization to analyze OLD and NEW.
2. Record SHA-256, size, architecture, and PE format.
3. Run `patchlens diff OLD NEW --format json` first.
4. Review function counts and changed/unchanged/ambiguous matches.
5. Use `--limit` and `--offset` for pagination.
6. Explain a specific function with `explain OLD NEW --function 0xADDR` or a verified name.
7. Check signatures with `sigs OLD NEW --signatures FILE --format json`.
8. Use `--suggest` only to generate candidates for broken signatures; never treat a suggestion as an automatic patch.
9. Generate SARIF/JSON for CI with the appropriate report command.
10. Export offsets only when requested; never write them into a binary automatically.

## 4. CLI commands

### `diff OLD NEW`

Produces function-level differences. `min-score` is a matching threshold; lowering it increases false-match risk. A score is not proof of function identity.

### `sigs OLD NEW --signatures FILE`

Checks a TOML signature set against both builds. `Aob` patterns use space-separated bytes and `??` wildcards. `ExportName` uses an exact export name. A `moved`, `broken`, or `ambiguous` result is not an automatically correct replacement.

### `explain OLD NEW --function ADDR|NAME`

Explains an instruction-level change. Verify that an address belongs to the OLD build and that the NEW match is real.

### `export OLD NEW --signatures FILE`

Exports offsets as header, CT, JSON, or SARIF. Always report target build, image base, and RVA context with exported offsets.

### MCP tools

- `diff_builds`: function comparison with `min_score`, `limit`, and `offset`.
- `check_signatures`: inline/path signature set with optional `suggest`.
- `explain_change`: address, function name, or export name.
- `ci_report`: SARIF or JSON.
- `export_offsets`: header, CT, JSON, or SARIF.

Validate paths and formats before MCP calls. Parse JSON output and treat mixed logs/stdout as a transport error.

## 5. Signature rules

Every signature needs a unique `name`. `kind` must be `Aob` or `ExportName`. AOB patterns are space-separated bytes with `??` wildcards. `expected_offset` is the expected RVA in the old build; a different single match does not automatically prove correctness. `description` should explain the analyst’s intent.

When suggesting a signature, review function similarity, unique matching, and instruction boundaries together. Do not modify a signature file without user approval when the match is ambiguous.

## 6. Real APK behavior

An APK begins with ZIP magic (`PK\\x03\\x04`), so the PE parser should reject it with `Not a PE file`. Do not “fix” this by adding APK support implicitly. Route APK work to Henry or Forge. Adding APK support to patchlens is a separate scope-changing feature.

## 7. Security and ethics

- Analyze only authorized PE builds.
- Do not provide anti-cheat bypass, DRM removal, license circumvention, or online-game cheating instructions.
- Keep patchlens read-only; do not automatically modify binaries.
- Do not present exported offsets or signatures as guaranteed live-app patches.
- Check sensitivity before sending binaries or signatures to any public service.

## 8. Troubleshooting

- **Not a PE file:** the input may be APK/ELF/Mach-O/corrupt; route it to the correct MCP.
- **PE32/x86:** the repository supports PE x64; request a compatible build.
- **Malformed DOS/PE header:** the file may be corrupt, packed, encrypted, or the wrong input.
- **No function matches:** symbols/exports may be absent, optimization may be aggressive, or the threshold may be wrong; do not call it unchanged.
- **Ambiguous signature:** `--suggest` may produce candidates; do not apply anything without approval.

## 9. Tests and quality checks

After Rust changes, run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

For parser changes, run malformed-header, non-PE, random-bytes, x86-rejection, signature-ambiguity, and pagination tests. A real-binary smoke test requires two authorized PE64 files; an APK is not a substitute.

## 10. Report standard

Include OLD/NEW hashes, PE architecture, function-match summary, score/threshold, signature status, ambiguous/broken counts, explanation evidence, exported format, and limitations. Clearly distinguish a suggested signature from a verified signature. For an APK test, report only the controlled format-rejection result.
