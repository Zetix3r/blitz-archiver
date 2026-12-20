# Changelog

## [1.0.0] - 2026-12-20

First stable production release of **BLITZ v1.0.0** for Windows x64 (CLI + GUI).

### Highlights
- **GUI — Non-blocking operation cancellation (`Cancel` / `Esc`):** safely interrupts packing, unpacking, and single-file extraction with immediate cleanup of incomplete `.blz` archives and partial sparse files.
- **GUI — Multi-file Drag & Drop and source list:** drop multiple files and folders at once (hold `Shift`/`Ctrl` to append to the current list), multi-select in file dialogs, scrollable source list, and support for multiple startup CLI paths.
- **Stronger L3 and L4 compression:**
  - KL-optimal rANS8 frequency table normalization (fully backward-compatible with the existing AVX2 decoder),
  - new bijective 24-bit **`BCJ2`** filter for x86/x64 executables and a 3-point filter selector for L3/L4,
  - 64-context literal coding mode **`LIT64`** (`SUB_COMP_LIT64`),
  - deeper L3 parser (1 MiB Hash4, 2-way Hash3/Hash7, double-lazy) and 3-pass optimal DP parser for L4 with a 4 MiB **BT4** binary tree + 16 MiB 4-way Hash7.
- **Zero-VDL unpack on NTFS:** ordered block writes during `pack`, 3-tier multi-block writes during `unpack`/`extract` (`FileAllocationInfo`, RAM buffering for small dedup jumps, async `FSCTL_SET_SPARSE` for large scattered extents), and offloaded `VirtualFree` cleanup off the writer thread.
- **Portable `v1.0.0` distribution:** `install_menu.ps1`, `uninstall_menu.ps1`, and `blitz_shell.ps1` work both from the source repo and inside the portable ZIP; added `package_release.ps1` with automated smoke testing and `SHA256SUMS.txt` generation.

### Security & Integrity
- Strict pre-allocation validation of all `BlockHeader` fields (`block_id`, `compressed_size`, `uncompressed_size`, `xxh3_64`, `codec_id`, `filter_id`) during `unpack` and `extract`.
- OOM-bomb protection across `FooterIndex`, block headers, and `BlitzV2`/`BlitzV3`/`FastLz` streams (allocation caps + checked arithmetic).
- Hardened `sanitize_rel_path()` against Windows Zip-Slip and filesystem tricks (`..`, absolute paths, UNC `\\`, drive prefixes, NTFS ADS `:`, control characters, reserved device names `CON`/`NUL`/`COM1-9`/`LPT1-9`).
- Block-header AAD binding in AES-256-GCM (prevents block swapping and tampering), automatic memory zeroization of passphrases and AES/GHASH subkeys (`aes-gcm` `zeroize` feature + `ArchiveKey::drop`), and safe CLI password input via `--password-stdin`.
- Cascading **`BLITZ >`** Windows Explorer context menu (`Add to archive...`, L2/L3/L4 presets, and extraction actions for `.blz` files).

### Compatibility
- 100% backward-compatible read support for `BLZ1`, `BLZ2`, and `BLZ3` archives.
