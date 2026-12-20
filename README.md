# BLITZ

[![Release](https://img.shields.io/github/v/release/Zetix3r/blitz-archiver?color=blue)](https://github.com/Zetix3r/blitz-archiver/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](#quick-start-windows)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](#building-from-source)

**English** | [Polski](README.pl.md)

**BLITZ** is a fast, multithreaded file archiver and compressor for Windows (`.blz` format) written from scratch in Rust. It combines global **FastCDC** content-defined deduplication, the custom **BlitzV3** codec with an **AVX2 8-way rANS** decoder, **NTFS Zero-VDL** extraction, **AES-256-GCM + Argon2id** authenticated encryption, and a native dark-mode Windows GUI with Explorer shell integration.

> **[Download BLITZ v1.0.0 for Windows x64](https://github.com/Zetix3r/blitz-archiver/releases/latest)** — portable ZIP (`blitz.exe`, `blitz-gui.exe`, Explorer context-menu scripts, SHA-256 checksums).

---

## Key Features

- **5 Compression Modes:**
  - `--store` (L0) — raw archiving with full XXH3 integrity checks,
  - `-l 1` — **FastLz** (~1 GiB/s pack, >1.7 GiB/s unpack),
  - `-l 2` — **BlitzV3 Turbo** *(default)* — beats `tar + zstd -3` on x64 binaries in ratio, pack speed, and >2× unpack speed,
  - `-l 3` — **BlitzV3 Strong** — deeper match finding (Hash4 1 MiB, 2-way Hash3/Hash7, double-lazy), 64-context literals (`LIT64`), and 3-point filter selection,
  - `-l 4` — **BlitzV3 Max** — 3-pass optimal DP parser with a 4 MiB **BT4** binary tree + 16 MiB 4-way Hash7 and KL-optimal rANS8 table normalization.
- **Data-Aware Filters:** bijective 24-bit **`BCJ2`** for x86/x64 executables, legacy `BCJ`, `Delta1`, `Shuffle2+Delta`, `Shuffle4+Delta`, and `Shuffle4`.
- **Global FastCDC Deduplication:** eliminates duplicate chunks across arbitrary files, folders, and byte-shifted offsets using a constant 4 MiB streaming window — no huge decompression dictionary RAM required.
- **Fast Random Access & NTFS Zero-VDL Unpack:** footer index enables `< 1 ms` internal listing and single-file `extract` without decompressing the entire archive; large-file unpacking uses ordered block writes, `FileAllocationInfo`, RAM buffering for small dedup jumps, and async `FSCTL_SET_SPARSE` to avoid blocking NTFS VDL zeroing.
- **Authenticated Encryption (`BLZ3`):** AES-256-GCM + Argon2id with unique deterministic per-block/per-index nonces, AAD block-header binding, optional filename/directory hiding (`--encrypt-names`), Unicode passwords, `--password-stdin`, and automatic key zeroization (`zeroize`).
- **Hardened Against Malicious Archives:** strict pre-allocation bounds checks on headers, indexes, and codec streams (OOM-bomb protection), XXH3/GCM verification on every block, and Windows path sanitization (`..`, UNC paths, drive letters, NTFS ADS `:`, control characters, reserved names like `CON`/`NUL`/`COM1`).
- **Native Windows GUI (`blitz-gui.exe`) & Explorer Menu:** Windows 11 dark-style UI, instant archive preview, non-blocking `Cancel` (`Esc`) with cleanup, multi-file/folder Drag & Drop (`Shift`/`Ctrl` to append), and cascading **`BLITZ >`** right-click context menu.
- **Backward Compatible:** 100% read compatibility across `BLZ1`, `BLZ2`, and `BLZ3` archives.

---

## Benchmarks

### Test Environment & Methodology

- **CPU:** AMD Ryzen 7 5700X (8 cores / 16 threads)
- **Storage / OS:** WD_BLACK SN850X 1 TB NVMe SSD (NTFS), Windows 11 Pro (x64)
- **Binaries:**
  - `BLITZ v1.0.0` portable release build (`target-cpu=x86-64` with runtime AVX2/AES-NI dispatch, default **14 threads** zero-lag balanced mode)
  - `Zstandard v1.6.0` (`tar` piped to `zstd -T0`, **16 threads**)
  - `7-Zip 26.06` x64 (**16 threads**)
- **Measurement:** Warm OS page cache, end-to-end wall-clock CLI time (best of 2 runs; 1 run for `-l 4`), full extraction to disk. All corpora are reproducible directly from the `rustc 1.100.1` (`x86_64-pc-windows-msvc`) toolchain sysroot.

### 1. x64 Binaries & Debug Symbols (`rustc` `bin/`, 21 files, 341.52 MiB)

| Tool & Flags | Archive Size | Ratio | Pack Time | Pack Speed | Unpack Time | Unpack Speed |
|---|---:|---:|---:|---:|---:|---:|
| **BLITZ `-l 1`** (FastLz) | 163.62 MiB | 47.9% | 0.34 s | **999.2 MiB/s** | 0.20 s | **1,744.1 MiB/s** |
| **BLITZ `-l 2`** *(default)* | **99.26 MiB** | **29.1%** | **0.64 s** | **535.5 MiB/s** | **0.22 s** | **1,569.4 MiB/s** |
| **BLITZ `-l 3`** (Strong) | 91.07 MiB | 26.7% | 5.79 s | 59.0 MiB/s | 0.23 s | 1,485.2 MiB/s |
| **BLITZ `-l 4`** (Max DP) | **83.29 MiB** | **24.4%** | 29.59 s | 11.5 MiB/s | **0.22 s** | **1,555.4 MiB/s** |
| `tar` + `zstd -3 -T0` | 104.11 MiB | 30.5% | 0.67 s | 511.6 MiB/s | 0.45 s | 762.5 MiB/s |
| `tar` + `zstd -9 -T0` | 92.66 MiB | 27.1% | 1.81 s | 188.4 MiB/s | 0.48 s | 706.2 MiB/s |
| `7-Zip` ZIP (`-mx=5`) | 106.19 MiB | 31.1% | 13.15 s | 26.0 MiB/s | 1.49 s | 229.9 MiB/s |
| `7-Zip` 7z (`-mx=5`) | 69.61 MiB | 20.4% | 51.88 s | 6.6 MiB/s | 1.61 s | 212.5 MiB/s |

> **Takeaway:** Default `BLITZ -l 2` beats `tar + zstd -3` across all three axes simultaneously (4.7% smaller, faster packing even on 14 vs 16 threads, and **2.06× faster unpacking**). `BLITZ -l 4` compresses 10% tighter than `zstd -9` while still unpacking at **1.55 GiB/s** (2.2× faster than `zstd -9`, 7.3× faster than `7z`).

### 2. Single-File Random Access (`cargo.exe`, 26.10 MiB from the 341.52 MiB archive)

| Operation | Wall-Clock Time | Relative |
|---|---:|---:|
| **BLITZ `list`** (full CLI process) | **20.3 ms** | — |
| **BLITZ `extract cargo.exe`** (`-l 2`) | **55.9 ms** | **1.0× (baseline)** |
| `tar` + `zstd -3` extract `cargo.exe` | 357.2 ms | 6.4× slower |
| `7-Zip` (`.7z` solid) extract `cargo.exe` | 1,047.0 ms | 18.7× slower |

### 3. Global FastCDC Deduplication — 3× Byte-Shifted Snapshots (24 files, 239.48 MiB)

Three snapshots (`snapshot_v1`..`v3`) of 8 real binaries/PDBs (~79.8 MiB each), where `v2` and `v3` prepend a unique random 4 KiB header to every file — shifting all byte offsets and separating identical payloads by ~80 MiB.

| Tool & Flags | Archive Size | Ratio | Pack Time | Pack Speed | Unpack Time | Unpack Speed |
|---|---:|---:|---:|---:|---:|---:|
| **BLITZ `-l 2`** *(FastCDC ON, default)* | **25.39 MiB** | **10.6%** | **0.22 s** | **1,112.6 MiB/s** | **0.13 s** | **1,807.5 MiB/s** |
| `tar` + `zstd -3 --long=28 -T0` *(256 MiB window)* | 25.58 MiB | 10.7% | 0.39 s | 619.0 MiB/s | 0.33 s | 715.8 MiB/s |
| **BLITZ `-l 2 --no-dedup`** | 74.89 MiB | 31.3% | 0.37 s | 639.5 MiB/s | 0.16 s | 1,536.9 MiB/s |
| `tar` + `zstd -3 -T0` *(default)* | 78.81 MiB | 32.9% | 0.40 s | 601.7 MiB/s | 0.32 s | 745.3 MiB/s |
| `7-Zip` 7z (`-mx=5`) | 53.64 MiB | 22.4% | 27.36 s | 8.8 MiB/s | 1.30 s | 184.5 MiB/s |
| `7-Zip` ZIP (`-mx=5`) | 78.86 MiB | 32.9% | 2.41 s | 99.4 MiB/s | 1.07 s | 224.0 MiB/s |

> **Takeaway:** Out of the box, `BLITZ -l 2` matches and slightly edges out `zstd -3 --long=28` in size while packing **1.8× faster** and unpacking **2.5× faster**, without needing manual `--long` flags or a 256 MiB decompression window.

### 4. Mixed Documentation / Many Small Files (`book` + `reference` + `rust-by-example`, 2,005 files, 86.04 MiB)

| Tool & Flags | Archive Size | Ratio | Pack Time | Pack Speed | Unpack Time | Unpack Speed |
|---|---:|---:|---:|---:|---:|---:|
| **BLITZ `-l 1`** (FastLz) | 16.75 MiB | 19.5% | **0.59 s** | **145.0 MiB/s** | 6.26 s | 13.7 MiB/s |
| **BLITZ `-l 2`** *(default)* | **7.95 MiB** | **9.2%** | 0.63 s | 137.3 MiB/s | 6.83 s | 12.6 MiB/s |
| **BLITZ `-l 3`** (Strong) | 7.13 MiB | 8.3% | 1.05 s | 82.3 MiB/s | 7.00 s | 12.3 MiB/s |
| **BLITZ `-l 4`** (Max DP) | **6.25 MiB** | **7.3%** | 7.70 s | 11.2 MiB/s | 6.83 s | 12.6 MiB/s |
| `tar` + `zstd -3 -T0` | 13.23 MiB | 15.4% | 0.67 s | 128.8 MiB/s | **1.08 s** | **80.0 MiB/s** |
| `7-Zip` ZIP (`-mx=5`) | 24.05 MiB | 27.9% | 0.75 s | 115.1 MiB/s | 1.68 s | 51.1 MiB/s |
| `7-Zip` 7z (`-mx=5`) | 3.90 MiB | 4.5% | 6.84 s | 12.6 MiB/s | 1.60 s | 53.8 MiB/s |

> **Honest note:** On thousands of tiny HTML files, BLITZ achieves **40% smaller archives than `tar + zstd -3`** (7.95 vs 13.23 MiB) with faster packing thanks to cross-file FastCDC + 4 MiB blocks, while unpacking many tiny files currently pays higher Windows per-file handle/NTFS metadata overhead (~6.8 s vs 1.1–1.7 s). Optimizing small-file unpack throughput is a top priority for the next release.

---

## Architecture Overview

```text
Input Files / Folders
   │
   ▼
[ FastCDC Chunker ] ──► Global XXH3 chunk dedup (4 MiB streaming buffer)
   │
   ▼
[ Independent Blocks (4–8 MiB) ] ──► Parallel worker pool (Zero-Lag / Turbo / Bg)
   │
   ├──► Filter selector: None | BCJ2 (x86/x64) | BCJ | Delta1 | Shuffle2/4
   ├──► Codec: Store | FastLz (L1) | BlitzV3 + AVX2 rANS8 (L2–L4, LIT64, BT4+DP)
   └──► Optional AES-256-GCM (Argon2id KDF, unique block nonce, header AAD)
   │
   ▼
[ .blz Archive ] ──► Ordered blocks + compact FooterIndex (< 1 ms list & random-access extract)
```

---

## Quick Start (Windows)

### Desktop GUI (`blitz-gui.exe`)

1. Download and extract [`BLITZ-v1.0.0-win64.zip`](https://github.com/Zetix3r/blitz-archiver/releases/latest), then launch `blitz-gui.exe`.
2. Drag and drop any file, folder, **multiple files/folders at once**, or an existing `.blz` archive onto the window (hold `Shift` or `Ctrl` while dropping to append to the source list).
3. *(Optional)* Install the cascading **`BLITZ >`** Windows Explorer context menu and `.blz` file association:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install_menu.ps1
   ```
   To remove shell integration cleanly:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall_menu.ps1
   ```

### Command Line (`blitz.exe`)

```powershell
# Default compression (L2 — BlitzV3 Turbo)
blitz pack .\MyFolder .\MyFolder.blz

# Maximum compression (L4 — BT4 + 3-pass DP) in low-priority background mode
blitz pack .\GameBuild .\GameBuild.blz -l 4 --bg

# Encrypted archive (AES-256-GCM + Argon2id) with hidden filenames
blitz pack .\Documents .\Vault.blz -l 3 -p "StrongPassphrase!" --encrypt-names

# Pass password safely via stdin (no trace in shell history or process arguments)
"StrongPassphrase!" | blitz pack .\Documents .\Vault.blz -l 3 --password-stdin --encrypt-names
"StrongPassphrase!" | blitz unpack .\Vault.blz .\Decrypted --password-stdin

# Instant archive listing from footer index (< 1 ms)
blitz list .\MyFolder.blz
blitz list .\Vault.blz -p "StrongPassphrase!"

# Fast single-file random-access extraction
blitz extract .\GameBuild.blz "config.ini" .\extracted

# Full extraction
blitz unpack .\MyFolder.blz .\Extracted
blitz unpack .\Vault.blz .\Decrypted -p "StrongPassphrase!"
```

**Additional `pack` flags:** `-l 1..4`, `--store`, `-t <threads>`, `-b <block_size_MiB>`, `--bg`, `--turbo`, `--no-dedup`, `--no-filters`, `-q`.

---

## Building from Source

Requirements: Rust toolchain (`x86_64-pc-windows-msvc`).

```powershell
# Run unit tests (release)
cargo test --release

# Build optimized for your local CPU (target-cpu=native from .cargo/config.toml)
cargo build --release

# Build portable release package (x86-64 baseline + runtime AVX2/AES-NI dispatch,
# automated smoke test, ZIP archive, and SHA256SUMS.txt)
powershell -NoProfile -ExecutionPolicy Bypass -File .\package_release.ps1
```

Release artifacts are written to `dist\BLITZ-v1.0.0-win64\` and `dist\BLITZ-v1.0.0-win64.zip` along with `SHA256SUMS.txt`.

---

## Changelog & License

- See [CHANGELOG.md](CHANGELOG.md) for full release notes.
- Licensed under the [MIT License](LICENSE).
