# BLITZ v1.0.0

[English](README.md) | **Polski**

Szybki, wielowątkowy archiwizator plików dla systemu Windows (format **`.blz`**) napisany w języku Rust — łączy wysoką przepustowość wielordzeniowego pakowania i rozpakowywania, globalną deduplikację FastCDC, kodek **BlitzV3** z wektorowym dekoderem **AVX2 rANS8** oraz szyfrowanie **AES-256-GCM + Argon2id**.

> **[Pobierz BLITZ v1.0.0 dla Windows x64](https://github.com/Zetix3r/blitz-archiver/releases/latest)** — przenośna paczka ZIP (`blitz.exe`, `blitz-gui.exe`, skrypty menu kontekstowego, sumy SHA-256).

## Główne możliwości

- **5 trybów kompresji:**
  - `--store` (L0) — łączenie bez kompresji z pełną integralnością XXH3,
  - `-l 1` — **FastLz** (najszybsze pakowanie, ~1 GiB/s),
  - `-l 2` — **BlitzV3 Turbo** *(domyślny)* — wysoka prędkość i świetny stopień kompresji,
  - `-l 3` — **BlitzV3 Mocny** — głębsze dopasowania + konteksty literałów `LIT64`/`LIT16` + 3-punktowy dobór filtrów,
  - `-l 4` — **BlitzV3 Maksymalna** — 3-przebiegowy optymalny parser DP + drzewo binarne **BT4** 4 MiB + 4-way Hash7 16 MiB.
- **Inteligentne filtry danych:** `BCJ2` (24-bitowy bijektywny filtr dla binarek x86/x64), `BCJ` (kompatybilność wsteczna), `Delta1`, `Shuffle2+Delta`, `Shuffle4+Delta`, `Shuffle4`.
- **Globalna deduplikacja FastCDC:** wykrywa powtarzające się fragmenty i duplikaty nawet przy przesunięciach bajtowych między różnymi plikami i folderami (przy stałym buforze strumieniowym 4 MiB RAM).
- **Błyskawiczne rozpakowywanie wielkich plików na NTFS (Zero-VDL):** uporządkowany zapis bloków, `FileAllocationInfo`, buforowanie niewielkich skoków dedup w RAM oraz asynchroniczna obsługa trybu `SPARSE` bez blokującego zerowania VDL.
- **Szyfrowanie AES-256-GCM + Argon2id (`BLZ3`):**
  - unikalny deterministyczny nonce per blok i per indeks + wiązanie metadanych przez AAD,
  - opcjonalne ukrywanie nazw plików i struktury katalogów (`--encrypt-names`),
  - pełna obsługa haseł Unicode oraz zerowanie haseł w pamięci (`zeroize`).
- **Odporność i integralność:** weryfikacja XXH3 / GCM każdego bloku i indeksu, ścisła walidacja granic przed alokacją (ochrona przed bombami OOM), ochrona przed Zip-Slip i sztuczkami Windows (`..`, UNC, ADS, nazwy zastrzeżone `CON`/`NUL`).
- **Natywne GUI (`blitz-gui.exe`):**
  - ciemny interfejs w stylu Windows 11, podgląd zawartości archiwum (< 1 ms) i szybkie wypakowywanie pojedynczych plików (`extract`),
  - **przycisk `Anuluj` (oraz `Esc`)** z natychmiastowym zatrzymaniem i sprzątaniem niekompletnego `.blz`,
  - **przeciąganie wielu plików i folderów naraz** (Drag & Drop; z `Shift`/`Ctrl` dopisuje do istniejącej listy).
- **100% kompatybilności wstecznej** z archiwami `BLZ1`, `BLZ2` i `BLZ3`.

---

## Benchmarki

Środowisko testowe: **AMD Ryzen 7 5700X** (8R/16W), **WD_BLACK SN850X 1 TB NVMe (NTFS)**, **Windows 11 Pro x64**, rozgrzany cache OS, pełny czas ścienny CLI z zapisem na dysk. Porównano przenośną binarkę `BLITZ v1.0.0` (domyślnie **14 wątków** zero-lag) z `Zstandard v1.6.0` (`tar` + `zstd -T0`, **16 wątków**) oraz `7-Zip 26.06` (**16 wątków**) na powtarzalnych danych z toolchaina `rustc 1.100.1`.

### 1. Binarki x64 i symbole PDB (`rustc` `bin/`, 21 plików, 341,52 MiB)

| Narzędzie i flagi | Rozmiar | Stopień | Pakowanie | Prędkość pak. | Rozpak. | Prędkość rozp. |
|---|---:|---:|---:|---:|---:|---:|
| **BLITZ `-l 1`** (FastLz) | 163,62 MiB | 47,9% | 0,34 s | **999,2 MiB/s** | 0,20 s | **1 744,1 MiB/s** |
| **BLITZ `-l 2`** *(domyślny)* | **99,26 MiB** | **29,1%** | **0,64 s** | **535,5 MiB/s** | **0,22 s** | **1 569,4 MiB/s** |
| **BLITZ `-l 3`** (Mocny) | 91,07 MiB | 26,7% | 5,79 s | 59,0 MiB/s | 0,23 s | 1 485,2 MiB/s |
| **BLITZ `-l 4`** (Max DP) | **83,29 MiB** | **24,4%** | 29,59 s | 11,5 MiB/s | **0,22 s** | **1 555,4 MiB/s** |
| `tar` + `zstd -3 -T0` | 104,11 MiB | 30,5% | 0,67 s | 511,6 MiB/s | 0,45 s | 762,5 MiB/s |
| `tar` + `zstd -9 -T0` | 92,66 MiB | 27,1% | 1,81 s | 188,4 MiB/s | 0,48 s | 706,2 MiB/s |
| `7-Zip` ZIP (`-mx=5`) | 106,19 MiB | 31,1% | 13,15 s | 26,0 MiB/s | 1,49 s | 229,9 MiB/s |
| `7-Zip` 7z (`-mx=5`) | 69,61 MiB | 20,4% | 51,88 s | 6,6 MiB/s | 1,61 s | 212,5 MiB/s |

### 2. Losowy dostęp — pojedynczy plik (`cargo.exe`, 26,10 MiB z archiwum 341,52 MiB)

| Operacja | Czas ścienny | Relatywnie |
|---|---:|---:|
| **BLITZ `list`** (cały proces CLI) | **20,3 ms** | — |
| **BLITZ `extract cargo.exe`** (`-l 2`) | **55,9 ms** | **1,0×** |
| `tar` + `zstd -3` extract `cargo.exe` | 357,2 ms | 6,4× wolniej |
| `7-Zip` (`.7z` solid) extract `cargo.exe` | 1 047,0 ms | 18,7× wolniej |

### 3. Globalna deduplikacja FastCDC — 3 migawki z przesunięciem bajtowym (24 pliki, 239,48 MiB)

Trzy kopie 8 binarek/PDB (~79,8 MiB każda), z unikalnym 4 KiB nagłówkiem doklejonym na początku każdego pliku w `v2` i `v3`:

| Narzędzie i flagi | Rozmiar | Stopień | Pakowanie | Prędkość pak. | Rozpak. | Prędkość rozp. |
|---|---:|---:|---:|---:|---:|---:|
| **BLITZ `-l 2`** *(FastCDC ON, domyślny)* | **25,39 MiB** | **10,6%** | **0,22 s** | **1 112,6 MiB/s** | **0,13 s** | **1 807,5 MiB/s** |
| `tar` + `zstd -3 --long=28 -T0` *(okno 256 MiB)* | 25,58 MiB | 10,7% | 0,39 s | 619,0 MiB/s | 0,33 s | 715,8 MiB/s |
| **BLITZ `-l 2 --no-dedup`** | 74,89 MiB | 31,3% | 0,37 s | 639,5 MiB/s | 0,16 s | 1 536,9 MiB/s |
| `tar` + `zstd -3 -T0` *(domyślny)* | 78,81 MiB | 32,9% | 0,40 s | 601,7 MiB/s | 0,32 s | 745,3 MiB/s |
| `7-Zip` 7z (`-mx=5`) | 53,64 MiB | 22,4% | 27,36 s | 8,8 MiB/s | 1,30 s | 184,5 MiB/s |
| `7-Zip` ZIP (`-mx=5`) | 78,86 MiB | 32,9% | 2,41 s | 99,4 MiB/s | 1,07 s | 224,0 MiB/s |

### 4. Dokumentacja HTML/JS/CSS — wiele małych plików (2 005 plików, 86,04 MiB)

| Narzędzie i flagi | Rozmiar | Stopień | Pakowanie | Prędkość pak. | Rozpak. | Prędkość rozp. |
|---|---:|---:|---:|---:|---:|---:|
| **BLITZ `-l 1`** (FastLz) | 16,75 MiB | 19,5% | **0,59 s** | **145,0 MiB/s** | 6,26 s | 13,7 MiB/s |
| **BLITZ `-l 2`** *(domyślny)* | **7,95 MiB** | **9,2%** | 0,63 s | 137,3 MiB/s | 6,83 s | 12,6 MiB/s |
| **BLITZ `-l 3`** (Mocny) | 7,13 MiB | 8,3% | 1,05 s | 82,3 MiB/s | 7,00 s | 12,3 MiB/s |
| **BLITZ `-l 4`** (Max DP) | **6,25 MiB** | **7,3%** | 7,70 s | 11,2 MiB/s | 6,83 s | 12,6 MiB/s |
| `tar` + `zstd -3 -T0` | 13,23 MiB | 15,4% | 0,67 s | 128,8 MiB/s | **1,08 s** | **80,0 MiB/s** |
| `7-Zip` ZIP (`-mx=5`) | 24,05 MiB | 27,9% | 0,75 s | 115,1 MiB/s | 1,68 s | 51,1 MiB/s |
| `7-Zip` 7z (`-mx=5`) | 3,90 MiB | 4,5% | 6,84 s | 12,6 MiB/s | 1,60 s | 53,8 MiB/s |

---

## Szybki start (Windows)

### Aplikacja okienkowa (`blitz-gui.exe`)
1. Uruchom `blitz-gui.exe`.
2. Przeciągnij na okno plik, folder, **wiele plików i folderów naraz** lub gotowe archiwum `.blz`.
3. Opcjonalnie uruchom skrypt integracji z menu kontekstowym Eksploratora Windows i skojarzeniem plików `.blz`:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install_menu.ps1
   ```
   Aby cofnąć integrację:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall_menu.ps1
   ```

### Wiersz poleceń (`blitz.exe`)

```powershell
# Pakowanie domyślne (L2)
blitz pack .\MojFolder .\MojFolder.blz

# Pakowanie z maksymalną kompresją (L4) w trybie tła (niskie zużycie CPU)
blitz pack .\Gra .\Gra.blz -l 4 --bg

# Pakowanie z szyfrowaniem AES-256-GCM i ukryciem nazw plików
blitz pack .\Dokumenty .\Sejf.blz -l 3 -p "TwojeSilneHasło!" --encrypt-names

# Bezpieczne przekazanie hasła przez stdin (bez śladu w historii i argumentach procesu)
"TwojeSilneHasło!" | blitz pack .\Dokumenty .\Sejf.blz -l 3 --password-stdin --encrypt-names
"TwojeSilneHasło!" | blitz unpack .\Sejf.blz .\Odszyfrowane --password-stdin

# Podgląd zawartości archiwum (< 1 ms)
blitz list .\MojFolder.blz
blitz list .\Sejf.blz -p "TwojeSilneHasło!"

# Błyskawiczne wyciągnięcie pojedynczego pliku bez rozpakowywania całego archiwum
blitz extract .\Gra.blz "config.ini" .\wyciagniete

# Pełne rozpakowanie archiwum
blitz unpack .\MojFolder.blz .\Rozpakowane
blitz unpack .\Sejf.blz .\Odszyfrowane -p "TwojeSilneHasło!"
```

Dodatkowe flagi `pack`: `-l 1..4`, `--store`, `-t <wątki>`, `-b <rozmiar_bloku_MiB>`, `--bg`, `--turbo`, `--no-dedup`, `--no-filters`, `-q`.

---

## Budowanie ze źródeł

Wymagania: Rust (toolchain MSVC `x86_64-pc-windows-msvc`).

```powershell
# Testy jednostkowe (release)
cargo test --release

# Budowa zoptymalizowana pod lokalny CPU (target-cpu=native z .cargo/config.toml)
cargo build --release

# Budowa przenośnej paczki dystrybucyjnej (kompatybilna ze wszystkimi CPU x86-64,
# z automatycznym wykorzystaniem AVX2 i AES-NI w czasie wykonania)
powershell -NoProfile -ExecutionPolicy Bypass -File .\package_release.ps1
```

Gotowa paczka trafia do `dist\BLITZ-v1.0.0-win64\` oraz `dist\BLITZ-v1.0.0-win64.zip` wraz z sumami kontrolnymi `SHA256SUMS.txt`.

---

## Licencja

Projekt udostępniany na licencji [MIT](LICENSE).
