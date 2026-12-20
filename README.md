# BLITZ v1.0.0

Szybki, wielowątkowy archiwizator plików dla systemu Windows (format **`.blz`**) napisany w języku Rust — łączy wysoką przepustowość wielordzeniowego pakowania i rozpakowywania, globalną deduplikację FastCDC, kodek **BlitzV3** z wektorowym dekoderem **AVX2 rANS8** oraz szyfrowanie **AES-256-GCM + Argon2id**.

## Główne możliwości

- **5 trybów kompresji:**
  - `--store` (L0) — łączenie bez kompresji z pełną integralnością XXH3,
  - `-l 1` — **FastLz** (najszybsze pakowanie),
  - `-l 2` — **BlitzV3 Turbo** (domyślny — wysoka prędkość i dobry stopień kompresji),
  - `-l 3` — **BlitzV3 Mocny** (głębsze dopasowania + konteksty literałów `LIT64`/`LIT16` + 3-punktowy dobór filtrów),
  - `-l 4` — **BlitzV3 Maksymalna** (3-przebiegowy optymalny parser DP + drzewo binarne **BT4** 4 MiB + 4-way Hash7 16 MiB).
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

