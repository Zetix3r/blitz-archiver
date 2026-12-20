# Historia zmian (CHANGELOG)

## [1.0.0] - 2026-12-20

Pierwsze stabilne wydanie produkcyjne **BLITZ v1.0.0** dla Windows x64 (CLI + GUI).

### Nowości
- **GUI — anulowanie operacji (`Anuluj` / `Esc`):** bezpieczne, bezblokadowe przerywanie pakowania, rozpakowywania i ekstrakcji pojedynczego pliku z natychmiastowym sprzątaniem niekompletnego archiwum `.blz` oraz nieukończonych plików sparse.
- **GUI — wieloplikowy Drag & Drop i lista źródeł:** przeciąganie wielu plików i folderów naraz (z `Shift`/`Ctrl` dopisywanie do bieżącej listy), wielokrotny wybór w oknach dialogowych, przewijana lista źródeł oraz obsługa wielu ścieżek przekazanych w argumentach startowych.
- **Wyższy stopień kompresji L3 i L4:**
  - optymalna normalizacja tablic częstości rANS8 minimalizująca dywergencję KL (w pełni kompatybilna z dotychczasowym dekoderem AVX2),
  - nowy bijektywny 24-bitowy filtr **`BCJ2`** dla kodu x86/x64 oraz 3-punktowy selektor filtrów dla L3/L4,
  - tryb 64-kontekstowych literałów **`LIT64`** (`SUB_COMP_LIT64`),
  - głębszy parser L3 (Hash4 1 MiB, 2-way Hash3/Hash7, double-lazy) oraz 3-przebiegowy optymalny parser DP L4 z drzewem binarnym **BT4** (4 MiB) + 4-way Hash7 (16 MiB).
- **Zero-VDL unpack na NTFS:** uporządkowany zapis bloków w `pack`, 3-stopniowy zapis wieloblokowy w `unpack`/`extract` (`FileAllocationInfo`, buforowanie niewielkich skoków dedup w RAM, asynchroniczne `FSCTL_SET_SPARSE` dla dużych rozrzutów) oraz odciążenie wątku zapisującego z `VirtualFree`.
- **Przenośna dystrybucja `v1.0.0`:** skrypty `install_menu.ps1`, `uninstall_menu.ps1` i `blitz_shell.ps1` działają zarówno w repozytorium, jak i w paczce przenośnej; dodano skrypt wydaniowy `package_release.ps1` generujący archiwum ZIP i `SHA256SUMS.txt`.

### Bezpieczeństwo i integralność
- Ścisła walidacja wszystkich pól `BlockHeader` (`block_id`, `compressed_size`, `uncompressed_size`, `xxh3_64`, `codec_id`, `filter_id`) przed alokacją buforów w `unpack` i `extract`.
- Ochrona przed bombami OOM w indeksie (`FooterIndex`), nagłówkach bloków oraz strumieniach `BlitzV2`/`BlitzV3`/`FastLz` (limity alokacji + arytmetyka `checked_add`).
- Utwardzenie `sanitize_rel_path()` przeciwko atakom Zip-Slip na Windows (`..`, ścieżki absolutne, UNC `\\`, litery dysków, strumienie NTFS ADS `:`, znaki sterujące, nazwy zastrzeżone `CON`/`NUL`/`COM1-9`/`LPT1-9`).
- Wiązanie metadanych bloku przez AAD w AES-256-GCM (odporność na podmianę i przestawianie bloków), pełne czyszczenie haseł i podkluczy AES/GHASH (`aes-gcm` z feature `zeroize` + `ArchiveKey::drop`) oraz bezpieczne przekazywanie hasła przez `--password-stdin` w CLI.
- Rozwijane podmenu kontekstowe **`BLITZ >`** w Eksploratorze Windows (z `Dodaj do archiwum...`, poziomami L2/L3/L4 oraz rozpakowywaniem dla `.blz`).

### Kompatybilność
- Zachowano 100% kompatybilności wstecznej odczytu dla archiwów `BLZ1`, `BLZ2` i `BLZ3`.
