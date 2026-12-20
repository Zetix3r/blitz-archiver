use anyhow::{bail, Result};
use std::io::{Read, Write};
use std::path::{Component, PathBuf};

pub const ARCHIVE_MAGIC_V1: &[u8; 4] = b"BLZ1";
pub const ARCHIVE_MAGIC_V2: &[u8; 4] = b"BLZ2";
pub const ARCHIVE_MAGIC_V3: &[u8; 4] = b"BLZ3";
pub const TRAILER_MAGIC: &[u8; 4] = b"1ZLB";
pub const FORMAT_VERSION_V1: u16 = 1;
pub const FORMAT_VERSION_V2: u16 = 2;
pub const FORMAT_VERSION_V3: u16 = 3;

pub const ARCHIVE_HEADER_SIZE: u64 = 32;
pub const BLOCK_HEADER_SIZE: u64 = 24;
pub const TRAILER_SIZE: u64 = 32;

pub const ARCHIVE_FLAG_ENCRYPTED: u16 = 1 << 0;
pub const ARCHIVE_FLAG_ENCRYPT_INDEX: u16 = 1 << 1;
pub const KNOWN_ARCHIVE_FLAGS: u16 = ARCHIVE_FLAG_ENCRYPTED | ARCHIVE_FLAG_ENCRYPT_INDEX;

/// Maksymalny akceptowany rozmiar pojedynczego bloku archiwum (512 MiB; CLI używa max 256 MiB).
pub const MAX_ARCHIVE_BLOCK_SIZE: u32 = 512 * 1024 * 1024;

pub const FLAG_DIR: u16 = 1 << 0;

const BLOCK_ENTRY_SIZE: usize = 24;
const FILE_EXTENT_SIZE: usize = 12;
const MIN_FILE_ENTRY_V1_SIZE: usize = 28;
const MIN_FILE_ENTRY_V2_SIZE: usize = 24;

#[derive(Debug, Clone)]
pub struct ArchiveHeader {
    pub version: u16,
    pub flags: u16,
    pub block_size: u32,
}

impl ArchiveHeader {
    #[inline]
    pub fn is_encrypted(&self) -> bool {
        (self.flags & ARCHIVE_FLAG_ENCRYPTED) != 0
    }

    #[inline]
    pub fn has_encrypted_index(&self) -> bool {
        (self.flags & ARCHIVE_FLAG_ENCRYPT_INDEX) != 0
    }

    pub fn magic_bytes(&self) -> &'static [u8; 4] {
        match self.version {
            FORMAT_VERSION_V1 => ARCHIVE_MAGIC_V1,
            FORMAT_VERSION_V2 => ARCHIVE_MAGIC_V2,
            _ => ARCHIVE_MAGIC_V3,
        }
    }

    /// Pierwsze 12 bajtów nagłówka (magic + version + flags + block_size) używane jako AAD.
    pub fn aad_bytes(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(self.magic_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.block_size.to_le_bytes());
        out
    }

    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(&self.aad_bytes())?;
        w.write_all(&[0u8; 20])?;
        Ok(())
    }

    pub fn read_from(r: &mut impl Read) -> Result<Self> {
        let mut buf = [0u8; 32];
        r.read_exact(&mut buf)?;
        let magic = &buf[0..4];
        let expected_ver = if magic == ARCHIVE_MAGIC_V1 {
            FORMAT_VERSION_V1
        } else if magic == ARCHIVE_MAGIC_V2 {
            FORMAT_VERSION_V2
        } else if magic == ARCHIVE_MAGIC_V3 {
            FORMAT_VERSION_V3
        } else {
            bail!("Nieprawidłowy plik archiwum (zły nagłówek BLZ1/BLZ2/BLZ3)");
        };
        let version = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        if version != expected_ver {
            bail!(
                "Niespójna wersja formatu w nagłówku: {} (oczekiwano {})",
                version,
                expected_ver
            );
        }
        let flags = u16::from_le_bytes(buf[6..8].try_into().unwrap());
        if (flags & !KNOWN_ARCHIVE_FLAGS) != 0 {
            bail!("Nieobsługiwane flagi archiwum: {:#06x}", flags);
        }
        let has_enc = (flags & ARCHIVE_FLAG_ENCRYPTED) != 0;
        let has_enc_idx = (flags & ARCHIVE_FLAG_ENCRYPT_INDEX) != 0;
        if has_enc_idx && !has_enc {
            bail!("Niespójne flagi archiwum: szyfrowany indeks wymaga szyfrowania archiwum");
        }
        if has_enc && version < FORMAT_VERSION_V3 {
            bail!("Nieprawidłowe flagi szyfrowania dla formatu BLZ v{}", version);
        }
        if version == FORMAT_VERSION_V3 && !has_enc {
            bail!("Nieprawidłowy nagłówek BLZ3 (brak flagi szyfrowania)");
        }
        let block_size = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if block_size == 0 {
            bail!("Nieprawidłowy rozmiar bloku: 0");
        }
        if block_size > MAX_ARCHIVE_BLOCK_SIZE {
            bail!(
                "Nieprawidłowy rozmiar bloku: {} (maks. {})",
                block_size,
                MAX_ARCHIVE_BLOCK_SIZE
            );
        }
        Ok(Self {
            version,
            flags,
            block_size,
        })
    }
}

#[derive(Debug, Clone)]
pub struct BlockHeader {
    pub uncompressed_size: u32,
    pub compressed_size: u32,
    pub codec_id: u8,
    pub filter_id: u8,
    pub flags: u16,
    pub xxh3_64: u64,
    pub block_id: u32,
}

impl BlockHeader {
    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(&self.uncompressed_size.to_le_bytes())?;
        w.write_all(&self.compressed_size.to_le_bytes())?;
        w.write_all(&[self.codec_id, self.filter_id])?;
        w.write_all(&self.flags.to_le_bytes())?;
        w.write_all(&self.xxh3_64.to_le_bytes())?;
        w.write_all(&self.block_id.to_le_bytes())?;
        Ok(())
    }

    pub fn read_from(r: &mut impl Read) -> Result<Self> {
        let mut buf = [0u8; 24];
        r.read_exact(&mut buf)?;
        Ok(Self {
            uncompressed_size: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            compressed_size: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            codec_id: buf[8],
            filter_id: buf[9],
            flags: u16::from_le_bytes(buf[10..12].try_into().unwrap()),
            xxh3_64: u64::from_le_bytes(buf[12..20].try_into().unwrap()),
            block_id: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct BlockEntry {
    pub file_offset: u64,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub xxh3_64: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileExtent {
    pub block_id: u32,
    pub offset_in_block: u32,
    pub len: u32,
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: String,
    pub file_size: u64,
    pub mtime_secs: i64,
    pub flags: u16,
    pub extents: Vec<FileExtent>,
}

impl FileEntry {
    /// Dodaje fragment pliku, automatycznie sklejając sąsiednie kawałki z tego samego bloku!
    #[inline]
    pub fn push_extent(&mut self, block_id: u32, offset_in_block: u32, len: u32) {
        if len == 0 {
            return;
        }
        if let Some(last) = self.extents.last_mut() {
            if last.block_id == block_id
                && last.offset_in_block.checked_add(last.len) == Some(offset_in_block)
            {
                if let Some(new_len) = last.len.checked_add(len) {
                    last.len = new_len;
                    return;
                }
            }
        }
        self.extents.push(FileExtent {
            block_id,
            offset_in_block,
            len,
        });
    }
}

#[derive(Debug, Clone)]
pub struct FooterIndex {
    pub blocks: Vec<BlockEntry>,
    pub files: Vec<FileEntry>,
}

impl FooterIndex {
    pub fn serialize_v2(&self) -> Result<Vec<u8>> {
        let block_count = u32::try_from(self.blocks.len())
            .map_err(|_| anyhow::anyhow!("Zbyt wiele bloków w indeksie"))?;
        let file_count = u32::try_from(self.files.len())
            .map_err(|_| anyhow::anyhow!("Zbyt wiele plików w indeksie"))?;
        let total_extents: usize = self.files.iter().map(|f| f.extents.len()).sum();
        let mut out = Vec::with_capacity(
            self.blocks.len() * BLOCK_ENTRY_SIZE
                + self.files.len() * 48
                + total_extents * FILE_EXTENT_SIZE
                + 16,
        );
        out.extend_from_slice(&block_count.to_le_bytes());
        out.extend_from_slice(&file_count.to_le_bytes());

        for b in &self.blocks {
            out.extend_from_slice(&b.file_offset.to_le_bytes());
            out.extend_from_slice(&b.compressed_size.to_le_bytes());
            out.extend_from_slice(&b.uncompressed_size.to_le_bytes());
            out.extend_from_slice(&b.xxh3_64.to_le_bytes());
        }

        for f in &self.files {
            let path_bytes = f.path.as_bytes();
            if path_bytes.is_empty() || path_bytes.len() > u16::MAX as usize {
                bail!("Nieprawidłowa długość ścieżki pliku: {}", f.path);
            }
            let ext_count = u32::try_from(f.extents.len())
                .map_err(|_| anyhow::anyhow!("Zbyt wiele fragmentów w pliku: {}", f.path))?;
            out.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(path_bytes);
            out.extend_from_slice(&f.file_size.to_le_bytes());
            out.extend_from_slice(&f.mtime_secs.to_le_bytes());
            out.extend_from_slice(&f.flags.to_le_bytes());
            out.extend_from_slice(&ext_count.to_le_bytes());
            for ext in &f.extents {
                out.extend_from_slice(&ext.block_id.to_le_bytes());
                out.extend_from_slice(&ext.offset_in_block.to_le_bytes());
                out.extend_from_slice(&ext.len.to_le_bytes());
            }
        }

        Ok(out)
    }

    pub fn deserialize_versioned(mut data: &[u8], version: u16, block_size: u64) -> Result<Self> {
        if !matches!(
            version,
            FORMAT_VERSION_V1 | FORMAT_VERSION_V2 | FORMAT_VERSION_V3
        ) {
            bail!("Nieobsługiwana wersja formatu indeksu: {}", version);
        }
        if block_size == 0 || block_size > MAX_ARCHIVE_BLOCK_SIZE as u64 {
            bail!("Nieprawidłowy rozmiar bloku podczas odczytu indeksu: {}", block_size);
        }

        let block_count = read_u32(&mut data)? as usize;
        let file_count = read_u32(&mut data)? as usize;

        if block_count > data.len() / BLOCK_ENTRY_SIZE {
            bail!(
                "Uszkodzony indeks: nieprawidłowa liczba bloków ({})",
                block_count
            );
        }
        let mut blocks = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            let entry = BlockEntry {
                file_offset: read_u64(&mut data)?,
                compressed_size: read_u32(&mut data)?,
                uncompressed_size: read_u32(&mut data)?,
                xxh3_64: read_u64(&mut data)?,
            };
            if entry.uncompressed_size == 0 || entry.uncompressed_size > MAX_ARCHIVE_BLOCK_SIZE {
                bail!(
                    "Uszkodzony indeks: nieprawidłowy rozmiar nieskompresowany bloku ({})",
                    entry.uncompressed_size
                );
            }
            blocks.push(entry);
        }

        let min_file_entry = if version == FORMAT_VERSION_V1 {
            MIN_FILE_ENTRY_V1_SIZE
        } else {
            MIN_FILE_ENTRY_V2_SIZE
        };
        if file_count > data.len() / min_file_entry {
            bail!(
                "Uszkodzony indeks: nieprawidłowa liczba plików ({})",
                file_count
            );
        }

        let mut files = Vec::with_capacity(file_count);
        for _ in 0..file_count {
            let path_len = read_u16(&mut data)? as usize;
            if path_len == 0 || data.len() < path_len {
                bail!("Uszkodzony indeks: nieprawidłowa lub ucięta ścieżka pliku");
            }
            let path = std::str::from_utf8(&data[..path_len])?.to_owned();
            data = &data[path_len..];
            let _ = sanitize_rel_path(&path)?;

            let file_size = read_u64(&mut data)?;
            let mtime_secs = read_i64(&mut data)?;

            if version == FORMAT_VERSION_V1 {
                // Wsteczna kompatybilność ze starymi plikami BLZ1
                let first_block_id = read_u32(&mut data)?;
                let offset_in_first_block = read_u32(&mut data)?;
                let flags = read_u16(&mut data)?;
                let mut extents = Vec::new();
                if (flags & FLAG_DIR) != 0 {
                    if file_size != 0 {
                        bail!("Uszkodzony indeks BLZ1: katalog ma niezerowy rozmiar");
                    }
                } else if file_size > 0 {
                    if file_size > block_size {
                        if offset_in_first_block != 0 {
                            bail!("Uszkodzony indeks BLZ1: niezerowy offset dla wieloblokowego pliku");
                        }
                        let needed_blocks = file_size.div_ceil(block_size);
                        let end_block = (first_block_id as u64)
                            .checked_add(needed_blocks)
                            .ok_or_else(|| {
                                anyhow::anyhow!("Uszkodzony indeks BLZ1: przepełnienie block_id")
                            })?;
                        if end_block > block_count as u64 {
                            bail!("Uszkodzony indeks BLZ1: plik wykracza poza liczbę bloków");
                        }
                        let needed_usize = usize::try_from(needed_blocks).map_err(|_| {
                            anyhow::anyhow!("Uszkodzony indeks BLZ1: zbyt wiele fragmentów")
                        })?;
                        extents.reserve(needed_usize);
                        let mut rem = file_size;
                        let mut c = 0u32;
                        while rem > 0 {
                            let bid = first_block_id.checked_add(c).ok_or_else(|| {
                                anyhow::anyhow!("Uszkodzony indeks BLZ1: przepełnienie block_id")
                            })?;
                            let len = rem.min(block_size) as u32;
                            if len > blocks[bid as usize].uncompressed_size {
                                bail!("Uszkodzony indeks BLZ1: fragment przekracza rozmiar bloku");
                            }
                            extents.push(FileExtent {
                                block_id: bid,
                                offset_in_block: 0,
                                len,
                            });
                            rem -= len as u64;
                            c += 1;
                        }
                    } else {
                        let bid = first_block_id as usize;
                        if bid >= block_count {
                            bail!("Uszkodzony indeks BLZ1: block_id {} poza zakresem", bid);
                        }
                        let len = file_size as u32;
                        let end = offset_in_first_block.checked_add(len).ok_or_else(|| {
                            anyhow::anyhow!("Uszkodzony indeks BLZ1: przepełnienie offsetu")
                        })?;
                        if end > blocks[bid].uncompressed_size {
                            bail!("Uszkodzony indeks BLZ1: fragment przekracza rozmiar bloku");
                        }
                        extents.push(FileExtent {
                            block_id: first_block_id,
                            offset_in_block: offset_in_first_block,
                            len,
                        });
                    }
                }
                files.push(FileEntry {
                    path,
                    file_size,
                    mtime_secs,
                    flags,
                    extents,
                });
            } else {
                let flags = read_u16(&mut data)?;
                let extent_count = read_u32(&mut data)? as usize;
                if extent_count > data.len() / FILE_EXTENT_SIZE {
                    bail!(
                        "Uszkodzony indeks: nieprawidłowa liczba fragmentów ({})",
                        extent_count
                    );
                }
                let mut extents = Vec::with_capacity(extent_count);
                let mut sum_len = 0u64;
                for _ in 0..extent_count {
                    let ext = FileExtent {
                        block_id: read_u32(&mut data)?,
                        offset_in_block: read_u32(&mut data)?,
                        len: read_u32(&mut data)?,
                    };
                    let bid = ext.block_id as usize;
                    if bid >= block_count {
                        bail!("Uszkodzony indeks: block_id {} poza zakresem", bid);
                    }
                    let ext_end = ext.offset_in_block.checked_add(ext.len).ok_or_else(|| {
                        anyhow::anyhow!("Uszkodzony indeks: przepełnienie offset_in_block + len")
                    })?;
                    if ext_end > blocks[bid].uncompressed_size {
                        bail!(
                            "Uszkodzony indeks: fragment wykracza poza rozmiar bloku #{}",
                            bid
                        );
                    }
                    sum_len = sum_len.checked_add(ext.len as u64).ok_or_else(|| {
                        anyhow::anyhow!("Uszkodzony indeks: przepełnienie sumy fragmentów")
                    })?;
                    extents.push(ext);
                }
                if (flags & FLAG_DIR) != 0 {
                    if file_size != 0 || !extents.is_empty() {
                        bail!("Uszkodzony indeks: katalog ma dane lub niezerowy rozmiar");
                    }
                } else if sum_len != file_size {
                    bail!("Uszkodzony indeks: niespójna suma fragmentów pliku {}", path);
                }
                files.push(FileEntry {
                    path,
                    file_size,
                    mtime_secs,
                    flags,
                    extents,
                });
            }
        }

        if !data.is_empty() {
            bail!(
                "Uszkodzony indeks: nieoczekiwane nadmiarowe dane ({} B)",
                data.len()
            );
        }

        Ok(Self { blocks, files })
    }
}

#[derive(Debug, Clone)]
pub struct Trailer {
    pub index_offset: u64,
    pub index_size: u64,
    pub index_xxh3_64: u64,
    pub block_count: u32,
}

impl Trailer {
    pub fn write_to(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(&self.index_offset.to_le_bytes())?;
        w.write_all(&self.index_size.to_le_bytes())?;
        w.write_all(&self.index_xxh3_64.to_le_bytes())?;
        w.write_all(&self.block_count.to_le_bytes())?;
        w.write_all(TRAILER_MAGIC)?;
        Ok(())
    }

    pub fn read_from(r: &mut impl Read) -> Result<Self> {
        let mut buf = [0u8; 32];
        r.read_exact(&mut buf)?;
        if &buf[28..32] != TRAILER_MAGIC {
            bail!("Uszkodzony plik archiwum (brak stopki 1ZLB)");
        }
        Ok(Self {
            index_offset: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            index_size: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            index_xxh3_64: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            block_count: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
        })
    }
}

fn is_windows_reserved_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end();
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn sanitize_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() {
        bail!("Pusta ścieżka w archiwum");
    }
    if rel.bytes().any(|b| b < 0x20) {
        bail!("Niebezpieczna ścieżka w archiwum (znaki sterujące): {}", rel);
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        bail!("Niebezpieczna ścieżka w archiwum (absolutna/UNC): {}", rel);
    }

    let mut clean = PathBuf::new();
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("Niebezpieczna ścieżka w archiwum: {}", rel);
        }
        if seg.contains(':') {
            bail!("Niebezpieczna ścieżka w archiwum (dysk/ADS): {}", rel);
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            bail!("Niebezpieczna ścieżka w archiwum (końcowa kropka/spacja): {}", rel);
        }
        if is_windows_reserved_name(seg) {
            bail!(
                "Niebezpieczna ścieżka w archiwum (nazwa zastrzeżona Windows): {}",
                rel
            );
        }
        clean.push(seg);
    }

    if clean.as_os_str().is_empty() {
        bail!("Pusta ścieżka w archiwum");
    }
    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            bail!("Niebezpieczna ścieżka w archiwum: {}", rel);
        }
    }
    Ok(clean)
}

fn read_u16(r: &mut &[u8]) -> Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32(r: &mut &[u8]) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(r: &mut &[u8]) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_i64(r: &mut &[u8]) -> Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_rel_path_rejects_zip_slip_and_windows_tricks() {
        let bad = [
            "",
            "/",
            "\\",
            "/etc/passwd",
            "\\windows\\system32",
            "../evil",
            "..\\evil",
            "dir/../../evil",
            "dir\\..\\evil",
            "dir/./file",
            "dir//file",
            "dir/",
            "dir\\",
            "C:\\evil",
            "C:/evil",
            "C:evil",
            "\\\\host\\share\\x",
            "//host/share/x",
            "file.txt:hidden_stream",
            "file\0name.txt",
            "bad\nname.txt",
            "foo ",
            "foo.",
            ".. ",
            "CON",
            "con.txt",
            "dir/NUL.bin",
            "COM1",
            "LPT9.log",
            "CON .txt",
        ];
        for p in bad {
            assert!(
                sanitize_rel_path(p).is_err(),
                "Oczekiwano odrzucenia niebezpiecznej ścieżki: {:?}",
                p
            );
        }

        let good = [
            "plik.txt",
            "a/b/c/file.bin",
            ".ukryty_plik",
            "folder ze spacją & (1)! [test]/plik $100 @#%^&+=~;,'.txt",
            "zażółć gęślą jaźń.txt",
            "日本語テスト.txt",
            "🔥🚀💀_blitz_emoji.txt",
            "console.txt",
            "file.v2.tar.gz",
        ];
        for p in good {
            assert!(
                sanitize_rel_path(p).is_ok(),
                "Oczekiwano zaakceptowania bezpiecznej ścieżki: {:?}",
                p
            );
        }
    }

    #[test]
    fn deserialize_rejects_oom_bombs_and_bad_extents() {
        // 1. Ogromny block_count przy 8 bajtach danych
        let mut raw = Vec::new();
        raw.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        assert!(FooterIndex::deserialize_versioned(&raw, FORMAT_VERSION_V2, 4 * 1024 * 1024).is_err());

        // 2. Ogromny file_count przy 8 bajtach danych
        raw.clear();
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        assert!(FooterIndex::deserialize_versioned(&raw, FORMAT_VERSION_V2, 4 * 1024 * 1024).is_err());

        // 3. Ogromny extent_count przy 1 bloku i 1 pliku
        raw.clear();
        raw.extend_from_slice(&1u32.to_le_bytes()); // block_count
        raw.extend_from_slice(&1u32.to_le_bytes()); // file_count
        raw.extend_from_slice(&32u64.to_le_bytes()); // file_offset
        raw.extend_from_slice(&10u32.to_le_bytes()); // compressed_size
        raw.extend_from_slice(&100u32.to_le_bytes()); // uncompressed_size
        raw.extend_from_slice(&0u64.to_le_bytes()); // xxh3
        raw.extend_from_slice(&5u16.to_le_bytes()); // path_len
        raw.extend_from_slice(b"a.bin");
        raw.extend_from_slice(&100u64.to_le_bytes()); // file_size
        raw.extend_from_slice(&0i64.to_le_bytes()); // mtime
        raw.extend_from_slice(&0u16.to_le_bytes()); // flags
        raw.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes()); // extent_count OOM bomb
        assert!(FooterIndex::deserialize_versioned(&raw, FORMAT_VERSION_V2, 4 * 1024 * 1024).is_err());

        // 4. Przepełnienie offset_in_block + len (u32)
        let bad_extent_idx = FooterIndex {
            blocks: vec![BlockEntry {
                file_offset: 32,
                compressed_size: 10,
                uncompressed_size: 100,
                xxh3_64: 0,
            }],
            files: vec![FileEntry {
                path: "overflow.bin".to_owned(),
                file_size: 16,
                mtime_secs: 0,
                flags: 0,
                extents: vec![FileExtent {
                    block_id: 0,
                    offset_in_block: u32::MAX - 4,
                    len: 16,
                }],
            }],
        };
        let bytes = bad_extent_idx.serialize_v2().unwrap();
        assert!(FooterIndex::deserialize_versioned(&bytes, FORMAT_VERSION_V2, 4 * 1024 * 1024).is_err());

        // 5. offset_in_block + len > uncompressed_size
        let oob_extent_idx = FooterIndex {
            blocks: vec![BlockEntry {
                file_offset: 32,
                compressed_size: 10,
                uncompressed_size: 50,
                xxh3_64: 0,
            }],
            files: vec![FileEntry {
                path: "oob.bin".to_owned(),
                file_size: 40,
                mtime_secs: 0,
                flags: 0,
                extents: vec![FileExtent {
                    block_id: 0,
                    offset_in_block: 20,
                    len: 40,
                }],
            }],
        };
        let bytes2 = oob_extent_idx.serialize_v2().unwrap();
        assert!(FooterIndex::deserialize_versioned(&bytes2, FORMAT_VERSION_V2, 4 * 1024 * 1024).is_err());

        // 6. BLZ1 z block_size=1 i dużym file_size (OOM w pętli extents)
        let mut raw_v1 = Vec::new();
        raw_v1.extend_from_slice(&1u32.to_le_bytes()); // block_count
        raw_v1.extend_from_slice(&1u32.to_le_bytes()); // file_count
        raw_v1.extend_from_slice(&32u64.to_le_bytes()); // file_offset
        raw_v1.extend_from_slice(&1u32.to_le_bytes()); // compressed_size
        raw_v1.extend_from_slice(&1u32.to_le_bytes()); // uncompressed_size
        raw_v1.extend_from_slice(&0u64.to_le_bytes()); // xxh3
        raw_v1.extend_from_slice(&5u16.to_le_bytes()); // path_len
        raw_v1.extend_from_slice(b"a.bin");
        raw_v1.extend_from_slice(&1_000_000_000u64.to_le_bytes()); // file_size
        raw_v1.extend_from_slice(&0i64.to_le_bytes()); // mtime
        raw_v1.extend_from_slice(&0u32.to_le_bytes()); // first_block_id
        raw_v1.extend_from_slice(&0u32.to_le_bytes()); // offset
        raw_v1.extend_from_slice(&0u16.to_le_bytes()); // flags
        assert!(FooterIndex::deserialize_versioned(&raw_v1, FORMAT_VERSION_V1, 1).is_err());

        // 7. Zip-slip w indeksie
        let slip_idx = FooterIndex {
            blocks: vec![],
            files: vec![FileEntry {
                path: "..\\evil.txt".to_owned(),
                file_size: 0,
                mtime_secs: 0,
                flags: 0,
                extents: vec![],
            }],
        };
        let bytes3 = slip_idx.serialize_v2().unwrap();
        assert!(FooterIndex::deserialize_versioned(&bytes3, FORMAT_VERSION_V2, 4 * 1024 * 1024).is_err());
    }

    #[test]
    fn archive_header_rejects_huge_block_size_and_bad_flags() {
        // block_size = 4 GiB
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(ARCHIVE_MAGIC_V2);
        buf[4..6].copy_from_slice(&FORMAT_VERSION_V2.to_le_bytes());
        buf[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(ArchiveHeader::read_from(&mut buf.as_slice()).is_err());

        // BLZ3 bez flagi ARCHIVE_FLAG_ENCRYPTED
        let mut buf2 = [0u8; 32];
        buf2[0..4].copy_from_slice(ARCHIVE_MAGIC_V3);
        buf2[4..6].copy_from_slice(&FORMAT_VERSION_V3.to_le_bytes());
        buf2[8..12].copy_from_slice(&(4 * 1024 * 1024u32).to_le_bytes());
        assert!(ArchiveHeader::read_from(&mut buf2.as_slice()).is_err());

        // ENCRYPT_INDEX bez ENCRYPTED
        buf2[6..8].copy_from_slice(&ARCHIVE_FLAG_ENCRYPT_INDEX.to_le_bytes());
        assert!(ArchiveHeader::read_from(&mut buf2.as_slice()).is_err());

        // Nieznane bity flag
        buf2[6..8].copy_from_slice(&(1u16 << 15).to_le_bytes());
        assert!(ArchiveHeader::read_from(&mut buf2.as_slice()).is_err());
    }
}