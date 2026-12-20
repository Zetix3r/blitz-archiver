use crate::codec::{self, CodecId};
use crate::crypto::{self, ArchiveKey, CryptoHeader, CRYPTO_HEADER_SIZE};
use crate::dedup;
use crate::entropy::{is_known_incompressible_ext, should_bypass_compression};
use crate::filter::{self, FilterId};
use crate::format::{
    sanitize_rel_path, ArchiveHeader, BlockEntry, BlockHeader, FileEntry, FooterIndex, Trailer,
    ARCHIVE_FLAG_ENCRYPTED, ARCHIVE_FLAG_ENCRYPT_INDEX, ARCHIVE_HEADER_SIZE, BLOCK_HEADER_SIZE,
    FLAG_DIR, FORMAT_VERSION_V2, FORMAT_VERSION_V3, MAX_ARCHIVE_BLOCK_SIZE, TRAILER_SIZE,
};
use crate::progress::{LiveProgress, ProgressBar};
use crate::sys::{self, PriorityMode};
use std::sync::Arc;
use anyhow::{anyhow, bail, Context, Result};
use crossbeam_channel::{bounded, unbounded, RecvTimeoutError, Sender};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};
use walkdir::WalkDir;
use xxhash_rust::xxh3::{xxh3_128, xxh3_64};

const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(40);

#[derive(Debug)]
pub struct CancelledError;

impl std::fmt::Display for CancelledError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Operacja została anulowana.")
    }
}

impl std::error::Error for CancelledError {}

pub fn is_cancelled_err(err: &anyhow::Error) -> bool {
    err.downcast_ref::<CancelledError>().is_some()
}

#[inline(always)]
fn check_cancelled(live: Option<&LiveProgress>) -> bool {
    live.is_some_and(|l| l.is_cancelled())
}

const STREAM_BUF_SIZE: usize = 4 * 1024 * 1024; // 4 MiB bufor strumieniowy FastCDC (działa nawet na plikach 50 GB!)
const SMALL_FILE_DEDUP_MIN: u64 = 256;
const SMALL_FILE_MAX: u64 = 16 * 1024;

// Progi i limity dla szybkiego, bez-VDL zapisu wielkich plików podczas rozpakowywania
const PREALLOC_THRESHOLD: u64 = 64 * 1024;
const SPARSE_VDL_THRESHOLD: u64 = 256 * 1024;
const DEFER_PER_FILE_MAX: u64 = 16 * 1024 * 1024;
const DEFER_GLOBAL_MAX: u64 = 64 * 1024 * 1024;
const COALESCE_THRESHOLD: usize = 256 * 1024;
const COALESCE_MAX: usize = 2 * 1024 * 1024;
const MAX_OPEN_MULTI_HANDLES: usize = 256;
const UNPACK_INFLIGHT_RAM_BUDGET: usize = 768 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct PackEncryption<'a> {
    pub password: &'a str,
    pub encrypt_names: bool,
}

#[derive(Clone)]
pub enum ArchiveAuth<'a> {
    None,
    Password(&'a str),
    Key(Arc<ArchiveKey>),
}

#[derive(Debug, Clone)]
pub struct ArchiveMeta {
    pub header: ArchiveHeader,
    pub crypto: Option<CryptoHeader>,
}

pub struct PackStats {
    pub files: usize,
    pub blocks: usize,
    pub block_mb: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub dedup_hits: u64,
    pub filter_counts: [usize; 7],
    pub encrypted: bool,
    pub encrypted_names: bool,
}

pub struct UnpackStats {
    pub files: usize,
    pub blocks: usize,
    pub restored_bytes: u64,
}

pub struct ExtractStats {
    pub matched_files: usize,
    pub blocks_read: usize,
    pub total_blocks: usize,
    pub restored_bytes: u64,
}

struct ScannedItem {
    abs_path: PathBuf,
    rel_path: String,
    ext_lower: String,
    incompressible_ext: bool,
    size: u64,
    mtime_secs: i64,
    is_dir: bool,
}

struct RawBlock {
    block_id: u32,
    data: Vec<u8>,
    force_store: bool,
}

struct CompressedBlock {
    block_id: u32,
    uncompressed_size: u32,
    codec_id: u8,
    filter_id: u8,
    xxh3_64: u64,
    payload: Vec<u8>,
}

struct EncodedBlockJob {
    block_id: u32,
    header: BlockHeader,
    payload: Vec<u8>,
}

#[derive(Clone, Copy)]
struct WriteTarget {
    file_idx: usize,
    file_offset: u64,
    block_offset: u32,
    len: u32,
}

struct ReaderResult {
    file_entries: Vec<FileEntry>,
    block_count: u32,
    dedup_saved_bytes: u64,
    dedup_hits: u64,
}

fn auto_block_size(total_raw_bytes: u64, total_files: usize, level: u8) -> usize {
    const MIB: u64 = 1024 * 1024;
    // Dla pojedynczego pliku na L3/L4 obejmij cały plik w jednym oknie (do 16 MiB),
    // natomiast dla folderów zachowaj 4/8/16 MiB dla lepszego doboru filtrów per-blok i pełnej równoległości!
    if level >= 3 && total_files == 1 && total_raw_bytes > 4 * MIB && total_raw_bytes <= 16 * MIB {
        return if total_raw_bytes <= 8 * MIB {
            8 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        };
    }
    if total_raw_bytes <= 300 * MIB {
        4 * 1024 * 1024
    } else if total_raw_bytes <= 900 * MIB {
        8 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    }
}

struct PermittedRawSender<'a> {
    tx: Sender<RawBlock>,
    permits: crossbeam_channel::Receiver<()>,
    abort: &'a AtomicBool,
    live: Option<&'a LiveProgress>,
}

impl<'a> PermittedRawSender<'a> {
    #[inline]
    fn send(&self, blk: RawBlock) -> bool {
        loop {
            if self.abort.load(Ordering::Relaxed) || check_cancelled(self.live) {
                return false;
            }
            match self.permits.recv_timeout(CANCEL_POLL_INTERVAL) {
                Ok(()) => break,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
        if self.abort.load(Ordering::Relaxed) || check_cancelled(self.live) {
            return false;
        }
        self.tx.send(blk).is_ok()
    }
}

enum PackCompMsg {
    Block(CompressedBlock),
    Abort,
}

/// Zapisuje unikalny kawałek bajtów do bieżącego bloku Mini-Solid (wysyłając blok gdy się zapełni).
#[inline]
fn append_to_solid_block(
    chunk: &[u8],
    item_force_store: bool,
    block_size: usize,
    current_buf: &mut Vec<u8>,
    current_force_store: &mut bool,
    next_block_id: &mut u32,
    raw_tx: &PermittedRawSender<'_>,
) -> Option<(u32, u32)> {
    if !current_buf.is_empty()
        && (current_buf.len() + chunk.len() > block_size || *current_force_store != item_force_store)
    {
        let data = std::mem::replace(current_buf, Vec::with_capacity(block_size));
        if !raw_tx.send(RawBlock {
            block_id: *next_block_id,
            data,
            force_store: *current_force_store,
        }) {
            return None;
        }
        *next_block_id += 1;
    }

    if current_buf.is_empty() {
        *current_force_store = item_force_store;
    }

    let offset = current_buf.len() as u32;
    let bid = *next_block_id;
    current_buf.extend_from_slice(chunk);
    Some((bid, offset))
}

pub fn pack(
    input_path: &Path,
    output_path: &Path,
    block_size_opt: Option<usize>,
    threads: usize,
    level: u8,
    use_filters: bool,
    use_dedup: bool,
    force_store_all: bool,
    show_progress: bool,
    encryption: Option<PackEncryption<'_>>,
) -> Result<PackStats> {
    pack_with_hook(
        input_path,
        output_path,
        block_size_opt,
        threads,
        level,
        use_filters,
        use_dedup,
        force_store_all,
        show_progress,
        PriorityMode::Turbo,
        None,
        encryption,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pack_with_hook(
    input_path: &Path,
    output_path: &Path,
    block_size_opt: Option<usize>,
    threads: usize,
    level: u8,
    use_filters: bool,
    use_dedup: bool,
    force_store_all: bool,
    show_progress: bool,
    thread_mode: PriorityMode,
    live: Option<Arc<LiveProgress>>,
    encryption: Option<PackEncryption<'_>>,
) -> Result<PackStats> {
    let inputs = [input_path.to_path_buf()];
    pack_many_with_hook(
        &inputs,
        output_path,
        block_size_opt,
        threads,
        level,
        use_filters,
        use_dedup,
        force_store_all,
        show_progress,
        thread_mode,
        live,
        encryption,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pack_many_with_hook(
    input_paths: &[PathBuf],
    output_path: &Path,
    block_size_opt: Option<usize>,
    threads: usize,
    level: u8,
    use_filters: bool,
    use_dedup: bool,
    force_store_all: bool,
    show_progress: bool,
    thread_mode: PriorityMode,
    live: Option<Arc<LiveProgress>>,
    encryption: Option<PackEncryption<'_>>,
) -> Result<PackStats> {
    let live_ref = live.as_deref();
    if check_cancelled(live_ref) {
        return Err(CancelledError.into());
    }
    if input_paths.is_empty() {
        bail!("Nie podano żadnych plików ani folderów do spakowania.");
    }
    for p in input_paths {
        if !p.exists() {
            bail!("Ścieżka wejściowa nie istnieje: {}", p.display());
        }
    }

    let items = scan_and_sort_many(input_paths, output_path, live_ref)?;
    if check_cancelled(live_ref) {
        return Err(CancelledError.into());
    }
    let total_raw_bytes: u64 = items.iter().map(|i| i.size).sum();
    let total_files = items.iter().filter(|i| !i.is_dir).count();
    let block_size =
        block_size_opt.unwrap_or_else(|| auto_block_size(total_raw_bytes, total_files, level));
    if block_size == 0 || block_size > MAX_ARCHIVE_BLOCK_SIZE as usize {
        bail!(
            "Nieprawidłowy rozmiar bloku: {} (dozwolone 1..={} B)",
            block_size,
            MAX_ARCHIVE_BLOCK_SIZE
        );
    }

    let (archive_header, crypto_header, archive_key, encrypt_names) =
        if let Some(enc) = encryption {
            let mut flags = ARCHIVE_FLAG_ENCRYPTED;
            if enc.encrypt_names {
                flags |= ARCHIVE_FLAG_ENCRYPT_INDEX;
            }
            let hdr = ArchiveHeader {
                version: FORMAT_VERSION_V3,
                flags,
                block_size: block_size as u32,
            };
            let (key, chdr) = ArchiveKey::create_new(enc.password, &hdr.aad_bytes())?;
            (hdr, Some(chdr), Some(Arc::new(key)), enc.encrypt_names)
        } else {
            (
                ArchiveHeader {
                    version: FORMAT_VERSION_V2,
                    flags: 0,
                    block_size: block_size as u32,
                },
                None,
                None,
                false,
            )
        };

    if check_cancelled(live_ref) {
        return Err(CancelledError.into());
    }

    let out_file = File::create(output_path)
        .with_context(|| format!("Nie można utworzyć archiwum {}", output_path.display()))?;

    let pack_result = (|| -> Result<PackStats> {
        let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, out_file);

        archive_header.write_to(&mut writer)?;
        let mut current_offset = ARCHIVE_HEADER_SIZE;
        if let Some(ref chdr) = crypto_header {
            chdr.write_to(&mut writer)?;
            current_offset += CRYPTO_HEADER_SIZE;
        }

        let progress = ProgressBar::start(total_raw_bytes, "PAKOWANIE   ", show_progress, live.clone());

        let abort = AtomicBool::new(false);
        let max_pack_inflight = (UNPACK_INFLIGHT_RAM_BUDGET / block_size.max(64 * 1024))
            .clamp(4, (threads * 2).max(4));
        let (pack_permit_tx, pack_permit_rx) = bounded::<()>(max_pack_inflight);
        for _ in 0..max_pack_inflight {
            let _ = pack_permit_tx.send(());
        }
        let (raw_tx_inner, raw_rx) = unbounded::<RawBlock>();
        let raw_tx = PermittedRawSender {
            tx: raw_tx_inner,
            permits: pack_permit_rx,
            abort: &abort,
            live: live_ref,
        };
        let (comp_tx, comp_rx) = unbounded::<PackCompMsg>();

        let mut block_entries_opt: Vec<Option<BlockEntry>> = Vec::new();
        let mut filter_counts = [0usize; 7];

        let reader_res = std::thread::scope(|s| -> Result<ReaderResult> {
            let prog_ref = &progress;
            let abort_ref = &abort;

            // 1. Wątek czytający + Globalna Deduplikacja FastCDC (xxh3_128 + Gear Hash)
            let reader_handle = s.spawn(move || -> Result<ReaderResult> {
                sys::apply_thread_priority(thread_mode);
                let mut file_entries = Vec::with_capacity(items.len());
                let mut next_block_id = 0u32;
                let mut current_buf: Vec<u8> = Vec::with_capacity(block_size);
                let mut current_force_store = false;

                // Globalny słownik kawałków dla całego archiwum (128-bitowy hash XXH3 -> lokalizacja)
                let mut seen_chunks: HashMap<u128, (u32, u32, u32)> = if use_dedup {
                    HashMap::with_capacity((total_raw_bytes / 40_000).clamp(1024, 512_000) as usize)
                } else {
                    HashMap::new()
                };
                let mut stream_buf = if use_dedup {
                    vec![0u8; STREAM_BUF_SIZE]
                } else {
                    Vec::new()
                };
                let mut small_scratch = Vec::with_capacity(SMALL_FILE_MAX as usize);
                let mut dedup_saved_bytes = 0u64;
                let mut dedup_hits = 0u64;

                for item in &items {
                    if abort_ref.load(Ordering::Relaxed) || check_cancelled(live_ref) {
                        abort_ref.store(true, Ordering::Relaxed);
                        break;
                    }

                    if item.is_dir {
                        file_entries.push(FileEntry {
                            path: item.rel_path.clone(),
                            file_size: 0,
                            mtime_secs: item.mtime_secs,
                            flags: FLAG_DIR,
                            extents: Vec::new(),
                        });
                        continue;
                    }

                    if item.size == 0 {
                        file_entries.push(FileEntry {
                            path: item.rel_path.clone(),
                            file_size: 0,
                            mtime_secs: item.mtime_secs,
                            flags: 0,
                            extents: Vec::new(),
                        });
                        continue;
                    }

                    let item_force_store = force_store_all || item.incompressible_ext;
                    let mut fe = FileEntry {
                        path: item.rel_path.clone(),
                        file_size: item.size,
                        mtime_secs: item.mtime_secs,
                        flags: 0,
                        extents: Vec::new(),
                    };

                    if use_dedup && item.size > SMALL_FILE_MAX {
                        // Strumieniowe FastCDC (tylko 4 MiB RAM niezależnie od rozmiaru pliku!)
                        let mut f = sys::open_sequential_read(&item.abs_path)
                            .with_context(|| format!("Błąd odczytu {}", item.abs_path.display()))?;
                        let mut valid = 0usize;
                        let mut eof = false;

                        'stream: loop {
                            if abort_ref.load(Ordering::Relaxed) || check_cancelled(live_ref) {
                                abort_ref.store(true, Ordering::Relaxed);
                                break;
                            }
                            if !eof && valid < dedup::MAX_CHUNK {
                                while valid < stream_buf.len() {
                                    let n = f.read(&mut stream_buf[valid..])?;
                                    if n == 0 {
                                        eof = true;
                                        break;
                                    }
                                    valid += n;
                                }
                            }
                            if valid == 0 {
                                break;
                            }

                            let mut pos = 0usize;
                            while pos < valid {
                                if !eof && (valid - pos) < dedup::MAX_CHUNK {
                                    break;
                                }
                                let clen = dedup::next_chunk_len(&stream_buf[pos..valid]);
                                let chunk = &stream_buf[pos..pos + clen];
                                let h128 = xxh3_128(chunk);

                                if let Some(&(ebid, eoff, elen)) = seen_chunks.get(&h128) {
                                    if elen == clen as u32 {
                                        fe.push_extent(ebid, eoff, elen);
                                        dedup_saved_bytes += clen as u64;
                                        dedup_hits += 1;
                                        prog_ref.add(clen as u64);
                                        prog_ref.add_dedup(clen as u64);
                                        pos += clen;
                                        continue;
                                    }
                                }

                                if let Some((bid, off)) = append_to_solid_block(
                                    chunk,
                                    item_force_store,
                                    block_size,
                                    &mut current_buf,
                                    &mut current_force_store,
                                    &mut next_block_id,
                                    &raw_tx,
                                ) {
                                    seen_chunks.insert(h128, (bid, off, clen as u32));
                                    fe.push_extent(bid, off, clen as u32);
                                } else {
                                    break 'stream;
                                }

                                pos += clen;
                            }

                            if pos < valid {
                                stream_buf.copy_within(pos..valid, 0);
                                valid -= pos;
                            } else {
                                valid = 0;
                            }
                        }
                    } else if item.size <= SMALL_FILE_MAX {
                        // Mały plik (<= 16 KiB) — deduplikacja całego pliku bez narzutu FastCDC!
                        let size = item.size as usize;
                        small_scratch.resize(size, 0);
                        let mut f = File::open(&item.abs_path)
                            .with_context(|| format!("Błąd odczytu {}", item.abs_path.display()))?;
                        f.read_exact(&mut small_scratch)?;

                        let mut matched = false;
                        let mut h128 = 0u128;
                        if use_dedup && item.size >= SMALL_FILE_DEDUP_MIN {
                            h128 = xxh3_128(&small_scratch);
                            if let Some(&(ebid, eoff, elen)) = seen_chunks.get(&h128) {
                                if elen == size as u32 {
                                    fe.push_extent(ebid, eoff, elen);
                                    dedup_saved_bytes += item.size;
                                    dedup_hits += 1;
                                    prog_ref.add(item.size);
                                    prog_ref.add_dedup(item.size);
                                    matched = true;
                                }
                            }
                        }

                        if !matched {
                            if let Some((bid, off)) = append_to_solid_block(
                                &small_scratch,
                                item_force_store,
                                block_size,
                                &mut current_buf,
                                &mut current_force_store,
                                &mut next_block_id,
                                &raw_tx,
                            ) {
                                if use_dedup && item.size >= SMALL_FILE_DEDUP_MIN {
                                    seen_chunks.insert(h128, (bid, off, size as u32));
                                }
                                fe.push_extent(bid, off, size as u32);
                            } else {
                                break;
                            }
                        }
                    } else {
                        // Tryb --no-dedup dla plików > 16 KiB
                        let mut f = sys::open_sequential_read(&item.abs_path)
                            .with_context(|| format!("Błąd odczytu {}", item.abs_path.display()))?;
                        if item.size > block_size as u64 {
                            if !current_buf.is_empty() {
                                let data =
                                    std::mem::replace(&mut current_buf, Vec::with_capacity(block_size));
                                if !raw_tx.send(RawBlock {
                                    block_id: next_block_id,
                                    data,
                                    force_store: current_force_store,
                                }) {
                                    break;
                                }
                                next_block_id += 1;
                            }
                            let mut remaining = item.size;
                            while remaining > 0 {
                                if abort_ref.load(Ordering::Relaxed) || check_cancelled(live_ref) {
                                    abort_ref.store(true, Ordering::Relaxed);
                                    break;
                                }
                                let to_read = remaining.min(block_size as u64) as usize;
                                let mut chunk = vec![0u8; to_read];
                                f.read_exact(&mut chunk)?;
                                let bid = next_block_id;
                                if !raw_tx.send(RawBlock {
                                    block_id: bid,
                                    data: chunk,
                                    force_store: item_force_store,
                                }) {
                                    break;
                                }
                                fe.push_extent(bid, 0, to_read as u32);
                                next_block_id += 1;
                                remaining -= to_read as u64;
                            }
                        } else {
                            let size = item.size as usize;
                            let mut buf = vec![0u8; size];
                            f.read_exact(&mut buf)?;
                            if let Some((bid, off)) = append_to_solid_block(
                                &buf,
                                item_force_store,
                                block_size,
                                &mut current_buf,
                                &mut current_force_store,
                                &mut next_block_id,
                                &raw_tx,
                            ) {
                                fe.push_extent(bid, off, size as u32);
                            } else {
                                break;
                            }
                        }
                    }

                    file_entries.push(fe);
                }

                if !current_buf.is_empty()
                    && !abort_ref.load(Ordering::Relaxed)
                    && !check_cancelled(live_ref)
                {
                    if raw_tx.send(RawBlock {
                        block_id: next_block_id,
                        data: current_buf,
                        force_store: current_force_store,
                    }) {
                        next_block_id += 1;
                    }
                }

                drop(raw_tx);
                Ok(ReaderResult {
                    file_entries,
                    block_count: next_block_id,
                    dedup_saved_bytes,
                    dedup_hits,
                })
            });

            // 2. Pula wątków kompresujących (Filtry + BlitzV3 AVX2 + opcjonalny AES-256-GCM)
            let mut worker_handles = Vec::with_capacity(threads);
            for _ in 0..threads {
                let rx = raw_rx.clone();
                let tx = comp_tx.clone();
                let abort_w = &abort;
                let key_w = archive_key.clone();
                worker_handles.push(s.spawn(move || -> Result<()> {
                    sys::apply_thread_priority(thread_mode);
                    for raw in rx {
                        if abort_w.load(Ordering::Relaxed) || check_cancelled(live_ref) {
                            abort_w.store(true, Ordering::Relaxed);
                            let _ = tx.send(PackCompMsg::Abort);
                            break;
                        }
                        let uncompressed_size = raw.data.len() as u32;
                        let hash = if key_w.is_some() {
                            0u64
                        } else {
                            xxh3_64(&raw.data)
                        };

                        let (codec_id, filter_id, mut payload) = if raw.force_store {
                            (CodecId::Store, FilterId::None, raw.data)
                        } else {
                            let chosen_filter = if use_filters && level >= 2 {
                                filter::auto_select_filter_for_level(&raw.data, level)
                            } else {
                                FilterId::None
                            };

                            if abort_w.load(Ordering::Relaxed) || check_cancelled(live_ref) {
                                abort_w.store(true, Ordering::Relaxed);
                                let _ = tx.send(PackCompMsg::Abort);
                                break;
                            }

                            if chosen_filter == FilterId::None {
                                let skip = should_bypass_compression(&raw.data);
                                let (cid, pl) = codec::compress_block(&raw.data, skip, level);
                                (cid, FilterId::None, pl)
                            } else {
                                let filtered = filter::apply_filter(chosen_filter, &raw.data);
                                let (cid, pl) = codec::compress_block(&filtered, false, level);
                                if cid == CodecId::Store {
                                    (CodecId::Store, FilterId::None, raw.data)
                                } else {
                                    (cid, chosen_filter, pl)
                                }
                            }
                        };

                        if abort_w.load(Ordering::Relaxed) || check_cancelled(live_ref) {
                            abort_w.store(true, Ordering::Relaxed);
                            let _ = tx.send(PackCompMsg::Abort);
                            break;
                        }

                        if let Some(ref k) = key_w {
                            let aad = crypto::build_block_aad(
                                raw.block_id,
                                uncompressed_size,
                                codec_id as u8,
                                filter_id as u8,
                                0,
                            );
                            payload = match k.encrypt_block(raw.block_id, &aad, &payload) {
                                Ok(ct) => ct,
                                Err(e) => {
                                    abort_w.store(true, Ordering::Relaxed);
                                    let _ = tx.send(PackCompMsg::Abort);
                                    return Err(e);
                                }
                            };
                        }

                        if tx
                            .send(PackCompMsg::Block(CompressedBlock {
                                block_id: raw.block_id,
                                uncompressed_size,
                                codec_id: codec_id as u8,
                                filter_id: filter_id as u8,
                                xxh3_64: hash,
                                payload,
                            }))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(())
                }));
            }

            drop(raw_rx);
            drop(comp_tx);

            // 3. Wątek zapisujący w ściśle rosnącej kolejności block_id (0, 1, 2, ... -> 100% sekwencyjny odczyt przy unpack!)
            let mut write_err: Option<anyhow::Error> = None;
            let mut pending_comp: BTreeMap<u32, CompressedBlock> = BTreeMap::new();
            let mut next_write_id = 0u32;

            'pack_write: loop {
                if check_cancelled(live_ref) {
                    abort.store(true, Ordering::Relaxed);
                    break 'pack_write;
                }
                let msg = match comp_rx.recv_timeout(CANCEL_POLL_INTERVAL) {
                    Ok(m) => m,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break 'pack_write,
                };
                let cb = match msg {
                    PackCompMsg::Block(b) => b,
                    PackCompMsg::Abort => break 'pack_write,
                };
                pending_comp.insert(cb.block_id, cb);

                while let Some(cb) = pending_comp.remove(&next_write_id) {
                    if check_cancelled(live_ref) {
                        abort.store(true, Ordering::Relaxed);
                        break 'pack_write;
                    }
                    if (cb.filter_id as usize) < filter_counts.len() {
                        filter_counts[cb.filter_id as usize] += 1;
                    }

                    let header = BlockHeader {
                        uncompressed_size: cb.uncompressed_size,
                        compressed_size: cb.payload.len() as u32,
                        codec_id: cb.codec_id,
                        filter_id: cb.filter_id,
                        flags: 0,
                        xxh3_64: cb.xxh3_64,
                        block_id: cb.block_id,
                    };

                    if let Err(e) = header.write_to(&mut writer).and_then(|_| {
                        writer.write_all(&cb.payload)?;
                        Ok(())
                    }) {
                        abort.store(true, Ordering::Relaxed);
                        write_err = Some(e);
                        break 'pack_write;
                    }

                    progress.add(cb.uncompressed_size as u64);

                    let id = cb.block_id as usize;
                    if id >= block_entries_opt.len() {
                        block_entries_opt.resize(id + 1, None);
                    }
                    block_entries_opt[id] = Some(BlockEntry {
                        file_offset: current_offset,
                        compressed_size: cb.payload.len() as u32,
                        uncompressed_size: cb.uncompressed_size,
                        xxh3_64: cb.xxh3_64,
                    });

                    current_offset += BLOCK_HEADER_SIZE + cb.payload.len() as u64;
                    next_write_id += 1;
                    let _ = pack_permit_tx.send(());
                }
            }
            drop(pack_permit_tx);

            let r_res = reader_handle
                .join()
                .map_err(|_| anyhow!("Panika w wątku czytającym"))?;
            for h in worker_handles {
                h.join().map_err(|_| anyhow!("Panika w wątku roboczym"))??;
            }

            if check_cancelled(live_ref) {
                return Err(CancelledError.into());
            }
            if let Some(e) = write_err {
                return Err(e);
            }
            r_res
        })?;

        progress.finish();

        if check_cancelled(live_ref) {
            return Err(CancelledError.into());
        }

        if block_entries_opt.len() != reader_res.block_count as usize {
            bail!(
                "Brakujące bloki podczas zapisu: zapisano {}, oczekiwano {}",
                block_entries_opt.len(),
                reader_res.block_count
            );
        }

        let blocks: Vec<BlockEntry> = block_entries_opt
            .into_iter()
            .map(|opt| opt.ok_or_else(|| anyhow!("Brakujący wpis bloku w tabeli")))
            .collect::<Result<_>>()?;

        let footer = FooterIndex {
            blocks,
            files: reader_res.file_entries,
        };
        let mut index_bytes = footer.serialize_v2()?;
        if encrypt_names {
            if let Some(ref k) = archive_key {
                index_bytes = k.encrypt_index(reader_res.block_count, &index_bytes)?;
            }
        }
        let index_hash = xxh3_64(&index_bytes);
        let index_offset = current_offset;

        writer.write_all(&index_bytes)?;
        let trailer = Trailer {
            index_offset,
            index_size: index_bytes.len() as u64,
            index_xxh3_64: index_hash,
            block_count: reader_res.block_count,
        };
        trailer.write_to(&mut writer)?;
        writer.flush()?;

        let archive_bytes = index_offset + index_bytes.len() as u64 + TRAILER_SIZE;

        Ok(PackStats {
            files: total_files,
            blocks: reader_res.block_count as usize,
            block_mb: block_size / (1024 * 1024),
            raw_bytes: total_raw_bytes,
            archive_bytes,
            dedup_saved_bytes: reader_res.dedup_saved_bytes,
            dedup_hits: reader_res.dedup_hits,
            filter_counts,
            encrypted: archive_key.is_some(),
            encrypted_names: encrypt_names,
        })
    })();

    if pack_result.is_err() {
        let _ = fs::remove_file(output_path);
    }
    pack_result
}

/// Szybki odczyt samego nagłówka (< 0.05 ms), pozwala rozpoznać szyfrowanie przed podaniem hasła.
pub fn inspect_archive_header(archive_path: &Path) -> Result<ArchiveMeta> {
    let mut file = File::open(archive_path)
        .with_context(|| format!("Nie można otworzyć archiwum {}", archive_path.display()))?;
    let total_len = file.metadata()?.len();
    if total_len < ARCHIVE_HEADER_SIZE + TRAILER_SIZE {
        bail!("Plik jest za mały na poprawne archiwum BLZ");
    }
    let header = ArchiveHeader::read_from(&mut file)?;
    let crypto = if header.is_encrypted() {
        if total_len < ARCHIVE_HEADER_SIZE + CRYPTO_HEADER_SIZE + TRAILER_SIZE {
            bail!("Plik jest za mały na poprawne zaszyfrowane archiwum BLZ3");
        }
        Some(CryptoHeader::read_from(&mut file)?)
    } else {
        None
    };
    Ok(ArchiveMeta { header, crypto })
}

/// Wyprowadza i weryfikuje klucz AES-256-GCM dla zaszyfrowanego archiwum.
pub fn unlock_archive_key(
    archive_path: &Path,
    password: &str,
) -> Result<(ArchiveMeta, Arc<ArchiveKey>)> {
    let meta = inspect_archive_header(archive_path)?;
    let chdr = meta
        .crypto
        .as_ref()
        .ok_or_else(|| anyhow!("To archiwum nie jest zaszyfrowane."))?;
    let key = ArchiveKey::unlock(password, &meta.header.aad_bytes(), chdr)?;
    Ok((meta, Arc::new(key)))
}

fn resolve_key(meta: &ArchiveMeta, auth: ArchiveAuth<'_>) -> Result<Option<Arc<ArchiveKey>>> {
    if !meta.header.is_encrypted() {
        return Ok(None);
    }
    let chdr = meta
        .crypto
        .as_ref()
        .ok_or_else(|| anyhow!("Brak nagłówka kryptograficznego w zaszyfrowanym archiwum"))?;
    match auth {
        ArchiveAuth::Key(k) => Ok(Some(k)),
        ArchiveAuth::Password(pw) => {
            let key = ArchiveKey::unlock(pw, &meta.header.aad_bytes(), chdr)?;
            Ok(Some(Arc::new(key)))
        }
        ArchiveAuth::None => Ok(None),
    }
}

pub fn read_archive_index(
    archive_path: &Path,
    auth: ArchiveAuth<'_>,
) -> Result<(ArchiveMeta, FooterIndex, Option<Arc<ArchiveKey>>)> {
    let (meta, index, key, _, _) = read_archive_index_inner(archive_path, auth)?;
    Ok((meta, index, key))
}

fn read_archive_index_inner(
    archive_path: &Path,
    auth: ArchiveAuth<'_>,
) -> Result<(ArchiveMeta, FooterIndex, Option<Arc<ArchiveKey>>, u64, u64)> {
    let mut file = File::open(archive_path)
        .with_context(|| format!("Nie można otworzyć archiwum {}", archive_path.display()))?;
    let total_len = file.metadata()?.len();
    if total_len < ARCHIVE_HEADER_SIZE + TRAILER_SIZE {
        bail!("Plik jest za mały na poprawne archiwum BLZ");
    }

    let header = ArchiveHeader::read_from(&mut file)?;
    let data_start = ARCHIVE_HEADER_SIZE
        + if header.is_encrypted() {
            CRYPTO_HEADER_SIZE
        } else {
            0
        };
    let crypto = if header.is_encrypted() {
        if total_len < data_start + TRAILER_SIZE {
            bail!("Plik jest za mały na poprawne zaszyfrowane archiwum BLZ3");
        }
        Some(CryptoHeader::read_from(&mut file)?)
    } else {
        None
    };
    let meta = ArchiveMeta { header, crypto };
    let key = resolve_key(&meta, auth)?;

    if meta.header.has_encrypted_index() && key.is_none() {
        bail!("Archiwum ma zaszyfrowane nazwy plików. Podaj hasło.");
    }

    let trailer_pos = total_len - TRAILER_SIZE;
    file.seek(SeekFrom::Start(trailer_pos))?;
    let trailer = Trailer::read_from(&mut file)?;

    let index_end = trailer
        .index_offset
        .checked_add(trailer.index_size)
        .ok_or_else(|| anyhow!("Uszkodzony indeks archiwum (przepełnienie granic)"))?;
    if trailer.index_offset < data_start || index_end != trailer_pos {
        bail!("Uszkodzony indeks archiwum (nieprawidłowe granice)");
    }
    if meta.header.has_encrypted_index() && trailer.index_size < crypto::GCM_TAG_SIZE as u64 {
        bail!("Uszkodzony zaszyfrowany indeks archiwum (za mały rozmiar)");
    }
    let index_size_usize = usize::try_from(trailer.index_size)
        .map_err(|_| anyhow!("Indeks archiwum przekracza dostępną przestrzeń adresową"))?;

    file.seek(SeekFrom::Start(trailer.index_offset))?;
    let mut index_bytes = vec![0u8; index_size_usize];
    file.read_exact(&mut index_bytes)?;

    let actual_hash = xxh3_64(&index_bytes);
    if actual_hash != trailer.index_xxh3_64 {
        bail!("Uszkodzony indeks archiwum (błędna suma kontrolna XXH3)");
    }

    if meta.header.has_encrypted_index() {
        let k = key
            .as_ref()
            .ok_or_else(|| anyhow!("Archiwum ma zaszyfrowane nazwy plików. Podaj hasło."))?;
        index_bytes = k.decrypt_index(trailer.block_count, &index_bytes)?;
    }

    let index = FooterIndex::deserialize_versioned(
        &index_bytes,
        meta.header.version,
        meta.header.block_size as u64,
    )?;
    if index.blocks.len() != trailer.block_count as usize {
        bail!("Niespójna liczba bloków między indeksem a stopką");
    }

    // Weryfikacja granic i braku nakładania się wszystkich bloków względem sekcji danych
    let max_block_uncomp = (meta.header.block_size as u64).max(dedup::MAX_CHUNK as u64);
    let mut order: Vec<usize> = (0..index.blocks.len()).collect();
    order.sort_unstable_by_key(|&bid| index.blocks[bid].file_offset);
    let mut prev_end = data_start;
    for bid in order {
        let b = &index.blocks[bid];
        if b.uncompressed_size == 0 || (b.uncompressed_size as u64) > max_block_uncomp {
            bail!(
                "Uszkodzony indeks: nieprawidłowy rozmiar nieskompresowany bloku #{} ({})",
                bid,
                b.uncompressed_size
            );
        }
        if meta.header.is_encrypted() && (b.compressed_size as usize) < crypto::GCM_TAG_SIZE {
            bail!("Uszkodzony indeks: za mały zaszyfrowany blok #{}", bid);
        }
        if b.file_offset < data_start {
            bail!(
                "Uszkodzony indeks: offset bloku #{} wskazuje na nagłówek archiwum",
                bid
            );
        }
        let block_end = b
            .file_offset
            .checked_add(BLOCK_HEADER_SIZE)
            .and_then(|v| v.checked_add(b.compressed_size as u64))
            .ok_or_else(|| anyhow!("Uszkodzony indeks: przepełnienie granic bloku #{}", bid))?;
        if block_end > trailer.index_offset {
            bail!(
                "Uszkodzony indeks: blok #{} wykracza poza dane archiwum",
                bid
            );
        }
        if b.file_offset < prev_end {
            bail!("Uszkodzony indeks: bloki nakładają się na siebie (#{})", bid);
        }
        prev_end = block_end;
    }

    Ok((meta, index, key, data_start, trailer.index_offset))
}

fn read_and_validate_block(
    reader: &mut (impl Read + Seek),
    cur_pos: &mut u64,
    bid: usize,
    entry: &BlockEntry,
    data_start: u64,
    data_end: u64,
    is_encrypted: bool,
) -> Result<EncodedBlockJob> {
    let bid_u32 =
        u32::try_from(bid).map_err(|_| anyhow!("Nieprawidłowy indeks bloku: {}", bid))?;
    if entry.file_offset < data_start {
        bail!("Uszkodzony offset bloku #{} (wskazuje na nagłówek)", bid);
    }
    let block_end = entry
        .file_offset
        .checked_add(BLOCK_HEADER_SIZE)
        .and_then(|v| v.checked_add(entry.compressed_size as u64))
        .ok_or_else(|| anyhow!("Przepełnienie granic bloku #{}", bid))?;
    if block_end > data_end {
        bail!(
            "Uszkodzone granice bloku #{} (wykracza poza dane archiwum)",
            bid
        );
    }
    if is_encrypted && (entry.compressed_size as usize) < crypto::GCM_TAG_SIZE {
        bail!("Uszkodzony rozmiar zaszyfrowanego bloku #{}", bid);
    }

    if *cur_pos != entry.file_offset {
        reader.seek(SeekFrom::Start(entry.file_offset))?;
        *cur_pos = entry.file_offset;
    }

    let bh = BlockHeader::read_from(reader)?;
    if bh.block_id != bid_u32 {
        bail!(
            "Niespójny block_id w nagłówku bloku #{} (znaleziono {})",
            bid,
            bh.block_id
        );
    }
    if bh.compressed_size != entry.compressed_size {
        bail!(
            "Niespójny compressed_size w nagłówku bloku #{} ({} != {})",
            bid,
            bh.compressed_size,
            entry.compressed_size
        );
    }
    if bh.uncompressed_size != entry.uncompressed_size {
        bail!(
            "Niespójny uncompressed_size w nagłówku bloku #{} ({} != {})",
            bid,
            bh.uncompressed_size,
            entry.uncompressed_size
        );
    }
    if bh.xxh3_64 != entry.xxh3_64 {
        bail!("Niespójna suma kontrolna xxh3_64 w nagłówku bloku #{}", bid);
    }
    // Walidacja identyfikatorów przed alokacją bufora payload
    let _ = CodecId::from_u8(bh.codec_id)?;
    let _ = FilterId::from_u8(bh.filter_id)?;

    let mut payload = vec![0u8; entry.compressed_size as usize];
    reader.read_exact(&mut payload)?;
    *cur_pos = block_end;

    Ok(EncodedBlockJob {
        block_id: bid_u32,
        header: bh,
        payload,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MultiFileMode {
    /// Plik jednofragmentowy (zapisywany równolegle bezpośrednio w wątkach roboczych) lub pusty/katalog.
    None,
    /// Wieloblokowy plik zapisywany w `read_order` ściśle sekwencyjnie (0 -> EOF):
    /// `FileAllocationInfo` bez `set_len` -> zero fragmentacji i ZERO pułapki NTFS VDL!
    Sequential,
    /// Plik z niewielkimi skokami dedup (<= 16 MiB na plik / <= 64 MiB globalnie):
    /// przedwczesne fragmenty czekają w RAM, a plik zapisywany jest w 100% sekwencyjnie
    /// z `FileAllocationInfo` (ZERO sparse, ZERO fragmentacji, ZERO pułapki VDL!).
    DeferredSequential,
    /// Wieloblokowy plik z dużym rozrzutem dedup (> 16 MiB poza kolejnością):
    /// `FSCTL_SET_SPARSE(true)` + `set_len` -> ZERO synchronicznego zerowania VDL na SSD,
    /// a zdjęcie flagi `FSCTL_SET_SPARSE(false)` odbywa się asynchronicznie w wątku finalizującym.
    Sparse,
}

struct OpenMultiHandle {
    file: File,
    cur_pos: u64,
    last_use: u64,
}

struct MultiFileWriter<'a> {
    paths: &'a [PathBuf],
    file_sizes: &'a [u64],
    modes: &'a [MultiFileMode],
    file_created: Vec<bool>,
    marked_sparse: Vec<bool>,
    bytes_written: Vec<u64>,
    deferred: Vec<BTreeMap<u64, Vec<u8>>>,
    open_handles: HashMap<usize, OpenMultiHandle>,
    unsparse_tx: Sender<File>,
    tick: u64,
    coalesce_buf: Vec<u8>,
    pending_coalesce: Option<(usize, u64)>,
}

impl<'a> MultiFileWriter<'a> {
    fn new(
        paths: &'a [PathBuf],
        file_sizes: &'a [u64],
        modes: &'a [MultiFileMode],
        unsparse_tx: Sender<File>,
    ) -> Self {
        let n = paths.len();
        Self {
            paths,
            file_sizes,
            modes,
            file_created: vec![false; n],
            marked_sparse: vec![false; n],
            bytes_written: vec![0; n],
            deferred: (0..n).map(|_| BTreeMap::new()).collect(),
            open_handles: HashMap::with_capacity(64),
            unsparse_tx,
            tick: 0,
            coalesce_buf: Vec::with_capacity(COALESCE_MAX),
            pending_coalesce: None,
        }
    }

    fn write_block(&mut self, targets: &[WriteTarget], uncompressed: &[u8]) -> Result<u64> {
        let mut written_here = 0u64;
        for t in targets {
            let start = t.block_offset as usize;
            let end = start
                .checked_add(t.len as usize)
                .ok_or_else(|| anyhow!("Przepełnienie zakresu bloku podczas odtwarzania pliku"))?;
            if end > uncompressed.len() {
                bail!("Uszkodzony zakres bloku podczas odtwarzania pliku");
            }
            let slice = &uncompressed[start..end];
            written_here = written_here.saturating_add(t.len as u64);

            if slice.len() < COALESCE_THRESHOLD {
                let can_append = match self.pending_coalesce {
                    Some((fi, base_off)) => {
                        fi == t.file_idx
                            && base_off.checked_add(self.coalesce_buf.len() as u64)
                                == Some(t.file_offset)
                            && self.coalesce_buf.len() + slice.len() <= COALESCE_MAX
                    }
                    None => false,
                };
                if can_append {
                    self.coalesce_buf.extend_from_slice(slice);
                } else {
                    self.flush_coalesced()?;
                    self.pending_coalesce = Some((t.file_idx, t.file_offset));
                    self.coalesce_buf.extend_from_slice(slice);
                }
            } else {
                self.flush_coalesced()?;
                self.write_slice_to_file(t.file_idx, t.file_offset, slice)?;
            }
        }
        self.flush_coalesced()?;
        Ok(written_here)
    }

    fn flush_coalesced(&mut self) -> Result<()> {
        if let Some((fi, base_off)) = self.pending_coalesce.take() {
            if !self.coalesce_buf.is_empty() {
                let buf = std::mem::take(&mut self.coalesce_buf);
                let res = self.write_slice_to_file(fi, base_off, &buf);
                self.coalesce_buf = buf;
                self.coalesce_buf.clear();
                res?;
            }
        }
        Ok(())
    }

    fn ensure_handle(&mut self, fi: usize, tick: u64) -> Result<&mut OpenMultiHandle> {
        if !self.open_handles.contains_key(&fi) {
            if self.open_handles.len() >= MAX_OPEN_MULTI_HANDLES {
                if let Some((&evict_fi, _)) = self
                    .open_handles
                    .iter()
                    .min_by_key(|(_, h)| h.last_use)
                {
                    self.open_handles.remove(&evict_fi);
                }
            }

            let file = if !self.file_created[fi] {
                let f = File::create(&self.paths[fi])?;
                self.file_created[fi] = true;
                let expected_size = self.file_sizes[fi];
                match self.modes[fi] {
                    MultiFileMode::Sequential | MultiFileMode::DeferredSequential => {
                        if expected_size >= PREALLOC_THRESHOLD {
                            let _ = sys::preallocate_file(&f, expected_size);
                        }
                    }
                    MultiFileMode::Sparse => {
                        if expected_size >= SPARSE_VDL_THRESHOLD {
                            self.marked_sparse[fi] = sys::set_file_sparse(&f, true);
                        }
                        f.set_len(expected_size)?;
                    }
                    MultiFileMode::None => {}
                }
                f
            } else {
                OpenOptions::new().write(true).open(&self.paths[fi])?
            };

            self.open_handles.insert(
                fi,
                OpenMultiHandle {
                    file,
                    cur_pos: 0,
                    last_use: tick,
                },
            );
        }

        let h = self.open_handles.get_mut(&fi).unwrap();
        h.last_use = tick;
        Ok(h)
    }

    fn finish_file_handle(&mut self, fi: usize) {
        if let Some(handle) = self.open_handles.remove(&fi) {
            if self.marked_sparse[fi] {
                self.marked_sparse[fi] = false;
                if self.unsparse_tx.send(handle.file).is_err() {
                    // Awaryjnie: kanał zamknięty -> brak dodatkowych akcji
                }
            } else {
                drop(handle.file);
            }
        }
    }

    fn write_slice_to_file(&mut self, fi: usize, file_offset: u64, data: &[u8]) -> Result<()> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;

        if self.modes[fi] == MultiFileMode::DeferredSequential {
            let cur_eof = self.bytes_written[fi];
            if file_offset > cur_eof {
                // Przedwczesny kawałek dedup -> poczeka w RAM, aż zapis sekwencyjny dogoni ten offset!
                self.deferred[fi].insert(file_offset, data.to_vec());
                return Ok(());
            }
            if file_offset < cur_eof {
                bail!("Niespójny offset zapisu sekwencyjnego pliku");
            }

            let _ = self.ensure_handle(fi, tick)?;
            let handle = self.open_handles.get_mut(&fi).unwrap();
            if handle.cur_pos != file_offset {
                handle.file.seek(SeekFrom::Start(file_offset))?;
                handle.cur_pos = file_offset;
            }
            handle.file.write_all(data)?;
            let mut next_eof = file_offset
                .checked_add(data.len() as u64)
                .ok_or_else(|| anyhow!("Przepełnienie pozycji zapisu pliku"))?;
            handle.cur_pos = next_eof;

            let deferred_map = &mut self.deferred[fi];
            while let Some(deferred_chunk) = deferred_map.remove(&next_eof) {
                handle.file.write_all(&deferred_chunk)?;
                next_eof = next_eof
                    .checked_add(deferred_chunk.len() as u64)
                    .ok_or_else(|| anyhow!("Przepełnienie pozycji zapisu pliku"))?;
                handle.cur_pos = next_eof;
            }

            self.bytes_written[fi] = next_eof;
            if next_eof >= self.file_sizes[fi] {
                self.finish_file_handle(fi);
            }
            return Ok(());
        }

        let finished = {
            let handle = self.ensure_handle(fi, tick)?;
            if handle.cur_pos != file_offset {
                handle.file.seek(SeekFrom::Start(file_offset))?;
                handle.cur_pos = file_offset;
            }
            handle.file.write_all(data)?;
            handle.cur_pos = handle
                .cur_pos
                .checked_add(data.len() as u64)
                .ok_or_else(|| anyhow!("Przepełnienie pozycji zapisu pliku"))?;
            self.bytes_written[fi] = self.bytes_written[fi].saturating_add(data.len() as u64);
            self.bytes_written[fi] >= self.file_sizes[fi]
        };

        if finished {
            self.finish_file_handle(fi);
        }

        Ok(())
    }

    fn cleanup_incomplete_sparse(&mut self) {
        self.open_handles.clear();
        for fi in 0..self.paths.len() {
            if self.marked_sparse[fi] && self.bytes_written[fi] < self.file_sizes[fi] {
                self.marked_sparse[fi] = false;
                let _ = fs::remove_file(&self.paths[fi]);
            }
        }
    }
}

fn classify_multi_file_mode(
    extents: &[crate::format::FileExtent],
    block_to_seq: &[usize],
    global_deferred_budget: &mut u64,
) -> MultiFileMode {
    let mut max_seq = 0usize;
    let mut out_of_order_bytes = 0u64;
    for (ei, ext) in extents.iter().enumerate() {
        let seq = block_to_seq[ext.block_id as usize];
        if ei == 0 || seq >= max_seq {
            max_seq = seq;
        } else {
            out_of_order_bytes = out_of_order_bytes.saturating_add(ext.len as u64);
        }
    }
    if out_of_order_bytes == 0 {
        MultiFileMode::Sequential
    } else if out_of_order_bytes <= DEFER_PER_FILE_MAX
        && *global_deferred_budget >= out_of_order_bytes
    {
        *global_deferred_budget -= out_of_order_bytes;
        MultiFileMode::DeferredSequential
    } else {
        MultiFileMode::Sparse
    }
}

fn write_single_targets(
    targets: &[WriteTarget],
    uncompressed: &[u8],
    out_paths: &[PathBuf],
) -> Result<u64> {
    let mut restored_here = 0u64;
    for t in targets {
        let start = t.block_offset as usize;
        let end = start
            .checked_add(t.len as usize)
            .ok_or_else(|| anyhow!("Przepełnienie zakresu bloku podczas odtwarzania pliku"))?;
        if end > uncompressed.len() {
            bail!("Uszkodzony zakres bloku podczas odtwarzania pliku");
        }
        fs::write(&out_paths[t.file_idx], &uncompressed[start..end])?;
        restored_here = restored_here.saturating_add(t.len as u64);
    }
    Ok(restored_here)
}

fn ensure_parent_dir(path: &Path, created_dirs: &mut HashSet<PathBuf>) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !created_dirs.contains(parent) {
            fs::create_dir_all(parent)?;
            created_dirs.insert(parent.to_path_buf());
        }
    }
    Ok(())
}

struct SequencedBlockJob {
    seq: usize,
    job: EncodedBlockJob,
}

enum WriterMsg {
    Block {
        seq: usize,
        block_id: u32,
        uncompressed: Vec<u8>,
    },
    Abort,
}

#[allow(clippy::too_many_arguments)]
fn run_parallel_restore(
    archive_path: &Path,
    blocks: &[BlockEntry],
    read_order: Vec<usize>,
    data_start: u64,
    data_end: u64,
    block_size_hint: usize,
    is_encrypted: bool,
    key_opt: Option<Arc<ArchiveKey>>,
    threads: usize,
    thread_mode: PriorityMode,
    sequential_read: bool,
    out_paths: &[PathBuf],
    file_sizes: &[u64],
    multi_modes: &[MultiFileMode],
    single_targets_by_block: &[Vec<WriteTarget>],
    multi_targets_by_block: &[Vec<WriteTarget>],
    progress: Option<&ProgressBar>,
    live: Option<&LiveProgress>,
) -> Result<()> {
    if check_cancelled(live) {
        return Err(CancelledError.into());
    }
    if read_order.is_empty() {
        return Ok(());
    }

    let workers = threads.min(read_order.len()).max(1);
    let bs = block_size_hint.max(64 * 1024);
    let max_inflight = (UNPACK_INFLIGHT_RAM_BUDGET / bs)
        .clamp(4, (workers * 2).max(4))
        .min(read_order.len());

    let offsets_monotonic = read_order
        .windows(2)
        .all(|w| blocks[w[1]].file_offset >= blocks[w[0]].file_offset);
    let use_buf_reader = sequential_read && offsets_monotonic;

    let abort = AtomicBool::new(false);
    let (permit_tx, permit_rx) = bounded::<()>(max_inflight);
    for _ in 0..max_inflight {
        let _ = permit_tx.send(());
    }
    let (job_tx, job_rx) = unbounded::<SequencedBlockJob>();
    let (write_tx, write_rx) = unbounded::<WriterMsg>();
    let (drop_tx, drop_rx) = unbounded::<Vec<u8>>();
    let (unsparse_tx, unsparse_rx) = unbounded::<File>();

    let wait_permit = |rx: &crossbeam_channel::Receiver<()>, abort_f: &AtomicBool| -> bool {
        loop {
            if abort_f.load(Ordering::Relaxed) || check_cancelled(live) {
                abort_f.store(true, Ordering::Relaxed);
                return false;
            }
            match rx.recv_timeout(CANCEL_POLL_INTERVAL) {
                Ok(()) => return !abort_f.load(Ordering::Relaxed) && !check_cancelled(live),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
    };

    std::thread::scope(|s| -> Result<()> {
        // 1. Wątek czytający archiwum (BufReader tylko przy ściśle rosnących offsetach)
        let reader_handle = s.spawn(|| -> Result<()> {
            sys::apply_thread_priority(thread_mode);
            let mut pos = u64::MAX;
            if use_buf_reader {
                let file = sys::open_sequential_read(archive_path)?;
                let mut reader = BufReader::with_capacity(4 * 1024 * 1024, file);
                pos = 0;
                for (seq, bid) in read_order.into_iter().enumerate() {
                    if !wait_permit(&permit_rx, &abort) {
                        break;
                    }
                    let job = match read_and_validate_block(
                        &mut reader,
                        &mut pos,
                        bid,
                        &blocks[bid],
                        data_start,
                        data_end,
                        is_encrypted,
                    ) {
                        Ok(j) => j,
                        Err(e) => {
                            abort.store(true, Ordering::Relaxed);
                            return Err(e);
                        }
                    };
                    if job_tx.send(SequencedBlockJob { seq, job }).is_err() {
                        break;
                    }
                }
            } else {
                let mut file = File::open(archive_path)?;
                for (seq, bid) in read_order.into_iter().enumerate() {
                    if !wait_permit(&permit_rx, &abort) {
                        break;
                    }
                    let job = match read_and_validate_block(
                        &mut file,
                        &mut pos,
                        bid,
                        &blocks[bid],
                        data_start,
                        data_end,
                        is_encrypted,
                    ) {
                        Ok(j) => j,
                        Err(e) => {
                            abort.store(true, Ordering::Relaxed);
                            return Err(e);
                        }
                    };
                    if job_tx.send(SequencedBlockJob { seq, job }).is_err() {
                        break;
                    }
                }
            }

            drop(job_tx);
            Ok(())
        });

        // 2. Pula wątków dekompresujących + równoległy zapis małych plików jednofragmentowych
        let mut worker_handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let rx = job_rx.clone();
            let wtx = write_tx.clone();
            let abort_ref = &abort;
            let key_w = key_opt.clone();

            worker_handles.push(s.spawn(move || -> Result<()> {
                sys::apply_thread_priority(thread_mode);
                for SequencedBlockJob { seq, job } in rx {
                    if abort_ref.load(Ordering::Relaxed) || check_cancelled(live) {
                        abort_ref.store(true, Ordering::Relaxed);
                        let _ = wtx.send(WriterMsg::Abort);
                        break;
                    }

                    let res: Result<(Vec<u8>, u64)> = (|| {
                        let decrypted_buf;
                        let compressed_slice: &[u8] = if let Some(ref k) = key_w {
                            let aad = crypto::build_block_aad(
                                job.block_id,
                                job.header.uncompressed_size,
                                job.header.codec_id,
                                job.header.filter_id,
                                job.header.flags,
                            );
                            decrypted_buf = k.decrypt_block(job.block_id, &aad, &job.payload)?;
                            &decrypted_buf
                        } else {
                            &job.payload
                        };

                        let codec = CodecId::from_u8(job.header.codec_id)?;
                        let mut uncompressed = codec::decompress_block(
                            codec,
                            compressed_slice,
                            job.header.uncompressed_size as usize,
                        )?;

                        let fid = FilterId::from_u8(job.header.filter_id)?;
                        if fid != FilterId::None {
                            uncompressed = filter::reverse_filter(fid, uncompressed);
                        }

                        if key_w.is_none() {
                            let actual_hash = xxh3_64(&uncompressed);
                            if actual_hash != job.header.xxh3_64 {
                                bail!(
                                    "Błąd integralności XXH3 w bloku #{}! Dane są uszkodzone.",
                                    job.block_id
                                );
                            }
                        }

                        if abort_ref.load(Ordering::Relaxed) || check_cancelled(live) {
                            return Ok((Vec::new(), 0));
                        }

                        let bid = job.block_id as usize;
                        let single_targets = &single_targets_by_block[bid];
                        let single_bytes = if !single_targets.is_empty() {
                            write_single_targets(single_targets, &uncompressed, out_paths)?
                        } else {
                            0
                        };

                        // Jeśli blok nie ma celów wieloblokowych, nie przekazujemy bufora do wątku zapisującego
                        if multi_targets_by_block[bid].is_empty() {
                            Ok((Vec::new(), single_bytes))
                        } else {
                            Ok((uncompressed, single_bytes))
                        }
                    })();

                    match res {
                        Ok((uncompressed, single_bytes)) => {
                            if abort_ref.load(Ordering::Relaxed) || check_cancelled(live) {
                                abort_ref.store(true, Ordering::Relaxed);
                                let _ = wtx.send(WriterMsg::Abort);
                                break;
                            }
                            if single_bytes > 0 {
                                if let Some(p) = progress {
                                    p.add(single_bytes);
                                }
                            }
                            if wtx
                                .send(WriterMsg::Block {
                                    seq,
                                    block_id: job.block_id,
                                    uncompressed,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            abort_ref.store(true, Ordering::Relaxed);
                            let _ = wtx.send(WriterMsg::Abort);
                            return Err(e);
                        }
                    }
                }
                Ok(())
            }));
        }

        drop(job_rx);
        drop(write_tx);

        // 3a. Pomocniczy wątek zwalniający bufory 16 MiB (VirtualFree poza wątkiem zapisującym!)
        let drop_handle = s.spawn(move || {
            for buf in drop_rx {
                drop(buf);
                let _ = permit_tx.send(());
            }
            drop(permit_tx);
        });

        // 3b. Pomocniczy wątek zdejmujący FSCTL_SET_SPARSE(false) w tle bez blokowania zapisu kolejnych plików
        let unsparse_handle = s.spawn(move || {
            for file in unsparse_rx {
                let _ = sys::set_file_sparse(&file, false);
                drop(file);
            }
        });

        // 3c. Uporządkowany wątek zapisujący dla plików wieloblokowych (zero pułapki NTFS VDL!)
        let abort_writer = &abort;
        let writer_handle = s.spawn(move || -> Result<()> {
            sys::apply_thread_priority(thread_mode);
            let mut multi_writer =
                MultiFileWriter::new(out_paths, file_sizes, multi_modes, unsparse_tx);
            let mut pending: BTreeMap<usize, (u32, Vec<u8>)> = BTreeMap::new();
            let mut next_seq = 0usize;
            let mut aborted = false;

            'restore_write: loop {
                if abort_writer.load(Ordering::Relaxed) || check_cancelled(live) {
                    abort_writer.store(true, Ordering::Relaxed);
                    aborted = true;
                    break 'restore_write;
                }
                let msg = match write_rx.recv_timeout(CANCEL_POLL_INTERVAL) {
                    Ok(m) => m,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break 'restore_write,
                };
                match msg {
                    WriterMsg::Abort => {
                        aborted = true;
                        break 'restore_write;
                    }
                    WriterMsg::Block {
                        seq,
                        block_id,
                        uncompressed,
                    } => {
                        pending.insert(seq, (block_id, uncompressed));
                        while let Some((bid_u32, buf)) = pending.remove(&next_seq) {
                            if abort_writer.load(Ordering::Relaxed) || check_cancelled(live) {
                                abort_writer.store(true, Ordering::Relaxed);
                                aborted = true;
                                break 'restore_write;
                            }
                            let targets = &multi_targets_by_block[bid_u32 as usize];
                            if !targets.is_empty() {
                                match multi_writer.write_block(targets, &buf) {
                                    Ok(written) => {
                                        if written > 0 {
                                            if let Some(p) = progress {
                                                p.add(written);
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        abort_writer.store(true, Ordering::Relaxed);
                                        multi_writer.cleanup_incomplete_sparse();
                                        drop(drop_tx);
                                        return Err(e);
                                    }
                                }
                            }
                            let _ = drop_tx.send(buf);
                            next_seq += 1;
                        }
                    }
                }
            }

            if aborted {
                multi_writer.cleanup_incomplete_sparse();
            }
            drop(drop_tx);
            Ok(())
        });

        let reader_res = reader_handle
            .join()
            .map_err(|_| anyhow!("Panika w wątku czytającym archiwum"))?;
        let mut worker_err: Option<anyhow::Error> = None;
        for h in worker_handles {
            match h
                .join()
                .map_err(|_| anyhow!("Panika w wątku dekompresującym"))?
            {
                Ok(()) => {}
                Err(e) => {
                    if worker_err.is_none() {
                        worker_err = Some(e);
                    }
                }
            }
        }
        let writer_res = writer_handle
            .join()
            .map_err(|_| anyhow!("Panika w wątku zapisującym pliki"))?;
        let _ = drop_handle.join();
        let _ = unsparse_handle.join();

        if check_cancelled(live) {
            return Err(CancelledError.into());
        }
        reader_res?;
        if let Some(e) = worker_err {
            return Err(e);
        }
        writer_res
    })
}

pub fn unpack(
    archive_path: &Path,
    output_dir: &Path,
    threads: usize,
    show_progress: bool,
    auth: ArchiveAuth<'_>,
) -> Result<UnpackStats> {
    unpack_with_hook(
        archive_path,
        output_dir,
        threads,
        show_progress,
        PriorityMode::Turbo,
        None,
        auth,
    )
}

pub fn unpack_with_hook(
    archive_path: &Path,
    output_dir: &Path,
    threads: usize,
    show_progress: bool,
    thread_mode: PriorityMode,
    live: Option<Arc<LiveProgress>>,
    auth: ArchiveAuth<'_>,
) -> Result<UnpackStats> {
    let live_ref = live.as_deref();
    if check_cancelled(live_ref) {
        return Err(CancelledError.into());
    }
    let (meta, index, key_opt, data_start, data_end) =
        read_archive_index_inner(archive_path, auth)?;
    let is_encrypted = meta.header.is_encrypted();
    if is_encrypted && key_opt.is_none() {
        bail!("Archiwum jest zaszyfrowane. Podaj hasło.");
    }
    if check_cancelled(live_ref) {
        return Err(CancelledError.into());
    }
    fs::create_dir_all(output_dir)?;

    let block_count = index.blocks.len();
    // Kolejność logiczna bloków (0..block_count) gwarantuje sekwencyjny zapis wielkich plików (0 -> EOF)
    // nawet dla starszych archiwów, w których bloki na dysku były lekko przetasowane przez wielowątkowe pack!
    let read_order: Vec<usize> = (0..block_count).collect();
    let block_to_seq: Vec<usize> = (0..block_count).collect();

    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    created_dirs.insert(output_dir.to_path_buf());

    let mut out_paths: Vec<PathBuf> = Vec::with_capacity(index.files.len());
    let mut file_sizes: Vec<u64> = Vec::with_capacity(index.files.len());
    let mut multi_modes: Vec<MultiFileMode> = Vec::with_capacity(index.files.len());
    let mut single_targets_by_block: Vec<Vec<WriteTarget>> = vec![Vec::new(); block_count];
    let mut multi_targets_by_block: Vec<Vec<WriteTarget>> = vec![Vec::new(); block_count];
    let mut global_deferred_budget = DEFER_GLOBAL_MAX;
    let mut total_restored = 0u64;
    let mut file_count = 0usize;

    for (fi, f) in index.files.iter().enumerate() {
        if (fi & 0xFF) == 0 && check_cancelled(live_ref) {
            return Err(CancelledError.into());
        }
        let rel = sanitize_rel_path(&f.path)?;
        let full_path = output_dir.join(rel);

        if (f.flags & FLAG_DIR) != 0 {
            if !created_dirs.contains(&full_path) {
                fs::create_dir_all(&full_path)?;
                created_dirs.insert(full_path.clone());
            }
            out_paths.push(full_path);
            file_sizes.push(0);
            multi_modes.push(MultiFileMode::None);
            continue;
        }

        ensure_parent_dir(&full_path, &mut created_dirs)?;

        file_count += 1;
        total_restored = total_restored.saturating_add(f.file_size);

        if f.file_size == 0 {
            File::create(&full_path)?;
            out_paths.push(full_path);
            file_sizes.push(0);
            multi_modes.push(MultiFileMode::None);
            continue;
        }

        let single = f.extents.len() == 1 && f.extents[0].len as u64 == f.file_size;
        let mut file_off = 0u64;
        for ext in &f.extents {
            let bid = ext.block_id as usize;
            if bid >= block_count {
                bail!("Uszkodzony indeks: block_id {} poza zakresem", bid);
            }
            let ext_end = ext
                .offset_in_block
                .checked_add(ext.len)
                .ok_or_else(|| anyhow!("Przepełnienie offset_in_block + len"))?;
            if ext_end > index.blocks[bid].uncompressed_size {
                bail!("Uszkodzony indeks: fragment poza rozmiarem bloku #{}", bid);
            }

            let target = WriteTarget {
                file_idx: fi,
                file_offset: file_off,
                block_offset: ext.offset_in_block,
                len: ext.len,
            };
            if single {
                single_targets_by_block[bid].push(target);
            } else {
                multi_targets_by_block[bid].push(target);
            }
            file_off = file_off
                .checked_add(ext.len as u64)
                .ok_or_else(|| anyhow!("Przepełnienie rozmiaru pliku {}", f.path))?;
        }
        if file_off != f.file_size {
            bail!("Niespójna suma fragmentów pliku {}", f.path);
        }

        let mode = if single {
            MultiFileMode::None
        } else {
            classify_multi_file_mode(&f.extents, &block_to_seq, &mut global_deferred_budget)
        };

        out_paths.push(full_path);
        file_sizes.push(f.file_size);
        multi_modes.push(mode);
    }

    if block_count == 0 {
        return Ok(UnpackStats {
            files: file_count,
            blocks: 0,
            restored_bytes: 0,
        });
    }

    let progress = ProgressBar::start(total_restored, "ROZPAKOWANIE", show_progress, live.clone());

    run_parallel_restore(
        archive_path,
        &index.blocks,
        read_order,
        data_start,
        data_end,
        meta.header.block_size as usize,
        is_encrypted,
        key_opt,
        threads,
        thread_mode,
        true,
        &out_paths,
        &file_sizes,
        &multi_modes,
        &single_targets_by_block,
        &multi_targets_by_block,
        Some(&progress),
        live_ref,
    )?;

    progress.finish();

    Ok(UnpackStats {
        files: file_count,
        blocks: block_count,
        restored_bytes: total_restored,
    })
}

pub fn extract(
    archive_path: &Path,
    query: &str,
    output_dir: &Path,
    threads: usize,
    auth: ArchiveAuth<'_>,
) -> Result<ExtractStats> {
    extract_with_hook(
        archive_path,
        query,
        output_dir,
        threads,
        PriorityMode::NormalZeroLag,
        None,
        auth,
    )
}

pub fn extract_with_hook(
    archive_path: &Path,
    query: &str,
    output_dir: &Path,
    threads: usize,
    thread_mode: PriorityMode,
    live: Option<Arc<LiveProgress>>,
    auth: ArchiveAuth<'_>,
) -> Result<ExtractStats> {
    let live_ref = live.as_deref();
    if check_cancelled(live_ref) {
        return Err(CancelledError.into());
    }
    let (meta, index, key_opt, data_start, data_end) =
        read_archive_index_inner(archive_path, auth)?;
    let is_encrypted = meta.header.is_encrypted();
    if is_encrypted && key_opt.is_none() {
        bail!("Archiwum jest zaszyfrowane. Podaj hasło.");
    }
    let q = query.replace('\\', "/").to_lowercase();

    let mut matched: Vec<usize> = index
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| (f.flags & FLAG_DIR) == 0 && f.path.to_lowercase() == q)
        .map(|(i, _)| i)
        .collect();

    if matched.is_empty() {
        let suffix = format!("/{}", q);
        matched = index
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if (f.flags & FLAG_DIR) != 0 {
                    return false;
                }
                let p = f.path.to_lowercase();
                p.ends_with(&suffix) || p.contains(&q)
            })
            .map(|(i, _)| i)
            .collect();
    }

    if matched.is_empty() {
        bail!("Nie znaleziono w archiwum pliku pasującego do: \"{}\"", query);
    }

    if check_cancelled(live_ref) {
        return Err(CancelledError.into());
    }
    fs::create_dir_all(output_dir)?;
    let total_blocks = index.blocks.len();

    let mut needed_set = HashSet::new();
    for &fi in &matched {
        for ext in &index.files[fi].extents {
            let bid = ext.block_id as usize;
            if bid >= total_blocks {
                bail!("Uszkodzony indeks: block_id {} poza zakresem", bid);
            }
            needed_set.insert(bid);
        }
    }

    let mut read_order: Vec<usize> = needed_set.into_iter().collect();
    read_order.sort_unstable();
    let blocks_read = read_order.len();
    let mut block_to_seq = vec![0usize; total_blocks];
    for (seq, &bid) in read_order.iter().enumerate() {
        block_to_seq[bid] = seq;
    }

    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    created_dirs.insert(output_dir.to_path_buf());

    let mut out_paths: Vec<PathBuf> = Vec::with_capacity(matched.len());
    let mut file_sizes: Vec<u64> = Vec::with_capacity(matched.len());
    let mut multi_modes: Vec<MultiFileMode> = Vec::with_capacity(matched.len());
    let mut single_targets_by_block: Vec<Vec<WriteTarget>> = vec![Vec::new(); total_blocks];
    let mut multi_targets_by_block: Vec<Vec<WriteTarget>> = vec![Vec::new(); total_blocks];
    let mut global_deferred_budget = DEFER_GLOBAL_MAX;
    let mut restored_bytes = 0u64;

    for (local_idx, &fi) in matched.iter().enumerate() {
        if (local_idx & 0xFF) == 0 && check_cancelled(live_ref) {
            return Err(CancelledError.into());
        }
        let f = &index.files[fi];
        let rel = sanitize_rel_path(&f.path)?;
        let full_path = output_dir.join(rel);
        ensure_parent_dir(&full_path, &mut created_dirs)?;

        restored_bytes = restored_bytes.saturating_add(f.file_size);

        if f.file_size == 0 {
            File::create(&full_path)?;
            out_paths.push(full_path);
            file_sizes.push(0);
            multi_modes.push(MultiFileMode::None);
            continue;
        }

        let single = f.extents.len() == 1 && f.extents[0].len as u64 == f.file_size;
        let mut file_off = 0u64;
        for ext in &f.extents {
            let bid = ext.block_id as usize;
            let ext_end = ext
                .offset_in_block
                .checked_add(ext.len)
                .ok_or_else(|| anyhow!("Przepełnienie offset_in_block + len"))?;
            if ext_end > index.blocks[bid].uncompressed_size {
                bail!("Uszkodzony indeks: fragment poza rozmiarem bloku #{}", bid);
            }

            let target = WriteTarget {
                file_idx: local_idx,
                file_offset: file_off,
                block_offset: ext.offset_in_block,
                len: ext.len,
            };
            if single {
                single_targets_by_block[bid].push(target);
            } else {
                multi_targets_by_block[bid].push(target);
            }
            file_off = file_off
                .checked_add(ext.len as u64)
                .ok_or_else(|| anyhow!("Przepełnienie rozmiaru pliku {}", f.path))?;
        }
        if file_off != f.file_size {
            bail!("Niespójna suma fragmentów pliku {}", f.path);
        }

        let mode = if single {
            MultiFileMode::None
        } else {
            classify_multi_file_mode(&f.extents, &block_to_seq, &mut global_deferred_budget)
        };

        out_paths.push(full_path);
        file_sizes.push(f.file_size);
        multi_modes.push(mode);
    }

    if blocks_read > 0 {
        let progress = ProgressBar::start(restored_bytes, "EKSTRAKCJA  ", false, live.clone());
        run_parallel_restore(
            archive_path,
            &index.blocks,
            read_order,
            data_start,
            data_end,
            meta.header.block_size as usize,
            is_encrypted,
            key_opt,
            threads,
            thread_mode,
            false,
            &out_paths,
            &file_sizes,
            &multi_modes,
            &single_targets_by_block,
            &multi_targets_by_block,
            Some(&progress),
            live_ref,
        )?;
        progress.finish();
    }

    Ok(ExtractStats {
        matched_files: out_paths.len(),
        blocks_read,
        total_blocks,
        restored_bytes,
    })
}

fn scan_single_root(
    input_path: &Path,
    out_canon: Option<&Path>,
    live: Option<&LiveProgress>,
    items: &mut Vec<ScannedItem>,
) -> Result<()> {
    if check_cancelled(live) {
        return Err(CancelledError.into());
    }
    if input_path.is_file() {
        if let (Some(oc), Ok(pc)) = (out_canon, fs::canonicalize(input_path)) {
            if oc == pc {
                return Ok(());
            }
        }
        let meta = fs::metadata(input_path)?;
        let name = input_path
            .file_name()
            .ok_or_else(|| anyhow!("Nieprawidłowa nazwa pliku"))?
            .to_string_lossy()
            .into_owned();
        let ext_lower = input_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        items.push(ScannedItem {
            abs_path: input_path.to_path_buf(),
            rel_path: name,
            incompressible_ext: is_known_incompressible_ext(&ext_lower),
            ext_lower,
            size: meta.len(),
            mtime_secs: get_mtime_secs(&meta),
            is_dir: false,
        });
        return Ok(());
    }

    for entry in WalkDir::new(input_path) {
        if check_cancelled(live) {
            return Err(CancelledError.into());
        }
        let entry = entry?;
        let path = entry.path();
        if path == input_path {
            continue;
        }

        if let (Some(oc), Ok(pc)) = (out_canon, fs::canonicalize(path)) {
            if oc == pc {
                continue;
            }
        }

        let meta = entry.metadata()?;
        let rel = path.strip_prefix(input_path)?;
        let rel_path = normalize_rel_path(rel)?;
        let is_dir = meta.is_dir();

        let ext_lower = if is_dir {
            String::new()
        } else {
            path.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default()
        };

        items.push(ScannedItem {
            abs_path: path.to_path_buf(),
            rel_path,
            incompressible_ext: !is_dir && is_known_incompressible_ext(&ext_lower),
            ext_lower,
            size: if is_dir { 0 } else { meta.len() },
            mtime_secs: get_mtime_secs(&meta),
            is_dir,
        });
    }
    Ok(())
}

fn scan_and_sort_many(
    input_paths: &[PathBuf],
    output_path: &Path,
    live: Option<&LiveProgress>,
) -> Result<Vec<ScannedItem>> {
    if check_cancelled(live) {
        return Err(CancelledError.into());
    }
    let out_canon = fs::canonicalize(output_path).ok();
    let mut items = Vec::new();

    // Deduplikacja dokładnych duplikatów ścieżek oraz ścieżek zagnieżdżonych wewnątrz wybranego folderu
    let mut resolved: Vec<(PathBuf, PathBuf, bool)> = Vec::with_capacity(input_paths.len());
    let mut seen_canon: HashSet<PathBuf> = HashSet::with_capacity(input_paths.len());
    for p in input_paths {
        let canon = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        if seen_canon.insert(canon.clone()) {
            let is_dir = fs::metadata(p)?.is_dir();
            resolved.push((p.clone(), canon, is_dir));
        }
    }

    let dir_canons: Vec<PathBuf> = resolved
        .iter()
        .filter(|(_, _, is_dir)| *is_dir)
        .map(|(_, canon, _)| canon.clone())
        .collect();
    resolved.retain(|(_, canon, _)| {
        !dir_canons
            .iter()
            .any(|d| d != canon && canon.starts_with(d))
    });

    if resolved.len() == 1 {
        scan_single_root(&resolved[0].0, out_canon.as_deref(), live, &mut items)?;
    } else {
        let mut seen_rel: HashSet<String> = HashSet::new();
        for (input_path, canon, is_dir) in &resolved {
            if check_cancelled(live) {
                return Err(CancelledError.into());
            }
            if let Some(ref oc) = out_canon {
                if oc == canon {
                    continue;
                }
            }

            let root_name = input_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    anyhow!(
                        "Nie można dodać ścieżki bez nazwy (np. głównego katalogu dysku): {}",
                        input_path.display()
                    )
                })?
                .to_owned();

            if !*is_dir {
                let key = root_name.to_ascii_lowercase();
                if !seen_rel.insert(key) {
                    bail!(
                        "Konflikt nazw w archiwum: „{}” występuje w więcej niż jednej wybranej lokalizacji.",
                        root_name
                    );
                }
                let meta = fs::metadata(input_path)?;
                let ext_lower = input_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .unwrap_or_default();
                items.push(ScannedItem {
                    abs_path: input_path.clone(),
                    rel_path: root_name,
                    incompressible_ext: is_known_incompressible_ext(&ext_lower),
                    ext_lower,
                    size: meta.len(),
                    mtime_secs: get_mtime_secs(&meta),
                    is_dir: false,
                });
            } else {
                let root_key = root_name.to_ascii_lowercase();
                if !seen_rel.insert(root_key) {
                    bail!(
                        "Konflikt nazw w archiwum: folder „{}” występuje w więcej niż jednej wybranej lokalizacji.",
                        root_name
                    );
                }
                let root_meta = fs::metadata(input_path)?;
                items.push(ScannedItem {
                    abs_path: input_path.clone(),
                    rel_path: root_name.clone(),
                    incompressible_ext: false,
                    ext_lower: String::new(),
                    size: 0,
                    mtime_secs: get_mtime_secs(&root_meta),
                    is_dir: true,
                });

                for entry in WalkDir::new(input_path) {
                    if check_cancelled(live) {
                        return Err(CancelledError.into());
                    }
                    let entry = entry?;
                    let path = entry.path();
                    if path == input_path {
                        continue;
                    }
                    if let (Some(oc), Ok(pc)) = (out_canon.as_deref(), fs::canonicalize(path)) {
                        if oc == pc {
                            continue;
                        }
                    }

                    let meta = entry.metadata()?;
                    let rel = path.strip_prefix(input_path)?;
                    let rel_sub = normalize_rel_path(rel)?;
                    let rel_path = format!("{}/{}", root_name, rel_sub);
                    let entry_is_dir = meta.is_dir();

                    if !seen_rel.insert(rel_path.to_ascii_lowercase()) {
                        bail!(
                            "Konflikt nazw w archiwum: „{}” występuje więcej niż raz.",
                            rel_path
                        );
                    }

                    let ext_lower = if entry_is_dir {
                        String::new()
                    } else {
                        path.extension()
                            .and_then(|e| e.to_str())
                            .map(|e| e.to_ascii_lowercase())
                            .unwrap_or_default()
                    };

                    items.push(ScannedItem {
                        abs_path: path.to_path_buf(),
                        rel_path,
                        incompressible_ext: !entry_is_dir && is_known_incompressible_ext(&ext_lower),
                        ext_lower,
                        size: if entry_is_dir { 0 } else { meta.len() },
                        mtime_secs: get_mtime_secs(&meta),
                        is_dir: entry_is_dir,
                    });
                }
            }
        }
    }

    items.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then(a.incompressible_ext.cmp(&b.incompressible_ext))
            .then(a.ext_lower.cmp(&b.ext_lower))
            .then(b.size.cmp(&a.size))
    });

    Ok(items)
}

fn normalize_rel_path(rel: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for c in rel.components() {
        if let Component::Normal(p) = c {
            parts.push(
                p.to_str()
                    .ok_or_else(|| anyhow!("Ścieżka nie jest poprawnym UTF-8"))?,
            );
        }
    }
    Ok(parts.join("/"))
}

fn get_mtime_secs(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_archive_roundtrip_both_modes() {
        let base = std::env::temp_dir().join(format!("blitz_enc_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();

        let data_a: Vec<u8> = (0..120_000).map(|i| ((i * 7 + (i >> 5)) & 0xFF) as u8).collect();
        let data_b = b"Tajna wiadomosc BLITZ v0.9 AES-256-GCM + Argon2id!\n".repeat(400);
        fs::write(src.join("alpha.bin"), &data_a).unwrap();
        fs::write(src.join("sub").join("secret_note.txt"), &data_b).unwrap();

        // 1. Tryb szyfrowania danych + ukrytych nazw plików (BLZ3)
        let arc_hidden = base.join("hidden.blz");
        let stats = pack(
            &src,
            &arc_hidden,
            Some(64 * 1024),
            2,
            2,
            true,
            true,
            false,
            false,
            Some(PackEncryption {
                password: "SuperSecretPassword!99",
                encrypt_names: true,
            }),
        )
        .unwrap();
        assert!(stats.encrypted && stats.encrypted_names);

        // Nazwa pliku nie może pojawić się jawnie w pliku archiwum
        let raw_arc = fs::read(&arc_hidden).unwrap();
        assert!(
            !raw_arc
                .windows(b"secret_note.txt".len())
                .any(|w| w == b"secret_note.txt"),
            "Nazwa pliku wyciekła jawnie mimo encrypt_names=true!"
        );

        // Bez hasła oraz ze złym hasłem nie da się nawet wylistować
        assert!(read_archive_index(&arc_hidden, ArchiveAuth::None).is_err());
        assert!(read_archive_index(&arc_hidden, ArchiveAuth::Password("ZleHaslo")).is_err());

        // Z poprawnym hasłem działa list, extract i pełny unpack
        let (meta, idx, key_opt) =
            read_archive_index(&arc_hidden, ArchiveAuth::Password("SuperSecretPassword!99"))
                .unwrap();
        assert_eq!(meta.header.version, FORMAT_VERSION_V3);
        assert_eq!(idx.files.iter().filter(|f| (f.flags & FLAG_DIR) == 0).count(), 2);

        let out_one = base.join("out_one");
        extract(
            &arc_hidden,
            "secret_note.txt",
            &out_one,
            2,
            ArchiveAuth::Key(key_opt.clone().unwrap()),
        )
        .unwrap();
        assert_eq!(
            fs::read(out_one.join("sub").join("secret_note.txt")).unwrap(),
            data_b
        );

        let out_all = base.join("out_all");
        unpack(
            &arc_hidden,
            &out_all,
            2,
            false,
            ArchiveAuth::Password("SuperSecretPassword!99"),
        )
        .unwrap();
        assert_eq!(fs::read(out_all.join("alpha.bin")).unwrap(), data_a);
        assert_eq!(
            fs::read(out_all.join("sub").join("secret_note.txt")).unwrap(),
            data_b
        );

        // 2. Tryb szyfrowania samych danych (widoczna lista plików, blokada rozpakowywania)
        let arc_visible = base.join("visible_names.blz");
        pack(
            &src,
            &arc_visible,
            Some(64 * 1024),
            2,
            2,
            true,
            true,
            false,
            false,
            Some(PackEncryption {
                password: "Pass2",
                encrypt_names: false,
            }),
        )
        .unwrap();

        // Listowanie działa bez hasła, ale unpack bez hasła / ze złym hasłem musi się nie udać
        let (meta2, idx2, key2) = read_archive_index(&arc_visible, ArchiveAuth::None).unwrap();
        assert!(meta2.header.is_encrypted() && !meta2.header.has_encrypted_index());
        assert!(key2.is_none());
        assert_eq!(idx2.files.iter().filter(|f| (f.flags & FLAG_DIR) == 0).count(), 2);

        assert!(unpack(&arc_visible, &base.join("bad1"), 2, false, ArchiveAuth::None).is_err());
        assert!(
            unpack(&arc_visible, &base.join("bad2"), 2, false, ArchiveAuth::Password("Wrong"))
                .is_err()
        );

        let out_vis = base.join("out_vis");
        unpack(&arc_visible, &out_vis, 2, false, ArchiveAuth::Password("Pass2")).unwrap();
        assert_eq!(fs::read(out_vis.join("alpha.bin")).unwrap(), data_a);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_tampered_block_header_fields_in_unpack_and_extract() {
        let base = std::env::temp_dir().join(format!("blitz_bh_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        fs::create_dir_all(&src).unwrap();
        let data = b"BLITZ integralnosc naglowka bloku test 1234567890! ".repeat(500);
        fs::write(src.join("sample.txt"), &data).unwrap();

        let arc = base.join("ok.blz");
        pack(&src, &arc, Some(64 * 1024), 2, 2, true, true, false, false, None).unwrap();
        let orig = fs::read(&arc).unwrap();

        // BlockHeader jest tuż po 32-bajtowym ArchiveHeader:
        // 32..36: uncompressed_size, 36..40: compressed_size, 44..52: xxh3_64, 52..56: block_id
        let mutations: [(&str, usize, [u8; 4]); 5] = [
            ("bad_block_id", 52, 99u32.to_le_bytes()),
            ("bad_uncompressed_size_4gib", 32, u32::MAX.to_le_bytes()),
            ("bad_compressed_size_4gib", 36, u32::MAX.to_le_bytes()),
            ("bad_uncompressed_size_zero", 32, 0u32.to_le_bytes()),
            ("bad_xxh3", 44, [0xDE, 0xAD, 0xBE, 0xEF]),
        ];

        for (name, off, bytes) in mutations {
            let mut mut_arc = orig.clone();
            mut_arc[off..off + 4].copy_from_slice(&bytes);
            let p = base.join(format!("{}.blz", name));
            fs::write(&p, &mut_arc).unwrap();

            assert!(
                unpack(&p, &base.join(format!("u_{}", name)), 2, false, ArchiveAuth::None).is_err(),
                "unpack powinien odrzucić {}",
                name
            );
            assert!(
                extract(&p, "sample.txt", &base.join(format!("e_{}", name)), 2, ArchiveAuth::None)
                    .is_err(),
                "extract powinien odrzucić {}",
                name
            );
        }

        // Przepełnienie trailer.index_offset + trailer.index_size (u64 wrap)
        let mut wrap_arc = orig.clone();
        let len = wrap_arc.len();
        wrap_arc[len - 32..len - 24].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
        wrap_arc[len - 24..len - 16].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        let p_wrap = base.join("wrap.blz");
        fs::write(&p_wrap, &wrap_arc).unwrap();
        assert!(read_archive_index(&p_wrap, ArchiveAuth::None).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn encrypted_archive_rejects_block_swap_and_bit_flip_and_supports_unicode_password() {
        let base = std::env::temp_dir().join(format!("blitz_swap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        fs::create_dir_all(&src).unwrap();
        let d1 = b"Blok numer jeden - tajna tresc AAAA ".repeat(2500);
        let d2 = b"Blok numer dwa - tajna tresc BBBB ".repeat(2500);
        fs::write(src.join("one.bin"), &d1).unwrap();
        fs::write(src.join("two.bin"), &d2).unwrap();

        let pw = "TajneHasło_Zażółć_🔥🚀_2026!";
        // Puste hasło musi zostać odrzucone
        assert!(pack(
            &src,
            &base.join("empty_pw.blz"),
            Some(64 * 1024),
            2,
            2,
            true,
            false,
            false,
            false,
            Some(PackEncryption {
                password: "",
                encrypt_names: true,
            }),
        )
        .is_err());

        let arc = base.join("enc.blz");
        pack(
            &src,
            &arc,
            Some(64 * 1024),
            2,
            2,
            true,
            false,
            false,
            false,
            Some(PackEncryption {
                password: pw,
                encrypt_names: true,
            }),
        )
        .unwrap();

        let (_, idx, _) = read_archive_index(&arc, ArchiveAuth::Password(pw)).unwrap();
        assert!(idx.blocks.len() >= 2);
        let orig = fs::read(&arc).unwrap();

        // Podmiana payloadu bloku 0 na payload bloku 1 (przy zgodnej długości lub podmianie całych bloków)
        let b0 = &idx.blocks[0];
        let b1 = &idx.blocks[1];
        let mut swapped = orig.clone();
        let s0 = b0.file_offset as usize + BLOCK_HEADER_SIZE as usize;
        let s1 = b1.file_offset as usize + BLOCK_HEADER_SIZE as usize;
        let copy_len = (b0.compressed_size.min(b1.compressed_size)) as usize;
        for i in 0..copy_len {
            let tmp = swapped[s0 + i];
            swapped[s0 + i] = swapped[s1 + i];
            swapped[s1 + i] = tmp;
        }
        let p_swap = base.join("swapped.blz");
        fs::write(&p_swap, &swapped).unwrap();
        assert!(unpack(&p_swap, &base.join("u_swap"), 2, false, ArchiveAuth::Password(pw)).is_err());

        // Podmiana block_id w nagłówku bloku 0
        let mut bad_id = orig.clone();
        let id_off = b0.file_offset as usize + 20;
        bad_id[id_off..id_off + 4].copy_from_slice(&1u32.to_le_bytes());
        let p_id = base.join("bad_id.blz");
        fs::write(&p_id, &bad_id).unwrap();
        assert!(unpack(&p_id, &base.join("u_id"), 2, false, ArchiveAuth::Password(pw)).is_err());

        // Bit-flip w zaszyfrowanym payloadzie
        let mut flipped = orig.clone();
        flipped[s0] ^= 0x01;
        let p_flip = base.join("flip.blz");
        fs::write(&p_flip, &flipped).unwrap();
        assert!(unpack(&p_flip, &base.join("u_flip"), 2, false, ArchiveAuth::Password(pw)).is_err());

        // Bit-flip w zaszyfrowanym indeksie
        let mut flipped_idx = orig.clone();
        let idx_pos = flipped_idx.len() - TRAILER_SIZE as usize - 10;
        flipped_idx[idx_pos] ^= 0x40;
        let p_fidx = base.join("flip_idx.blz");
        fs::write(&p_fidx, &flipped_idx).unwrap();
        assert!(read_archive_index(&p_fidx, ArchiveAuth::Password(pw)).is_err());

        // Błędne hasło
        assert!(unpack(&arc, &base.join("u_badpw"), 2, false, ArchiveAuth::Password("zle")).is_err());
        assert!(extract(&arc, "one.bin", &base.join("e_badpw"), 2, ArchiveAuth::Password("zle")).is_err());

        // Poprawne hasło Unicode
        let out_ok = base.join("u_ok");
        unpack(&arc, &out_ok, 2, false, ArchiveAuth::Password(pw)).unwrap();
        assert_eq!(fs::read(out_ok.join("one.bin")).unwrap(), d1);
        assert_eq!(fs::read(out_ok.join("two.bin")).unwrap(), d2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zero_vdl_unpack_and_extract_sequential_and_scattered_dedup_files() {
        let base = std::env::temp_dir().join(format!("blitz_vdl_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        fs::create_dir_all(&src).unwrap();

        // Wspólny ogon 128 KiB wymuszający skok dedup (Scattered) na końcu drugiego dużego pliku
        let shared_tail: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i as u32).wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();

        let mut f1 = Vec::with_capacity(640 * 1024);
        for i in 0..(512 * 1024) {
            f1.push(((i * 13 + (i >> 6)) & 0xFF) as u8);
        }
        f1.extend_from_slice(&shared_tail);

        let mut f2 = Vec::with_capacity(640 * 1024);
        for i in 0..(512 * 1024) {
            f2.push(((i * 29 + (i >> 5) + 7) & 0xFF) as u8);
        }
        f2.extend_from_slice(&shared_tail);

        // Plik w pełni zerowy wieloblokowy (test czyszczenia atrybutu SPARSE na samych zerach)
        let f_zeros = vec![0u8; 512 * 1024];

        fs::write(src.join("big_a.pak"), &f1).unwrap();
        fs::write(src.join("big_b.pak"), &f2).unwrap();
        fs::write(src.join("zeros.bin"), &f_zeros).unwrap();
        fs::write(src.join("tiny.txt"), b"single-extent tiny file").unwrap();

        let arc = base.join("vdl.blz");
        pack(&src, &arc, Some(128 * 1024), 4, 2, true, true, false, false, None).unwrap();

        let out = base.join("out");
        unpack(&arc, &out, 4, false, ArchiveAuth::None).unwrap();
        assert_eq!(fs::read(out.join("big_a.pak")).unwrap(), f1);
        assert_eq!(fs::read(out.join("big_b.pak")).unwrap(), f2);
        assert_eq!(fs::read(out.join("zeros.bin")).unwrap(), f_zeros);
        assert_eq!(fs::read(out.join("tiny.txt")).unwrap(), b"single-extent tiny file");

        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0200;
            for name in ["big_a.pak", "big_b.pak", "zeros.bin", "tiny.txt"] {
                let attrs = fs::metadata(out.join(name)).unwrap().file_attributes();
                assert_eq!(
                    attrs & FILE_ATTRIBUTE_SPARSE_FILE,
                    0,
                    "Rozpakowany plik {} nie może mieć atrybutu SPARSE!",
                    name
                );
            }
        }

        let ext_out = base.join("ext_out");
        extract(&arc, "big_b.pak", &ext_out, 4, ArchiveAuth::None).unwrap();
        assert_eq!(fs::read(ext_out.join("big_b.pak")).unwrap(), f2);

        // Weryfikacja klasyfikacji wszystkich 3 trybów zapisu (Sequential / DeferredSequential / Sparse)
        let block_to_seq = [0usize, 1, 2, 3];
        let mut budget = DEFER_GLOBAL_MAX;
        let seq_ext = [
            crate::format::FileExtent { block_id: 0, offset_in_block: 0, len: 1_000_000 },
            crate::format::FileExtent { block_id: 1, offset_in_block: 0, len: 1_000_000 },
        ];
        assert!(matches!(
            classify_multi_file_mode(&seq_ext, &block_to_seq, &mut budget),
            MultiFileMode::Sequential
        ));

        let small_jump_ext = [
            crate::format::FileExtent { block_id: 2, offset_in_block: 0, len: 4_000_000 },
            crate::format::FileExtent { block_id: 0, offset_in_block: 0, len: 128_000 },
        ];
        assert!(matches!(
            classify_multi_file_mode(&small_jump_ext, &block_to_seq, &mut budget),
            MultiFileMode::DeferredSequential
        ));

        let huge_jump_ext = [
            crate::format::FileExtent { block_id: 2, offset_in_block: 0, len: 4_000_000 },
            crate::format::FileExtent { block_id: 0, offset_in_block: 0, len: 20_000_000 },
        ];
        assert!(matches!(
            classify_multi_file_mode(&huge_jump_ext, &block_to_seq, &mut budget),
            MultiFileMode::Sparse
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pack_many_roundtrip_dedup_nested_and_conflict_rejection() {
        let base = std::env::temp_dir().join(format!("blitz_many_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir_a = base.join("folder_a");
        let dir_b = base.join("folder_b");
        let empty_dir = base.join("empty_dir");
        fs::create_dir_all(dir_a.join("nested")).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();

        let shared_payload: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 31 + (i >> 4)) & 0xFF) as u8)
            .collect();
        let file_alpha = base.join("alpha.bin");
        let file_beta = base.join("beta.bin");
        fs::write(&file_alpha, &shared_payload).unwrap();
        fs::write(&file_beta, &shared_payload).unwrap(); // identyczny -> dedup między różnymi wejściami!
        fs::write(dir_a.join("config.json"), b"{\"env\":\"A\"}").unwrap();
        fs::write(dir_a.join("nested").join("deep.txt"), b"gleboki plik").unwrap();
        fs::write(dir_b.join("config.json"), b"{\"env\":\"B\"}").unwrap();

        // 1. Pusta lista musi zostać czysto odrzucona
        let arc_empty = base.join("empty.blz");
        assert!(pack_many_with_hook(
            &[],
            &arc_empty,
            None,
            2,
            2,
            true,
            true,
            false,
            false,
            PriorityMode::NormalZeroLag,
            None,
            None,
        )
        .is_err());

        // 2. Wiele plików + foldery + pusty folder + duplikat ścieżki + zagnieżdżony plik z dir_a
        let inputs = vec![
            file_alpha.clone(),
            file_alpha.clone(), // duplikat dokładny -> deduplikowany
            file_beta.clone(),
            dir_a.clone(),
            dir_a.join("nested").join("deep.txt"), // zagnieżdżony w dir_a -> nie duplikuje!
            dir_b.clone(),
            empty_dir.clone(),
        ];
        let arc = base.join("multi.blz");
        let stats = pack_many_with_hook(
            &inputs,
            &arc,
            Some(64 * 1024),
            2,
            2,
            true,
            true,
            false,
            false,
            PriorityMode::NormalZeroLag,
            None,
            Some(PackEncryption {
                password: "MultiDropHaslo_2026!",
                encrypt_names: true,
            }),
        )
        .unwrap();
        assert_eq!(stats.files, 5);
        assert!(stats.dedup_saved_bytes >= 120 * 1024);
        assert!(stats.encrypted && stats.encrypted_names);

        let out = base.join("out_multi");
        unpack(
            &arc,
            &out,
            2,
            false,
            ArchiveAuth::Password("MultiDropHaslo_2026!"),
        )
        .unwrap();
        assert_eq!(fs::read(out.join("alpha.bin")).unwrap(), shared_payload);
        assert_eq!(fs::read(out.join("beta.bin")).unwrap(), shared_payload);
        assert_eq!(
            fs::read(out.join("folder_a").join("config.json")).unwrap(),
            b"{\"env\":\"A\"}"
        );
        assert_eq!(
            fs::read(out.join("folder_a").join("nested").join("deep.txt")).unwrap(),
            b"gleboki plik"
        );
        assert_eq!(
            fs::read(out.join("folder_b").join("config.json")).unwrap(),
            b"{\"env\":\"B\"}"
        );
        assert!(out.join("empty_dir").is_dir());

        // 3. Konflikt nazw dwóch różnych plików o tej samej nazwie bazowej (dir_a/config.json i dir_b/config.json)
        let arc_conflict = base.join("conflict.blz");
        let conflict_res = pack_many_with_hook(
            &[dir_a.join("config.json"), dir_b.join("config.json")],
            &arc_conflict,
            None,
            2,
            2,
            true,
            true,
            false,
            false,
            PriorityMode::NormalZeroLag,
            None,
            None,
        );
        assert!(conflict_res.is_err());
        assert!(!arc_conflict.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cancellation_stops_pack_unpack_and_extract_cleanly() {
        let base = std::env::temp_dir().join(format!("blitz_cancel_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        fs::create_dir_all(&src).unwrap();

        // 8 MiB kompresowalnych, zróżnicowanych danych (64 KiB bloki -> 128 bloków na L3/L4)
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut blob = vec![0u8; 8 * 1024 * 1024];
        for (i, b) in blob.iter_mut().enumerate() {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = if (i & 7) == 0 {
                (s >> 58) as u8
            } else {
                b'a' + (((i.wrapping_mul(13) ^ (s >> 56) as usize) & 15) as u8)
            };
        }
        fs::write(src.join("big.bin"), &blob).unwrap();

        // 1. Wstępne anulowanie pack nie tworzy pliku wyjściowego
        let pre_live = LiveProgress::new();
        pre_live.cancel();
        let arc_pre = base.join("pre_cancelled.blz");
        let pre_err = pack_with_hook(
            &src,
            &arc_pre,
            Some(64 * 1024),
            2,
            2,
            true,
            false,
            false,
            false,
            PriorityMode::NormalZeroLag,
            Some(pre_live),
            None,
        )
        .err()
        .expect("wstępnie anulowany pack musi zwrócić błąd");
        assert!(is_cancelled_err(&pre_err));
        assert!(!arc_pre.exists());

        // 2. Anulowanie pack w locie (w trakcie L3) — sprząta niekompletny plik .blz bez zakleszczenia
        let live_pack = LiveProgress::new();
        let live_pack_killer = Arc::clone(&live_pack);
        let killer = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while live_pack_killer.done.load(Ordering::Relaxed) == 0
                && start.elapsed() < Duration::from_millis(200)
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            live_pack_killer.cancel();
        });
        let arc_mid = base.join("mid_cancelled.blz");
        let mid_res = pack_with_hook(
            &src,
            &arc_mid,
            Some(64 * 1024),
            2,
            3,
            true,
            false,
            false,
            false,
            PriorityMode::NormalZeroLag,
            Some(live_pack),
            None,
        );
        killer.join().unwrap();
        let mid_err = mid_res.err().expect("anulowany pack w locie musi zwrócić CancelledError");
        assert!(is_cancelled_err(&mid_err));
        assert!(
            !arc_mid.exists(),
            "Niekompletny plik .blz musi zostać usunięty po anulowaniu!"
        );

        // 3. Spakuj poprawne archiwum i przetestuj anulowanie unpack + extract
        let arc_ok = base.join("valid.blz");
        pack(&src, &arc_ok, Some(64 * 1024), 4, 2, true, false, false, false, None).unwrap();

        let live_u_pre = LiveProgress::new();
        live_u_pre.cancel();
        let u_pre_err = unpack_with_hook(
            &arc_ok,
            &base.join("u_pre"),
            2,
            false,
            PriorityMode::NormalZeroLag,
            Some(live_u_pre),
            ArchiveAuth::None,
        )
        .err()
        .expect("wstępnie anulowany unpack musi zwrócić CancelledError");
        assert!(is_cancelled_err(&u_pre_err));

        let live_e_pre = LiveProgress::new();
        live_e_pre.cancel();
        let e_pre_err = extract_with_hook(
            &arc_ok,
            "big.bin",
            &base.join("e_pre"),
            2,
            PriorityMode::NormalZeroLag,
            Some(live_e_pre),
            ArchiveAuth::None,
        )
        .err()
        .expect("wstępnie anulowany extract musi zwrócić CancelledError");
        assert!(is_cancelled_err(&e_pre_err));

        // Anulowanie unpack w locie — bez zakleszczenia i bez wiszących uchwytów plików
        let live_u_mid = LiveProgress::new();
        let live_u_killer = Arc::clone(&live_u_mid);
        let u_killer = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while live_u_killer.done.load(Ordering::Relaxed) == 0
                && start.elapsed() < Duration::from_millis(50)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            live_u_killer.cancel();
        });
        let u_mid_dir = base.join("u_mid");
        let u_mid_res = unpack_with_hook(
            &arc_ok,
            &u_mid_dir,
            2,
            false,
            PriorityMode::NormalZeroLag,
            Some(live_u_mid),
            ArchiveAuth::None,
        );
        u_killer.join().unwrap();
        if let Err(e) = u_mid_res {
            assert!(is_cancelled_err(&e));
        }
        // Wszystkie uchwyty muszą być zamknięte, więc katalog można od razu usunąć na Windows
        fs::remove_dir_all(&base).expect("Wszystkie uchwyty plików po anulowaniu muszą być zamknięte");
    }
}