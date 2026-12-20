#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use blitz::crypto::ArchiveKey;
use blitz::format::{ArchiveHeader, FileEntry, FLAG_DIR};
use blitz::pipeline::{self, ArchiveAuth, ExtractStats, PackEncryption, PackStats, UnpackStats};
use blitz::progress::LiveProgress;
use blitz::sys::{self, PriorityMode};
use crossbeam_channel::{bounded, Receiver, TryRecvError};
use eframe::egui;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

// --- Spokojna, natywna paleta Windows 11 Dark ---
const BG_WINDOW: egui::Color32 = egui::Color32::from_rgb(20, 22, 27);
const BG_CHROME: egui::Color32 = egui::Color32::from_rgb(25, 28, 35);
const BG_INPUT: egui::Color32 = egui::Color32::from_rgb(16, 18, 23);
const BG_CONTROL: egui::Color32 = egui::Color32::from_rgb(34, 38, 49);
const BG_CONTROL_HOVER: egui::Color32 = egui::Color32::from_rgb(44, 50, 64);

const BORDER_LINE: egui::Color32 = egui::Color32::from_rgb(39, 44, 56);
const BORDER_CONTROL: egui::Color32 = egui::Color32::from_rgb(52, 59, 75);

const ACCENT: egui::Color32 = egui::Color32::from_rgb(34, 184, 235);
const ACCENT_HOVER: egui::Color32 = egui::Color32::from_rgb(58, 199, 246);
const ACCENT_SEL_BG: egui::Color32 = egui::Color32::from_rgb(22, 48, 62);

const GREEN: egui::Color32 = egui::Color32::from_rgb(52, 200, 142);
const GREEN_HOVER: egui::Color32 = egui::Color32::from_rgb(70, 214, 158);
const RED: egui::Color32 = egui::Color32::from_rgb(239, 107, 122);
const BG_DANGER_HOVER: egui::Color32 = egui::Color32::from_rgb(66, 30, 38);

const TEXT_PRIMARY: egui::Color32 = egui::Color32::from_rgb(236, 239, 244);
const TEXT_SECONDARY: egui::Color32 = egui::Color32::from_rgb(155, 164, 181);
const TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(107, 116, 135);
const TEXT_ON_ACCENT: egui::Color32 = egui::Color32::from_rgb(10, 16, 24);

const FONT_SEMIBOLD: &str = "semibold";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Pack,
    Archive,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    Info,
    Success,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressionLevel {
    Store,
    Fast,
    Standard,
    High,
    Maximum,
}

impl CompressionLevel {
    const ALL: [Self; 5] = [
        Self::Store,
        Self::Fast,
        Self::Standard,
        Self::High,
        Self::Maximum,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Store => "Bez kompresji",
            Self::Fast => "Najszybsza",
            Self::Standard => "Standardowa",
            Self::High => "Wysoka",
            Self::Maximum => "Maksymalna",
        }
    }

    fn tooltip(self) -> &'static str {
        match self {
            Self::Store => "Łączy pliki bez kompresji. Najszybszy zapis.",
            Self::Fast => "Bardzo szybkie pakowanie, lekka kompresja.",
            Self::Standard => "Domyślna. Dobry stosunek szybkości do rozmiaru.",
            Self::High => "Mniejsze archiwum, dłuższe pakowanie.",
            Self::Maximum => "Najmniejsze archiwum, najwolniejsze pakowanie.",
        }
    }

    fn to_engine_params(self) -> (bool, u8) {
        match self {
            Self::Store => (true, 2),
            Self::Fast => (false, 1),
            Self::Standard => (false, 2),
            Self::High => (false, 3),
            Self::Maximum => (false, 4),
        }
    }
}

enum JobOutcome {
    Packed {
        stats: PackStats,
        secs: f64,
        output_path: PathBuf,
    },
    Unpacked {
        stats: UnpackStats,
        secs: f64,
        output_dir: PathBuf,
    },
    Extracted {
        stats: ExtractStats,
        ms: f64,
        output_dir: PathBuf,
    },
    UnlockedArchive(OpenedArchive),
    UnlockedKey(Arc<ArchiveKey>),
    UnlockErr(String),
    Cancelled(String),
    Err(String),
}

struct RunningJob {
    label: String,
    started: Instant,
    live: Arc<LiveProgress>,
    rx: Receiver<JobOutcome>,
    last_sample_time: Instant,
    last_sample_bytes: u64,
    speed_history: VecDeque<f32>,
    current_mb_s: f64,
    cancellable: bool,
    cancelling: bool,
}

#[derive(Clone)]
struct PackInputEntry {
    path: PathBuf,
    display_name: String,
    exists: bool,
    is_dir: bool,
    size: u64,
}

struct LockedArchive {
    path: PathBuf,
    disk_size: u64,
    error: Option<String>,
}

struct OpenedArchive {
    path: PathBuf,
    header: ArchiveHeader,
    block_count: usize,
    file_count: usize,
    files: Vec<FileEntry>,
    total_uncompressed: u64,
    archive_disk_size: u64,
    load_ms: f64,
    key: Option<Arc<ArchiveKey>>,
}

struct BlitzGuiApp {
    tab: Tab,
    hw_threads: usize,

    // Utwórz archiwum
    pack_inputs: Vec<PackInputEntry>,
    pack_single_text: String,
    pack_output: String,
    pack_output_auto: bool,
    compression: CompressionLevel,
    priority: PriorityMode,
    use_dedup: bool,
    use_filters: bool,
    use_password: bool,
    pack_password: String,
    show_pack_password: bool,
    encrypt_names: bool,

    // Archiwum
    opened: Option<OpenedArchive>,
    locked: Option<LockedArchive>,
    unlock_password: String,
    show_unlock_password: bool,
    unlock_inline_error: Option<String>,
    search_query: String,
    selected_file_idx: Option<usize>,

    // Stan i postęp
    job: Option<RunningJob>,
    status_text: String,
    status_kind: StatusKind,
}

impl Drop for BlitzGuiApp {
    fn drop(&mut self) {
        if let Some(ref job) = self.job {
            job.live.cancel();
        }
        self.pack_password.zeroize();
        self.unlock_password.zeroize();
    }
}

fn semibold_family() -> egui::FontFamily {
    egui::FontFamily::Name(FONT_SEMIBOLD.into())
}

fn semibold_text(text: impl Into<String>, size: f32, color: egui::Color32) -> egui::RichText {
    egui::RichText::new(text)
        .family(semibold_family())
        .size(size)
        .color(color)
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn format_eta(secs: f64) -> String {
    let s = secs.ceil().max(0.0) as u64;
    if s < 60 {
        format!("{} s", s)
    } else {
        format!("{} min {} s", s / 60, s % 60)
    }
}

fn cpu_usage_label(mode: PriorityMode) -> &'static str {
    match mode {
        PriorityMode::Background => "Niskie (w tle)",
        PriorityMode::NormalZeroLag => "Zbalansowane",
        PriorityMode::Turbo => "Maksymalne",
    }
}

fn cpu_usage_tooltip(mode: PriorityMode) -> &'static str {
    match mode {
        PriorityMode::Background => {
            "Niskie zużycie procesora i dysku. Nie przeszkadza w pracy ani grach."
        }
        PriorityMode::NormalZeroLag => "Wysoka szybkość bez przycinania systemu.",
        PriorityMode::Turbo => "Pełna moc procesora dla maksymalnej szybkości.",
    }
}

fn show_side_tooltip(resp: &egui::Response, text: &str, prefer_align: egui::RectAlign) {
    const SIDE_ALIGNS: [egui::RectAlign; 2] =
        [egui::RectAlign::RIGHT_START, egui::RectAlign::LEFT_START];
    let mut tip = egui::Tooltip::for_enabled(resp);
    tip.popup = tip
        .popup
        .align(prefer_align)
        .align_alternatives(&SIDE_ALIGNS)
        .gap(8.0);
    tip.show(|ui| {
        ui.label(egui::RichText::new(text).size(12.0).color(TEXT_PRIMARY));
    });
}

fn is_blz_file(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("blz"))
}

fn make_pack_entry(path: PathBuf) -> PackInputEntry {
    let display_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let (exists, is_dir, size) = match std::fs::metadata(&path) {
        Ok(m) if m.is_dir() => (true, true, 0),
        Ok(m) if m.is_file() => (true, false, m.len()),
        _ => (false, false, 0),
    };
    PackInputEntry {
        path,
        display_name,
        exists,
        is_dir,
        size,
    }
}

fn default_output_for_inputs(inputs: &[PackInputEntry]) -> String {
    match inputs.len() {
        0 => String::new(),
        1 => {
            let s = inputs[0].path.to_string_lossy();
            let trimmed = s.trim_end_matches(['\\', '/']);
            format!("{}.blz", trimmed)
        }
        _ => {
            if let Some(parent) = inputs[0].path.parent() {
                if !parent.as_os_str().is_empty() {
                    return parent.join("archiwum.blz").to_string_lossy().into_owned();
                }
            }
            "archiwum.blz".to_owned()
        }
    }
}

fn path_dedup_key(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    resolved
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn format_items_pl(count: usize) -> String {
    if count == 1 {
        "1 element".to_owned()
    } else if (2..=4).contains(&(count % 10)) && !(12..=14).contains(&(count % 100)) {
        format!("{} elementy", count)
    } else {
        format!("{} elementów", count)
    }
}

impl BlitzGuiApp {
    fn new(cc: &eframe::CreationContext<'_>, initial_paths: Vec<PathBuf>) -> Self {
        configure_fonts(&cc.egui_ctx);
        setup_native_theme(&cc.egui_ctx);

        let mut app = Self {
            tab: Tab::Pack,
            hw_threads: sys::hw_threads(),
            pack_inputs: Vec::new(),
            pack_single_text: String::new(),
            pack_output: String::new(),
            pack_output_auto: true,
            compression: CompressionLevel::Standard,
            priority: PriorityMode::NormalZeroLag,
            use_dedup: true,
            use_filters: true,
            use_password: false,
            pack_password: String::new(),
            show_pack_password: false,
            encrypt_names: true,
            opened: None,
            locked: None,
            unlock_password: String::new(),
            show_unlock_password: false,
            unlock_inline_error: None,
            search_query: String::new(),
            selected_file_idx: None,
            job: None,
            status_text: "Gotowy. Przeciągnij pliki, foldery lub archiwum .blz.".to_owned(),
            status_kind: StatusKind::Info,
        };

        if !initial_paths.is_empty() {
            app.handle_paths_drop(initial_paths, false);
        }
        app
    }

    fn handle_paths_drop(&mut self, paths: Vec<PathBuf>, append_modifier: bool) {
        if paths.is_empty() {
            return;
        }

        if !append_modifier && paths.len() == 1 && is_blz_file(&paths[0]) {
            self.open_archive(paths.into_iter().next().unwrap());
            return;
        }

        let has_existing =
            !self.pack_inputs.is_empty() || !self.pack_single_text.trim().is_empty();
        if append_modifier && self.tab == Tab::Pack && has_existing {
            let before = self.pack_inputs.len().max(usize::from(has_existing));
            self.add_pack_inputs(paths);
            let after = self.pack_inputs.len();
            let added = after.saturating_sub(before);
            self.status_kind = StatusKind::Info;
            self.status_text = if added > 0 {
                format!(
                    "Dodano {} do listy (łącznie: {}).",
                    format_items_pl(added),
                    format_items_pl(after)
                )
            } else {
                "Wybrane elementy są już na liście.".to_owned()
            };
        } else {
            self.set_pack_inputs(paths);
            self.tab = Tab::Pack;
            if self.pack_inputs.len() > 1 {
                self.status_kind = StatusKind::Info;
                self.status_text = format!(
                    "Przygotowano {} do spakowania w jedno archiwum.",
                    format_items_pl(self.pack_inputs.len())
                );
            }
        }
    }

    fn sync_single_text_from_inputs(&mut self) {
        if self.pack_inputs.len() == 1 {
            self.pack_single_text = self.pack_inputs[0].path.to_string_lossy().into_owned();
        } else {
            self.pack_single_text.clear();
        }
    }

    fn sync_inputs_from_single_text(&mut self) {
        let trimmed = self.pack_single_text.trim();
        if trimmed.is_empty() {
            self.pack_inputs.clear();
            if self.pack_output_auto {
                self.pack_output.clear();
            }
        } else {
            self.pack_inputs = vec![make_pack_entry(PathBuf::from(trimmed))];
            if self.pack_output_auto {
                self.pack_output = default_output_for_inputs(&self.pack_inputs);
            }
        }
    }

    fn set_pack_inputs(&mut self, paths: Vec<PathBuf>) {
        let mut seen = std::collections::HashSet::with_capacity(paths.len());
        self.pack_inputs.clear();
        for p in paths {
            let key = path_dedup_key(&p);
            if seen.insert(key) {
                self.pack_inputs.push(make_pack_entry(p));
            }
        }
        self.sync_single_text_from_inputs();
        self.pack_output = default_output_for_inputs(&self.pack_inputs);
        self.pack_output_auto = true;
    }

    fn add_pack_inputs(&mut self, paths: Vec<PathBuf>) {
        if self.pack_inputs.is_empty() && !self.pack_single_text.trim().is_empty() {
            let p = PathBuf::from(self.pack_single_text.trim());
            self.pack_inputs.push(make_pack_entry(p));
        }
        let mut seen: std::collections::HashSet<String> = self
            .pack_inputs
            .iter()
            .map(|e| path_dedup_key(&e.path))
            .collect();
        for p in paths {
            let key = path_dedup_key(&p);
            if seen.insert(key) {
                self.pack_inputs.push(make_pack_entry(p));
            }
        }
        self.sync_single_text_from_inputs();
        if self.pack_output.trim().is_empty() || self.pack_output_auto {
            self.pack_output = default_output_for_inputs(&self.pack_inputs);
            self.pack_output_auto = true;
        }
    }

    fn remove_pack_input(&mut self, idx: usize) {
        if idx < self.pack_inputs.len() {
            self.pack_inputs.remove(idx);
            self.sync_single_text_from_inputs();
            if self.pack_output_auto {
                self.pack_output = default_output_for_inputs(&self.pack_inputs);
            }
        }
    }

    fn clear_pack_inputs(&mut self) {
        self.pack_inputs.clear();
        self.pack_single_text.clear();
        if self.pack_output_auto {
            self.pack_output.clear();
        }
    }

    fn effective_pack_paths(&self) -> Vec<PathBuf> {
        if !self.pack_inputs.is_empty() {
            self.pack_inputs.iter().map(|e| e.path.clone()).collect()
        } else {
            let trimmed = self.pack_single_text.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![PathBuf::from(trimmed)]
            }
        }
    }

    fn single_input_info(&self) -> Option<String> {
        if self.pack_inputs.len() != 1 {
            return None;
        }
        let e = &self.pack_inputs[0];
        if !e.exists {
            return None;
        }
        if e.is_dir {
            Some("Folder".to_owned())
        } else {
            Some(format!("Plik, {}", format_size(e.size)))
        }
    }

    fn open_archive(&mut self, path: PathBuf) {
        let start = Instant::now();
        let disk_sz = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);

        match pipeline::inspect_archive_header(&path) {
            Ok(meta) if meta.header.has_encrypted_index() => {
                self.opened = None;
                self.locked = Some(LockedArchive {
                    path: path.clone(),
                    disk_size: disk_sz,
                    error: None,
                });
                self.unlock_password.zeroize();
                self.unlock_inline_error = None;
                self.selected_file_idx = None;
                self.search_query.clear();
                self.tab = Tab::Archive;
                self.status_kind = StatusKind::Info;
                self.status_text = format!(
                    "Archiwum „{}” jest zaszyfrowane. Podaj hasło, aby je otworzyć.",
                    path.file_name().unwrap_or_default().to_string_lossy()
                );
            }
            Ok(_) => match pipeline::read_archive_index(&path, ArchiveAuth::None) {
                Ok((meta, index, _)) => {
                    let load_ms = start.elapsed().as_secs_f64() * 1000.0;
                    let total_uncompressed: u64 = index.files.iter().map(|f| f.file_size).sum();
                    let block_count = index.blocks.len();
                    let file_count = index
                        .files
                        .iter()
                        .filter(|f| (f.flags & FLAG_DIR) == 0)
                        .count();
                    let is_enc = meta.header.is_encrypted();

                    self.locked = None;
                    self.unlock_password.zeroize();
                    self.unlock_inline_error = None;
                    self.opened = Some(OpenedArchive {
                        path: path.clone(),
                        header: meta.header,
                        block_count,
                        file_count,
                        files: index.files,
                        total_uncompressed,
                        archive_disk_size: disk_sz,
                        load_ms,
                        key: None,
                    });
                    self.selected_file_idx = None;
                    self.search_query.clear();
                    self.tab = Tab::Archive;
                    self.status_kind = StatusKind::Success;
                    self.status_text = if is_enc {
                        format!(
                            "Otwarto „{}” ({} plików, {}, zaszyfrowane).",
                            path.file_name().unwrap_or_default().to_string_lossy(),
                            file_count,
                            format_size(disk_sz)
                        )
                    } else {
                        format!(
                            "Otwarto „{}” ({} plików, {}).",
                            path.file_name().unwrap_or_default().to_string_lossy(),
                            file_count,
                            format_size(disk_sz)
                        )
                    };
                }
                Err(e) => {
                    self.status_kind = StatusKind::Error;
                    self.status_text = format!("Nie udało się otworzyć archiwum: {}", e);
                }
            },
            Err(e) => {
                self.status_kind = StatusKind::Error;
                self.status_text = format!("Nie udało się otworzyć archiwum: {}", e);
            }
        }
    }

    fn start_unlock_locked(&mut self, path: PathBuf, disk_size: u64) {
        if self.job.is_some() {
            return;
        }
        if self.unlock_password.is_empty() {
            if let Some(ref mut l) = self.locked {
                l.error = Some("Wpisz hasło.".to_owned());
            }
            return;
        }
        let mut pw = self.unlock_password.clone();
        let live = LiveProgress::new();
        let (tx, rx) = bounded::<JobOutcome>(1);

        std::thread::spawn(move || {
            let t0 = Instant::now();
            let res = pipeline::read_archive_index(&path, ArchiveAuth::Password(&pw));
            pw.zeroize();
            let msg = match res {
                Ok((meta, index, key)) => {
                    let load_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let total_uncompressed: u64 = index.files.iter().map(|f| f.file_size).sum();
                    let block_count = index.blocks.len();
                    let file_count = index
                        .files
                        .iter()
                        .filter(|f| (f.flags & FLAG_DIR) == 0)
                        .count();
                    JobOutcome::UnlockedArchive(OpenedArchive {
                        path,
                        header: meta.header,
                        block_count,
                        file_count,
                        files: index.files,
                        total_uncompressed,
                        archive_disk_size: disk_size,
                        load_ms,
                        key,
                    })
                }
                Err(e) => JobOutcome::UnlockErr(e.to_string()),
            };
            let _ = tx.send(msg);
        });

        self.status_kind = StatusKind::Info;
        self.job = Some(RunningJob {
            label: "Weryfikacja hasła...".to_owned(),
            started: Instant::now(),
            live,
            rx,
            last_sample_time: Instant::now(),
            last_sample_bytes: 0,
            speed_history: VecDeque::with_capacity(4),
            current_mb_s: 0.0,
            cancellable: false,
            cancelling: false,
        });
    }

    fn start_unlock_opened_key(&mut self, path: PathBuf) {
        if self.job.is_some() {
            return;
        }
        if self.unlock_password.is_empty() {
            self.unlock_inline_error = Some("Wpisz hasło.".to_owned());
            return;
        }
        let mut pw = self.unlock_password.clone();
        let live = LiveProgress::new();
        let (tx, rx) = bounded::<JobOutcome>(1);

        std::thread::spawn(move || {
            let res = pipeline::unlock_archive_key(&path, &pw);
            pw.zeroize();
            let msg = match res {
                Ok((_, key)) => JobOutcome::UnlockedKey(key),
                Err(e) => JobOutcome::UnlockErr(e.to_string()),
            };
            let _ = tx.send(msg);
        });

        self.status_kind = StatusKind::Info;
        self.job = Some(RunningJob {
            label: "Weryfikacja hasła...".to_owned(),
            started: Instant::now(),
            live,
            rx,
            last_sample_time: Instant::now(),
            last_sample_bytes: 0,
            speed_history: VecDeque::with_capacity(4),
            current_mb_s: 0.0,
            cancellable: false,
            cancelling: false,
        });
    }

    fn start_pack(&mut self) {
        if self.job.is_some() {
            return;
        }
        let inputs = self.effective_pack_paths();
        let output = PathBuf::from(self.pack_output.trim());
        if inputs.is_empty() || output.as_os_str().is_empty() {
            self.status_kind = StatusKind::Error;
            self.status_text = "Wybierz pliki lub foldery oraz ścieżkę zapisu.".to_owned();
            return;
        }
        if self.use_password && self.pack_password.is_empty() {
            self.status_kind = StatusKind::Error;
            self.status_text = "Wpisz hasło lub wyłącz szyfrowanie.".to_owned();
            return;
        }

        let (force_store, level) = self.compression.to_engine_params();
        let threads = self.priority.default_threads(self.hw_threads);
        let use_filters = self.use_filters;
        let use_dedup = self.use_dedup;
        let mode = self.priority;
        let mut pw_opt = if self.use_password {
            Some(self.pack_password.clone())
        } else {
            None
        };
        let encrypt_names = self.encrypt_names;
        let live = LiveProgress::new();
        let live_bg = Arc::clone(&live);
        let (tx, rx) = bounded::<JobOutcome>(1);
        let out_clone = output.clone();

        std::thread::spawn(move || {
            sys::apply_thread_priority(mode);
            let t0 = Instant::now();
            let enc = pw_opt.as_deref().map(|pw| PackEncryption {
                password: pw,
                encrypt_names,
            });
            let res = pipeline::pack_many_with_hook(
                &inputs,
                &output,
                None,
                threads,
                level,
                use_filters,
                use_dedup,
                force_store,
                false,
                mode,
                Some(live_bg),
                enc,
            );
            if let Some(ref mut pw) = pw_opt {
                pw.zeroize();
            }
            let secs = t0.elapsed().as_secs_f64();
            let msg = match res {
                Ok(stats) => JobOutcome::Packed {
                    stats,
                    secs,
                    output_path: out_clone,
                },
                Err(e) if pipeline::is_cancelled_err(&e) => JobOutcome::Cancelled(
                    "Pakowanie zostało anulowane (usunięto niekompletny plik).".to_owned(),
                ),
                Err(e) => JobOutcome::Err(format!("Błąd pakowania: {}", e)),
            };
            let _ = tx.send(msg);
        });

        let enc_suffix = if self.use_password {
            ", AES-256-GCM"
        } else {
            ""
        };
        self.status_kind = StatusKind::Info;
        self.job = Some(RunningJob {
            label: format!("Pakowanie ({}{})...", self.compression.label(), enc_suffix),
            started: Instant::now(),
            live,
            rx,
            last_sample_time: Instant::now(),
            last_sample_bytes: 0,
            speed_history: VecDeque::with_capacity(80),
            current_mb_s: 0.0,
            cancellable: true,
            cancelling: false,
        });
    }

    fn start_unpack_all(&mut self, archive: PathBuf, out_dir: PathBuf, key: Option<Arc<ArchiveKey>>) {
        if self.job.is_some() {
            return;
        }
        let threads = self.priority.default_threads(self.hw_threads);
        let mode = self.priority;
        let live = LiveProgress::new();
        let live_bg = Arc::clone(&live);
        let (tx, rx) = bounded::<JobOutcome>(1);
        let out_clone = out_dir.clone();

        std::thread::spawn(move || {
            sys::apply_thread_priority(mode);
            let t0 = Instant::now();
            let auth = match key {
                Some(k) => ArchiveAuth::Key(k),
                None => ArchiveAuth::None,
            };
            let res = pipeline::unpack_with_hook(
                &archive,
                &out_dir,
                threads,
                false,
                mode,
                Some(live_bg),
                auth,
            );
            let secs = t0.elapsed().as_secs_f64();
            let msg = match res {
                Ok(stats) => JobOutcome::Unpacked {
                    stats,
                    secs,
                    output_dir: out_clone,
                },
                Err(e) if pipeline::is_cancelled_err(&e) => {
                    JobOutcome::Cancelled("Rozpakowywanie zostało anulowane.".to_owned())
                }
                Err(e) => JobOutcome::Err(format!("Błąd rozpakowywania: {}", e)),
            };
            let _ = tx.send(msg);
        });

        self.status_kind = StatusKind::Info;
        self.job = Some(RunningJob {
            label: "Rozpakowywanie...".to_owned(),
            started: Instant::now(),
            live,
            rx,
            last_sample_time: Instant::now(),
            last_sample_bytes: 0,
            speed_history: VecDeque::with_capacity(80),
            current_mb_s: 0.0,
            cancellable: true,
            cancelling: false,
        });
    }

    fn start_extract_one(
        &mut self,
        archive: PathBuf,
        query: String,
        out_dir: PathBuf,
        key: Option<Arc<ArchiveKey>>,
    ) {
        if self.job.is_some() {
            return;
        }
        let threads = self.priority.default_threads(self.hw_threads);
        let mode = self.priority;
        let live = LiveProgress::new();
        let live_bg = Arc::clone(&live);
        let (tx, rx) = bounded::<JobOutcome>(1);
        let out_clone = out_dir.clone();
        let display_name = Path::new(&query)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| query.clone());

        std::thread::spawn(move || {
            sys::apply_thread_priority(mode);
            let t0 = Instant::now();
            let auth = match key {
                Some(k) => ArchiveAuth::Key(k),
                None => ArchiveAuth::None,
            };
            let res = pipeline::extract_with_hook(
                &archive,
                &query,
                &out_dir,
                threads,
                mode,
                Some(live_bg),
                auth,
            );
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let msg = match res {
                Ok(stats) => JobOutcome::Extracted {
                    stats,
                    ms,
                    output_dir: out_clone,
                },
                Err(e) if pipeline::is_cancelled_err(&e) => {
                    JobOutcome::Cancelled("Rozpakowywanie pliku zostało anulowane.".to_owned())
                }
                Err(e) => JobOutcome::Err(format!("Błąd rozpakowywania pliku: {}", e)),
            };
            let _ = tx.send(msg);
        });

        self.status_kind = StatusKind::Info;
        self.job = Some(RunningJob {
            label: format!("Rozpakowywanie „{}”...", display_name),
            started: Instant::now(),
            live,
            rx,
            last_sample_time: Instant::now(),
            last_sample_bytes: 0,
            speed_history: VecDeque::with_capacity(80),
            current_mb_s: 0.0,
            cancellable: true,
            cancelling: false,
        });
    }

    fn poll_job(&mut self, ctx: &egui::Context) {
        let mut finished_outcome: Option<JobOutcome> = None;

        if let Some(ref mut job) = self.job {
            let dt = job.last_sample_time.elapsed().as_secs_f64();
            if dt >= 0.10 {
                let done_now = job.live.done.load(Ordering::Relaxed);
                let delta = done_now.saturating_sub(job.last_sample_bytes);
                let inst_mb_s = (delta as f64 / (1024.0 * 1024.0)) / dt;
                job.current_mb_s = if job.current_mb_s == 0.0 {
                    inst_mb_s
                } else {
                    job.current_mb_s * 0.45 + inst_mb_s * 0.55
                };
                if job.speed_history.len() >= 80 {
                    job.speed_history.pop_front();
                }
                job.speed_history.push_back(job.current_mb_s as f32);
                job.last_sample_bytes = done_now;
                job.last_sample_time = Instant::now();
            }

            match job.rx.try_recv() {
                Ok(outcome) => finished_outcome = Some(outcome),
                Err(TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(33)),
                Err(TryRecvError::Disconnected) => {
                    finished_outcome = Some(JobOutcome::Err(
                        "Wątek roboczy zakończył się nieoczekiwanie.".to_owned(),
                    ));
                }
            }
        }

        if let Some(outcome) = finished_outcome {
            self.job = None;

            match outcome {
                JobOutcome::Packed {
                    stats,
                    secs,
                    output_path,
                } => {
                    let pct = if stats.raw_bytes > 0 {
                        (stats.archive_bytes as f64 / stats.raw_bytes as f64) * 100.0
                    } else {
                        100.0
                    };
                    let mb_s = if secs > 0.0 {
                        (stats.raw_bytes as f64 / (1024.0 * 1024.0)) / secs
                    } else {
                        0.0
                    };
                    let dedup_info = if stats.dedup_saved_bytes > 0 {
                        format!(", duplikaty -{}", format_size(stats.dedup_saved_bytes))
                    } else {
                        String::new()
                    };

                    let enc_info = if stats.encrypted { ", AES-256-GCM" } else { "" };

                    let cur_tab = self.tab;
                    self.open_archive(output_path);
                    self.tab = cur_tab;
                    self.status_kind = StatusKind::Success;
                    self.status_text = format!(
                        "Spakowano {} plików: {} -> {} ({:.1}%){}{} | {:.2} s ({:.0} MB/s)",
                        stats.files,
                        format_size(stats.raw_bytes),
                        format_size(stats.archive_bytes),
                        pct,
                        dedup_info,
                        enc_info,
                        secs,
                        mb_s
                    );
                }
                JobOutcome::UnlockedArchive(arc) => {
                    let name = arc
                        .path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    let fc = arc.file_count;
                    let sz = arc.archive_disk_size;
                    self.locked = None;
                    self.unlock_password.zeroize();
                    self.unlock_inline_error = None;
                    self.opened = Some(arc);
                    self.selected_file_idx = None;
                    self.search_query.clear();
                    self.tab = Tab::Archive;
                    self.status_kind = StatusKind::Success;
                    self.status_text = format!(
                        "Odblokowano „{}” ({} plików, {}).",
                        name,
                        fc,
                        format_size(sz)
                    );
                }
                JobOutcome::UnlockedKey(key) => {
                    if let Some(ref mut arc) = self.opened {
                        arc.key = Some(key);
                    }
                    self.unlock_password.zeroize();
                    self.unlock_inline_error = None;
                    self.status_kind = StatusKind::Success;
                    self.status_text = "Archiwum odblokowane. Możesz rozpakowywać pliki.".to_owned();
                }
                JobOutcome::UnlockErr(msg) => {
                    if let Some(ref mut l) = self.locked {
                        l.error = Some(msg.clone());
                    } else {
                        self.unlock_inline_error = Some(msg.clone());
                    }
                    self.status_kind = StatusKind::Error;
                    self.status_text = msg;
                }
                JobOutcome::Unpacked {
                    stats,
                    secs,
                    output_dir,
                } => {
                    let mb_s = if secs > 0.0 {
                        (stats.restored_bytes as f64 / (1024.0 * 1024.0)) / secs
                    } else {
                        0.0
                    };
                    self.status_kind = StatusKind::Success;
                    self.status_text = format!(
                        "Rozpakowano {} plików ({}) do „{}” | {:.2} s ({:.0} MB/s)",
                        stats.files,
                        format_size(stats.restored_bytes),
                        output_dir.display(),
                        secs,
                        mb_s
                    );
                }
                JobOutcome::Extracted {
                    stats,
                    ms,
                    output_dir,
                } => {
                    self.status_kind = StatusKind::Success;
                    self.status_text = format!(
                        "Rozpakowano {} plik(ów) ({}) w {:.0} ms do „{}”",
                        stats.matched_files,
                        format_size(stats.restored_bytes),
                        ms,
                        output_dir.display()
                    );
                }
                JobOutcome::Cancelled(msg) => {
                    self.status_kind = StatusKind::Info;
                    self.status_text = msg;
                }
                JobOutcome::Err(msg) => {
                    self.status_kind = StatusKind::Error;
                    self.status_text = msg;
                }
            }
        }
    }
}

impl eframe::App for BlitzGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_job(ctx);

        // Skrót Esc anuluje aktywną operację (gdy żadne pole tekstowe nie ma fokusu)
        if let Some(ref mut job) = self.job {
            if job.cancellable
                && !job.cancelling
                && !ctx.wants_keyboard_input()
                && ctx.input(|i| i.key_pressed(egui::Key::Escape))
            {
                job.live.cancel();
                job.cancelling = true;
            }
        }

        // Drag & Drop na całe okno (obsługa pojedynczych i wielu plików/folderów naraz!)
        let (dropped, hovered_count, append_mod) = ctx.input(|i| {
            let paths: Vec<PathBuf> = i
                .raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect();
            (
                paths,
                i.raw.hovered_files.len(),
                i.modifiers.shift || i.modifiers.ctrl,
            )
        });
        if !dropped.is_empty() && self.job.is_none() {
            self.handle_paths_drop(dropped, append_mod);
        }
        let is_hovering_files = hovered_count > 0 && self.job.is_none();

        // --- GÓRNY PASEK (minimalny, natywny z zakładkami z podkreśleniem) ---
        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::default()
                    .fill(BG_CHROME)
                    .inner_margin(egui::Margin {
                        left: 16,
                        right: 16,
                        top: 8,
                        bottom: 0,
                    }),
            )
            .show_separator_line(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    draw_brand_badge(ui, 20.0);
                    ui.label(semibold_text("BLITZ", 15.0, TEXT_PRIMARY));
                    ui.add_space(20.0);

                    if underline_tab(ui, "Utwórz archiwum", self.tab == Tab::Pack).clicked() {
                        self.tab = Tab::Pack;
                    }
                    ui.add_space(6.0);
                    let arc_label = match (&self.opened, &self.locked) {
                        (Some(a), _) => format!("Archiwum ({})", a.file_count),
                        (None, Some(_)) => "Archiwum (hasło)".to_owned(),
                        (None, None) => "Otwórz archiwum".to_owned(),
                    };
                    if underline_tab(ui, &arc_label, self.tab == Tab::Archive).clicked() {
                        self.tab = Tab::Archive;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });

        // --- DOLNY PASEK STANU (wąski w spoczynku, rozwija postęp w trakcie pracy) ---
        egui::TopBottomPanel::bottom("bottom_status")
            .frame(
                egui::Frame::default()
                    .fill(BG_CHROME)
                    .inner_margin(egui::Margin::symmetric(16, 7)),
            )
            .show_separator_line(true)
            .show(ctx, |ui| {
                if let Some(ref mut job) = self.job {
                    let done = job.live.done.load(Ordering::Relaxed);
                    let total = job.live.total.load(Ordering::Relaxed);
                    let dedup = job.live.dedup_saved.load(Ordering::Relaxed);
                    let secs = job.started.elapsed().as_secs_f64().max(0.001);
                    let avg_mb_s = (done as f64 / (1024.0 * 1024.0)) / secs;
                    let frac = if total > 0 {
                        (done as f64 / total as f64).clamp(0.0, 1.0) as f32
                    } else {
                        0.0
                    };
                    let eta = if done > 0 && done < total {
                        ((total - done) as f64) / (done as f64 / secs)
                    } else {
                        0.0
                    };

                    ui.horizontal(|ui| {
                        ui.spinner();
                        let left_label = if job.cancelling {
                            "Anulowanie..."
                        } else {
                            job.label.as_str()
                        };
                        ui.label(
                            egui::RichText::new(left_label)
                                .size(12.0)
                                .color(if job.cancelling {
                                    TEXT_SECONDARY
                                } else {
                                    TEXT_PRIMARY
                                }),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if job.cancellable {
                                let btn_lbl = if job.cancelling {
                                    "Anulowanie..."
                                } else {
                                    "Anuluj"
                                };
                                let resp = cancel_button(ui, btn_lbl, 22.0, !job.cancelling);
                                if !job.cancelling
                                    && resp
                                        .on_hover_text("Przerywa bieżącą operację (Esc)")
                                        .clicked()
                                {
                                    job.live.cancel();
                                    job.cancelling = true;
                                }
                                ui.add_space(10.0);
                            }

                            let dedup_str = if dedup > 0 {
                                format!(" | duplikaty -{}", format_size(dedup))
                            } else {
                                String::new()
                            };
                            let right_txt = if job.cancelling {
                                "Zatrzymywanie wątków...".to_owned()
                            } else if total > 0 {
                                format!(
                                    "{:.0} MB/s{} | Pozostało: {} | {:.1}% ({} / {})",
                                    avg_mb_s,
                                    dedup_str,
                                    format_eta(eta),
                                    frac * 100.0,
                                    format_size(done),
                                    format_size(total)
                                )
                            } else {
                                "Skanowanie plików...".to_owned()
                            };
                            ui.label(egui::RichText::new(right_txt).size(11.5).color(TEXT_SECONDARY));
                        });
                    });

                    ui.add_space(5.0);
                    draw_progress_bar(ui, frac);

                    if job.speed_history.len() >= 2 {
                        ui.add_space(5.0);
                        draw_speed_sparkline(ui, &job.speed_history, job.current_mb_s as f32);
                    }
                } else {
                    ui.horizontal(|ui| {
                        let col = match self.status_kind {
                            StatusKind::Info => TEXT_SECONDARY,
                            StatusKind::Success => GREEN,
                            StatusKind::Error => RED,
                        };
                        ui.label(egui::RichText::new(&self.status_text).size(12.0).color(col));
                    });
                }
            });

        // --- GŁÓWNY OBSZAR ---
        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(BG_WINDOW)
                    .inner_margin(egui::Margin::symmetric(18, 16)),
            )
            .show(ctx, |ui| match self.tab {
                Tab::Pack => self.ui_pack_tab(ui),
                Tab::Archive => self.ui_archive_tab(ui),
            });

        // Nakładka Drag & Drop
        if is_hovering_files {
            let screen = ctx.content_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                screen,
                egui::CornerRadius::ZERO,
                egui::Color32::from_rgba_unmultiplied(14, 16, 22, 224),
            );
            paint_dashed_rounded_rect(
                &painter,
                screen.shrink(20.0),
                10.0,
                egui::Stroke::new(1.5_f32, ACCENT),
                8.0,
                6.0,
            );
            let has_existing =
                !self.pack_inputs.is_empty() || !self.pack_single_text.trim().is_empty();
            let drop_title = if append_mod && self.tab == Tab::Pack && has_existing {
                format!("Upuść, aby dopisać {} do listy", format_items_pl(hovered_count))
            } else if hovered_count > 1 {
                format!(
                    "Upuść {}, aby utworzyć jedno archiwum",
                    format_items_pl(hovered_count)
                )
            } else {
                "Upuść pliki, foldery lub archiwum .blz".to_owned()
            };
            painter.text(
                screen.center() - egui::vec2(0.0, 10.0),
                egui::Align2::CENTER_CENTER,
                drop_title,
                egui::FontId::new(16.0, semibold_family()),
                TEXT_PRIMARY,
            );
            painter.text(
                screen.center() + egui::vec2(0.0, 14.0),
                egui::Align2::CENTER_CENTER,
                "Wiele plików i folderów spakuje się razem. Przytrzymaj Shift/Ctrl, aby dopisać do listy.",
                egui::FontId::proportional(12.0),
                TEXT_SECONDARY,
            );
        }
    }
}

impl BlitzGuiApp {
    fn ui_pack_tab(&mut self, ui: &mut egui::Ui) {
        let busy = self.job.is_some();
        let label_w = 78.0;

        // Źródło (tryb 1 elementu albo zwarta lista wielu plików/folderów)
        if self.pack_inputs.len() <= 1 {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                left_label(ui, "Źródło", label_w, 28.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if secondary_button(ui, "Pliki...", 28.0, !busy).clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_files() {
                            self.set_pack_inputs(paths);
                        }
                    }
                    if secondary_button(ui, "Folder...", 28.0, !busy).clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_folders() {
                            self.set_pack_inputs(paths);
                        }
                    }
                    let resp = compact_text_edit(
                        ui,
                        &mut self.pack_single_text,
                        "Ścieżka do pliku, folderu lub upuść wiele elementów...",
                        !busy,
                    );
                    if resp.changed() {
                        self.sync_inputs_from_single_text();
                    }
                });
            });
        } else {
            let mut dir_count = 0usize;
            let mut file_count = 0usize;
            let mut known_bytes = 0u64;
            for e in &self.pack_inputs {
                if e.is_dir {
                    dir_count += 1;
                } else {
                    file_count += 1;
                    known_bytes = known_bytes.saturating_add(e.size);
                }
            }
            let mut detail_parts = Vec::new();
            if file_count > 0 {
                detail_parts.push(format!("{} plik(ów)", file_count));
            }
            if dir_count > 0 {
                detail_parts.push(format!("{} folder(ów)", dir_count));
            }
            if known_bytes > 0 {
                detail_parts.push(format_size(known_bytes));
            }
            let summary = format!(
                "{} ({})",
                format_items_pl(self.pack_inputs.len()),
                detail_parts.join(" · ")
            );

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                left_label(ui, "Źródło", label_w, 26.0);
                ui.label(egui::RichText::new(summary).size(12.0).color(TEXT_PRIMARY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if secondary_button(ui, "Wyczyść", 26.0, !busy).clicked() {
                        self.clear_pack_inputs();
                    }
                    if secondary_button(ui, "+ Folder", 26.0, !busy).clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_folders() {
                            self.add_pack_inputs(paths);
                        }
                    }
                    if secondary_button(ui, "+ Pliki", 26.0, !busy).clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_files() {
                            self.add_pack_inputs(paths);
                        }
                    }
                });
            });

            if self.pack_inputs.len() > 1 {
                ui.add_space(5.0);
                let needed_below = if self.use_password { 228.0 } else { 190.0 };
                let list_max_h = (ui.available_height() - needed_below).clamp(62.0, 126.0);
                let mut remove_idx: Option<usize> = None;

                ui.horizontal(|ui| {
                    ui.add_space(label_w + 6.0);
                    egui::Frame::default()
                        .fill(BG_INPUT)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_CONTROL))
                        .corner_radius(egui::CornerRadius::same(5))
                        .inner_margin(egui::Margin::symmetric(6, 4))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let row_h = 22.0;
                            egui::ScrollArea::vertical()
                                .id_salt("pack_multi_inputs_scroll")
                                .max_height(list_max_h)
                                .auto_shrink([false, true])
                                .show_rows(ui, row_h, self.pack_inputs.len(), |ui, row_range| {
                                    for idx in row_range {
                                        let entry = &self.pack_inputs[idx];
                                        let (row_rect, row_resp) = ui.allocate_exact_size(
                                            egui::vec2(ui.available_width(), row_h),
                                            egui::Sense::hover(),
                                        );
                                        if row_resp.hovered() {
                                            ui.painter().rect_filled(
                                                row_rect,
                                                egui::CornerRadius::same(3),
                                                BG_CONTROL,
                                            );
                                        }
                                        let inner = row_rect.shrink2(egui::vec2(4.0, 1.0));
                                        let mut rui = ui.new_child(
                                            egui::UiBuilder::new().max_rect(inner).layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                            ),
                                        );
                                        let tag = if entry.is_dir { "Folder" } else { "Plik" };
                                        let tag_col = if entry.is_dir { ACCENT } else { TEXT_MUTED };
                                        rui.label(
                                            egui::RichText::new(tag).size(10.5).color(tag_col),
                                        );
                                        rui.add_space(4.0);
                                        rui.label(
                                            egui::RichText::new(&entry.display_name)
                                                .size(11.5)
                                                .color(if entry.exists {
                                                    TEXT_PRIMARY
                                                } else {
                                                    RED
                                                }),
                                        )
                                        .on_hover_text(entry.path.to_string_lossy().as_ref());

                                        rui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if icon_remove_button(ui, !busy)
                                                    .on_hover_text("Usuń z listy")
                                                    .clicked()
                                                {
                                                    remove_idx = Some(idx);
                                                }
                                                if !entry.is_dir && entry.exists {
                                                    ui.add_space(8.0);
                                                    ui.label(
                                                        egui::RichText::new(format_size(entry.size))
                                                            .monospace()
                                                            .size(10.5)
                                                            .color(TEXT_MUTED),
                                                    );
                                                }
                                            },
                                        );
                                    }
                                });
                        });
                });

                if let Some(idx) = remove_idx {
                    self.remove_pack_input(idx);
                }
            }
        }

        ui.add_space(8.0);

        // Zapisz jako
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            left_label(ui, "Zapisz jako", label_w, 28.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if secondary_button(ui, "Przeglądaj...", 28.0, !busy).clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Archiwum BLITZ", &["blz"])
                        .save_file()
                    {
                        self.pack_output = p.to_string_lossy().into_owned();
                        self.pack_output_auto = false;
                    }
                }
                let out_resp = compact_text_edit(
                    ui,
                    &mut self.pack_output,
                    "Ścieżka archiwum (.blz)...",
                    !busy,
                );
                if out_resp.changed() {
                    self.pack_output_auto = false;
                }
            });
        });

        if self.pack_inputs.len() == 1 {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(label_w + 6.0);
                if let Some(info) = self.single_input_info() {
                    ui.label(egui::RichText::new(info).size(11.5).color(TEXT_MUTED));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if compact_action_button_auto(ui, "+ Dodaj folder", !busy).clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_folders() {
                            self.add_pack_inputs(paths);
                        }
                    }
                    if compact_action_button_auto(ui, "+ Dodaj pliki", !busy).clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_files() {
                            self.add_pack_inputs(paths);
                        }
                    }
                });
            });
        }

        ui.add_space(14.0);
        draw_hairline(ui);
        ui.add_space(14.0);

        // Dwie kompaktowe listy rozwijane obok siebie (Kompresja + Zużycie CPU)
        let total_w = ui.available_width();
        let col_gap = 20.0;
        let col_w = ((total_w - col_gap) * 0.5).max(200.0);
        let right_label_w = 82.0;
        let left_combo_w = (col_w - label_w - 6.0).max(120.0);
        let right_combo_w = (col_w - right_label_w - 6.0).max(120.0);

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;

            // Lewa kolumna: Kompresja
            ui.allocate_ui_with_layout(
                egui::vec2(col_w, 28.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    left_label(ui, "Kompresja", label_w, 28.0);
                    ui.add_enabled_ui(!busy, |ui| {
                        let combo = egui::ComboBox::from_id_salt("combo_compression")
                            .width(left_combo_w)
                            .selected_text(self.compression.label())
                            .show_ui(ui, |ui| {
                                for lvl in CompressionLevel::ALL {
                                    let r = ui.selectable_value(
                                        &mut self.compression,
                                        lvl,
                                        lvl.label(),
                                    );
                                    show_side_tooltip(
                                        &r,
                                        lvl.tooltip(),
                                        egui::RectAlign::RIGHT_START,
                                    );
                                }
                            });
                        if combo.inner.is_none() {
                            combo.response.on_hover_text(self.compression.tooltip());
                        }
                    });
                },
            );

            ui.add_space(col_gap);

            // Prawa kolumna: Zużycie CPU
            ui.allocate_ui_with_layout(
                egui::vec2(col_w, 28.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    left_label(ui, "Zużycie CPU", right_label_w, 28.0);
                    ui.add_enabled_ui(!busy, |ui| {
                        let combo = egui::ComboBox::from_id_salt("combo_priority")
                            .width(right_combo_w)
                            .selected_text(cpu_usage_label(self.priority))
                            .show_ui(ui, |ui| {
                                for mode in [
                                    PriorityMode::Background,
                                    PriorityMode::NormalZeroLag,
                                    PriorityMode::Turbo,
                                ] {
                                    let r = ui.selectable_value(
                                        &mut self.priority,
                                        mode,
                                        cpu_usage_label(mode),
                                    );
                                    show_side_tooltip(
                                        &r,
                                        cpu_usage_tooltip(mode),
                                        egui::RectAlign::LEFT_START,
                                    );
                                }
                            });
                        if combo.inner.is_none() {
                            combo
                                .response
                                .on_hover_text(cpu_usage_tooltip(self.priority));
                        }
                    });
                },
            );
        });

        ui.add_space(12.0);

        // Zwykłe, czyste checkboxy wyrównane do siatki pól
        ui.horizontal(|ui| {
            ui.add_space(label_w + 6.0);
            ui.spacing_mut().item_spacing.x = 20.0;
            ui.add_enabled(
                !busy,
                egui::Checkbox::new(&mut self.use_dedup, "Usuwaj duplikaty"),
            )
            .on_hover_text("Identyczne pliki i fragmenty zapisuje tylko raz.");

            let is_store = self.compression == CompressionLevel::Store;
            ui.add_enabled(
                !busy && !is_store,
                egui::Checkbox::new(&mut self.use_filters, "Dopasuj do typu plików"),
            )
            .on_hover_text("Wykrywa typ danych (programy, pliki binarne) dla lepszej kompresji.");

            let pw_chk = ui
                .add_enabled(
                    !busy,
                    egui::Checkbox::new(&mut self.use_password, "Zabezpiecz hasłem"),
                )
                .on_hover_text("Szyfruje archiwum algorytmem AES-256-GCM (Argon2id).");
            if pw_chk.changed() && !self.use_password {
                self.pack_password.zeroize();
                self.show_pack_password = false;
            }
        });

        if self.use_password {
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                left_label(ui, "Hasło", label_w, 28.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    ui.add_enabled(
                        !busy,
                        egui::Checkbox::new(&mut self.encrypt_names, "Ukryj nazwy plików"),
                    )
                    .on_hover_text("Bez hasła nie będzie widać nawet listy plików w archiwum.");

                    let eye_lbl = if self.show_pack_password {
                        "Ukryj"
                    } else {
                        "Pokaż"
                    };
                    if secondary_button(ui, eye_lbl, 28.0, !busy).clicked() {
                        self.show_pack_password = !self.show_pack_password;
                    }

                    compact_password_edit(
                        ui,
                        &mut self.pack_password,
                        "Wpisz hasło do archiwum...",
                        self.show_pack_password,
                        !busy,
                    );
                });
            });
        }

        let spacer = (ui.available_height() - 50.0).max(18.0);
        ui.add_space(spacer);
        draw_hairline(ui);
        ui.add_space(12.0);

        // Pasek akcji na dole formularza
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let has_input =
                    !self.pack_inputs.is_empty() || !self.pack_single_text.trim().is_empty();
                let has_pw = !self.use_password || !self.pack_password.is_empty();
                let can_start = !busy && has_input && has_pw;
                let mut btn_resp = primary_button(
                    ui,
                    "Utwórz archiwum",
                    156.0,
                    32.0,
                    ACCENT,
                    ACCENT_HOVER,
                    can_start,
                );
                if !can_start && !busy {
                    let msg = if !has_input {
                        "Najpierw wybierz pliki lub foldery."
                    } else {
                        "Wpisz hasło do archiwum."
                    };
                    btn_resp = btn_resp.on_hover_text(msg);
                }
                if btn_resp.clicked() {
                    self.start_pack();
                }
            });
        });
    }

    fn ui_archive_tab(&mut self, ui: &mut egui::Ui) {
        let busy = self.job.is_some();
        let mut req_open_dialog = false;
        let mut req_unlock_locked: Option<(PathBuf, u64)> = None;
        let mut req_unlock_opened: Option<PathBuf> = None;
        let mut req_unpack_all: Option<(PathBuf, Option<Arc<ArchiveKey>>)> = None;
        let mut req_extract_query: Option<(PathBuf, String, Option<Arc<ArchiveKey>>)> = None;

        if let Some(ref locked) = self.locked {
            // Ekran odblokowywania archiwum z ukrytymi nazwami plików
            let locked_path = locked.path.clone();
            let locked_size = locked.disk_size;
            let locked_err = locked.error.clone();
            let arc_name = locked_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| locked_path.to_string_lossy().into_owned());

            ui.horizontal(|ui| {
                ui.label(semibold_text(&arc_name, 14.0, TEXT_PRIMARY))
                    .on_hover_text(locked_path.to_string_lossy().as_ref());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if secondary_button(ui, "Otwórz inne...", 26.0, !busy).clicked() {
                        req_open_dialog = true;
                    }
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new(format!("{}, zaszyfrowane", format_size(locked_size)))
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                });
            });
            ui.add_space(8.0);
            draw_hairline(ui);

            let avail = ui.available_size();
            let (rect, _) = ui.allocate_exact_size(avail, egui::Sense::hover());
            let content_rect = egui::Rect::from_center_size(
                rect.center(),
                egui::vec2(rect.width().min(420.0), 196.0),
            );
            let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(content_rect));
            child_ui.vertical_centered(|ui| {
                draw_lock_emblem(ui, 38.0, 44.0);
                ui.add_space(10.0);
                ui.label(semibold_text("Archiwum jest zaszyfrowane", 14.5, TEXT_PRIMARY));
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("Podaj hasło, aby wyświetlić zawartość i rozpakować pliki.")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(14.0);

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let can_unlock = !busy && !self.unlock_password.is_empty();
                        if primary_button(
                            ui,
                            "Odblokuj",
                            94.0,
                            28.0,
                            ACCENT,
                            ACCENT_HOVER,
                            can_unlock,
                        )
                        .clicked()
                        {
                            req_unlock_locked = Some((locked_path.clone(), locked_size));
                        }
                        let eye_lbl = if self.show_unlock_password {
                            "Ukryj"
                        } else {
                            "Pokaż"
                        };
                        if secondary_button(ui, eye_lbl, 28.0, !busy).clicked() {
                            self.show_unlock_password = !self.show_unlock_password;
                        }
                        let r = compact_password_edit(
                            ui,
                            &mut self.unlock_password,
                            "Hasło...",
                            self.show_unlock_password,
                            !busy,
                        );
                        if r.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && can_unlock
                        {
                            req_unlock_locked = Some((locked_path.clone(), locked_size));
                        }
                    });
                });

                if let Some(ref err) = locked_err {
                    ui.add_space(8.0);
                    ui.label(egui::RichText::new(err).size(12.0).color(RED));
                }
            });
        } else if self.opened.is_none() {
            // Prosty, wyważony ekran startowy
            let avail = ui.available_size();
            let (rect, _) = ui.allocate_exact_size(avail, egui::Sense::hover());
            let painter = ui.painter();

            paint_dashed_rounded_rect(
                painter,
                rect.shrink(2.0),
                8.0,
                egui::Stroke::new(1.0_f32, BORDER_CONTROL),
                7.0,
                5.0,
            );

            let content_rect = egui::Rect::from_center_size(
                rect.center(),
                egui::vec2(rect.width().min(380.0), 156.0),
            );
            let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(content_rect));
            child_ui.vertical_centered(|ui| {
                draw_archive_emblem(ui, 40.0, 46.0);
                ui.add_space(10.0);
                ui.label(semibold_text("Otwórz archiwum .blz", 14.5, TEXT_PRIMARY));
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("Przeciągnij plik .blz na okno albo wybierz go z dysku.")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(14.0);
                if primary_button(
                    ui,
                    "Wybierz plik .blz...",
                    156.0,
                    32.0,
                    ACCENT,
                    ACCENT_HOVER,
                    !busy,
                )
                .clicked()
                {
                    req_open_dialog = true;
                }
            });
        } else {
            // Pasek narzędzi otwartego archiwum (płaski, zwarty jak w 7-Zip / WinRAR)
            let mut needs_unlock_path: Option<PathBuf> = None;
            let mut archive_can_extract = true;

            if let Some(ref arc) = self.opened {
                let is_enc = arc.header.is_encrypted();
                let unlocked = !is_enc || arc.key.is_some();
                archive_can_extract = unlocked;
                if is_enc && arc.key.is_none() {
                    needs_unlock_path = Some(arc.path.clone());
                }

                let ratio = if arc.total_uncompressed > 0 {
                    (arc.archive_disk_size as f64 / arc.total_uncompressed as f64) * 100.0
                } else {
                    100.0
                };
                let arc_name = arc
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| arc.path.to_string_lossy().into_owned());

                ui.horizontal(|ui| {
                    ui.label(semibold_text(&arc_name, 14.0, TEXT_PRIMARY))
                        .on_hover_text(arc.path.to_string_lossy().as_ref());
                    if is_enc {
                        let tag = if unlocked {
                            "(odblokowane)"
                        } else {
                            "(zaszyfrowane)"
                        };
                        let col = if unlocked { GREEN } else { TEXT_MUTED };
                        ui.label(egui::RichText::new(tag).size(11.5).color(col));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, "Otwórz inne...", 26.0, !busy).clicked() {
                            req_open_dialog = true;
                        }
                        ui.add_space(10.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "{} -> {} ({:.1}%), {} plików",
                                format_size(arc.total_uncompressed),
                                format_size(arc.archive_disk_size),
                                ratio,
                                arc.file_count
                            ))
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                        )
                        .on_hover_text(format!(
                            "BLZ v{}, {} bloków, wczytano w {:.2} ms",
                            arc.header.version, arc.block_count, arc.load_ms
                        ));
                    });
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let mut unpack_resp = primary_button(
                        ui,
                        "Rozpakuj wszystko...",
                        140.0,
                        28.0,
                        GREEN,
                        GREEN_HOVER,
                        !busy && unlocked,
                    );
                    if !unlocked && !busy {
                        unpack_resp =
                            unpack_resp.on_hover_text("Najpierw odblokuj archiwum hasłem.");
                    }
                    if unpack_resp.clicked() {
                        req_unpack_all = Some((arc.path.clone(), arc.key.clone()));
                    }

                    let sel_path = self
                        .selected_file_idx
                        .and_then(|idx| arc.files.get(idx))
                        .filter(|f| (f.flags & FLAG_DIR) == 0)
                        .map(|f| f.path.clone());
                    if secondary_button(
                        ui,
                        "Rozpakuj zaznaczony...",
                        28.0,
                        !busy && unlocked && sel_path.is_some(),
                    )
                    .clicked()
                    {
                        if let Some(p) = sel_path {
                            req_extract_query = Some((arc.path.clone(), p, arc.key.clone()));
                        }
                    }

                    ui.add_space(4.0);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !self.search_query.is_empty()
                            && secondary_button(ui, "Wyczyść", 28.0, true).clicked()
                        {
                            self.search_query.clear();
                        }
                        compact_text_edit(ui, &mut self.search_query, "Szukaj pliku...", true);
                    });
                });
            }

            // Kompaktowy pasek hasła dla archiwów z widocznymi nazwami i zaszyfrowaną zawartością
            if let Some(unlock_path) = needs_unlock_path {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    left_label(ui, "Hasło", 46.0, 28.0);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let can_unlock = !busy && !self.unlock_password.is_empty();
                        if primary_button(
                            ui,
                            "Odblokuj",
                            92.0,
                            28.0,
                            ACCENT,
                            ACCENT_HOVER,
                            can_unlock,
                        )
                        .clicked()
                        {
                            req_unlock_opened = Some(unlock_path.clone());
                        }
                        let eye_lbl = if self.show_unlock_password {
                            "Ukryj"
                        } else {
                            "Pokaż"
                        };
                        if secondary_button(ui, eye_lbl, 28.0, !busy).clicked() {
                            self.show_unlock_password = !self.show_unlock_password;
                        }
                        let r = compact_password_edit(
                            ui,
                            &mut self.unlock_password,
                            "Wpisz hasło, aby rozpakować pliki...",
                            self.show_unlock_password,
                            !busy,
                        );
                        if r.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && can_unlock
                        {
                            req_unlock_opened = Some(unlock_path.clone());
                        }
                    });
                });
                if let Some(ref err) = self.unlock_inline_error {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(err).size(11.5).color(RED));
                }
            }

            ui.add_space(10.0);
            draw_hairline(ui);
            ui.add_space(6.0);

            // Tabela plików (60 FPS dla 100 000+ wpisów)
            if let Some(ref arc) = self.opened {
                let q = self.search_query.to_ascii_lowercase();
                let filtered: Vec<usize> = arc
                    .files
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| {
                        (f.flags & FLAG_DIR) == 0
                            && (q.is_empty() || f.path.to_ascii_lowercase().contains(&q))
                    })
                    .map(|(i, _)| i)
                    .collect();

                ui.horizontal(|ui| {
                    let hdr = if q.is_empty() {
                        format!("Nazwa ({})", filtered.len())
                    } else {
                        format!("Nazwa ({} z {})", filtered.len(), arc.file_count)
                    };
                    ui.label(egui::RichText::new(hdr).size(11.5).color(TEXT_MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(74.0);
                        ui.label(egui::RichText::new("Rozmiar").size(11.5).color(TEXT_MUTED));
                    });
                });
                ui.add_space(4.0);

                if filtered.is_empty() {
                    ui.add_space(24.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            egui::RichText::new("Nic nie znaleziono.")
                                .size(12.5)
                                .color(TEXT_MUTED),
                        );
                    });
                } else {
                    let row_h = 24.0;
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show_rows(ui, row_h, filtered.len(), |ui, row_range| {
                            for row_pos in row_range {
                                let fi = filtered[row_pos];
                                let f = &arc.files[fi];
                                let selected = self.selected_file_idx == Some(fi);

                                let (row_rect, row_resp) = ui.allocate_exact_size(
                                    egui::vec2(ui.available_width(), row_h),
                                    egui::Sense::click(),
                                );
                                if row_resp.clicked() {
                                    self.selected_file_idx = Some(fi);
                                }

                                let bg = if selected {
                                    Some(ACCENT_SEL_BG)
                                } else if row_resp.hovered() {
                                    Some(BG_CONTROL)
                                } else if row_pos % 2 == 1 {
                                    Some(egui::Color32::from_rgba_unmultiplied(255, 255, 255, 4))
                                } else {
                                    None
                                };
                                if let Some(fill) = bg {
                                    ui.painter().rect_filled(
                                        row_rect,
                                        egui::CornerRadius::same(4),
                                        fill,
                                    );
                                }

                                let inner = row_rect.shrink2(egui::vec2(8.0, 1.0));
                                let mut row_ui = ui.new_child(
                                    egui::UiBuilder::new()
                                        .max_rect(inner)
                                        .layout(egui::Layout::left_to_right(egui::Align::Center)),
                                );
                                row_ui.label(
                                    egui::RichText::new(&f.path)
                                        .monospace()
                                        .size(11.5)
                                        .color(if selected {
                                            TEXT_PRIMARY
                                        } else {
                                            TEXT_SECONDARY
                                        }),
                                );
                                row_ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if compact_action_button(
                                            ui,
                                            "Rozpakuj",
                                            !busy && archive_can_extract,
                                        )
                                        .clicked()
                                        {
                                            req_extract_query = Some((
                                                arc.path.clone(),
                                                f.path.clone(),
                                                arc.key.clone(),
                                            ));
                                        }
                                        ui.add_space(10.0);
                                        ui.label(
                                            egui::RichText::new(format_size(f.file_size))
                                                .monospace()
                                                .size(11.5)
                                                .color(TEXT_MUTED),
                                        );
                                    },
                                );
                            }
                        });
                }
            }
        }

        if req_open_dialog {
            if let Some(p) = rfd::FileDialog::new()
                .add_filter("Archiwum BLITZ", &["blz"])
                .pick_file()
            {
                self.open_archive(p);
            }
        }
        if let Some((path, disk_size)) = req_unlock_locked {
            self.start_unlock_locked(path, disk_size);
        }
        if let Some(path) = req_unlock_opened {
            self.start_unlock_opened_key(path);
        }
        if let Some((arc_path, key)) = req_unpack_all {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                self.start_unpack_all(arc_path, dir, key);
            }
        }
        if let Some((arc_path, query, key)) = req_extract_query {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                self.start_extract_one(arc_path, query, dir, key);
            }
        }
    }
}

// --- Kompaktowe kontrolki desktopowe ---

fn underline_tab(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let font = if active {
        egui::FontId::new(13.0, semibold_family())
    } else {
        egui::FontId::proportional(13.0)
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), TEXT_PRIMARY);
    let w = galley.size().x + 16.0;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 32.0), egui::Sense::click());
    let col = if active || resp.hovered() {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    ui.painter().text(
        egui::pos2(rect.center().x, rect.center().y - 2.0),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        col,
    );
    if active {
        let bar = egui::Rect::from_min_max(
            egui::pos2(rect.left() + 6.0, rect.bottom() - 2.5),
            egui::pos2(rect.right() - 6.0, rect.bottom()),
        );
        ui.painter()
            .rect_filled(bar, egui::CornerRadius::same(1), ACCENT);
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn left_label(ui: &mut egui::Ui, text: &str, width: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    ui.painter().text(
        egui::pos2(rect.left(), rect.center().y),
        egui::Align2::LEFT_CENTER,
        text,
        egui::FontId::proportional(12.5),
        TEXT_SECONDARY,
    );
}

fn draw_hairline(ui: &mut egui::Ui) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().line_segment(
        [
            egui::pos2(rect.left(), rect.center().y),
            egui::pos2(rect.right(), rect.center().y),
        ],
        egui::Stroke::new(1.0_f32, BORDER_LINE),
    );
}

fn compact_text_edit(
    ui: &mut egui::Ui,
    text: &mut String,
    hint: &str,
    enabled: bool,
) -> egui::Response {
    compact_password_edit(ui, text, hint, true, enabled)
}

fn compact_password_edit(
    ui: &mut egui::Ui,
    text: &mut String,
    hint: &str,
    show_plain: bool,
    enabled: bool,
) -> egui::Response {
    let id = ui.next_auto_id();
    let focused = ui.ctx().memory(|m| m.has_focus(id));
    let border = if focused { ACCENT } else { BORDER_CONTROL };
    let mut inner_resp = None;
    egui::Frame::default()
        .fill(BG_INPUT)
        .stroke(egui::Stroke::new(1.0_f32, border))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(8, 5))
        .show(ui, |ui| {
            let r = ui.add_enabled(
                enabled,
                egui::TextEdit::singleline(text)
                    .id(id)
                    .password(!show_plain)
                    .frame(false)
                    .desired_width(ui.available_width())
                    .font(egui::FontId::proportional(12.5))
                    .text_color(TEXT_PRIMARY)
                    .hint_text(egui::RichText::new(hint).color(TEXT_MUTED)),
            );
            inner_resp = Some(r);
        });
    inner_resp.unwrap()
}

fn primary_button(
    ui: &mut egui::Ui,
    label: &str,
    width: f32,
    height: f32,
    fill: egui::Color32,
    hover_fill: egui::Color32,
    enabled: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(width, height),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let bg = if !enabled {
        BG_CONTROL
    } else if resp.hovered() {
        hover_fill
    } else {
        fill
    };
    let fg = if enabled { TEXT_ON_ACCENT } else { TEXT_MUTED };
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(6), bg);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::new(12.5, semibold_family()),
        fg,
    );
    if enabled && resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn secondary_button(ui: &mut egui::Ui, label: &str, height: f32, enabled: bool) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        egui::FontId::proportional(12.0),
        TEXT_PRIMARY,
    );
    let w = (galley.size().x + 18.0).max(60.0);
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(w, height),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let bg = if !enabled {
        BG_INPUT
    } else if resp.hovered() {
        BG_CONTROL_HOVER
    } else {
        BG_CONTROL
    };
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(5),
        bg,
        egui::Stroke::new(1.0_f32, BORDER_CONTROL),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(12.0),
        if enabled { TEXT_PRIMARY } else { TEXT_MUTED },
    );
    if enabled && resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn cancel_button(ui: &mut egui::Ui, label: &str, height: f32, enabled: bool) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        egui::FontId::proportional(11.5),
        TEXT_PRIMARY,
    );
    let w = (galley.size().x + 18.0).max(62.0);
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(w, height),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let (bg, border, fg) = if !enabled {
        (BG_INPUT, BORDER_LINE, TEXT_MUTED)
    } else if resp.hovered() {
        (BG_DANGER_HOVER, RED, TEXT_PRIMARY)
    } else {
        (BG_CONTROL, BORDER_CONTROL, RED)
    };
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(4),
        bg,
        egui::Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.5),
        fg,
    );
    if enabled && resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn compact_action_button_auto(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        egui::FontId::proportional(11.0),
        TEXT_PRIMARY,
    );
    let w = (galley.size().x + 14.0).max(64.0);
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(w, 20.0),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let bg = if enabled && resp.hovered() {
        BG_CONTROL_HOVER
    } else {
        BG_CONTROL
    };
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(4),
        bg,
        egui::Stroke::new(1.0_f32, BORDER_CONTROL),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.0),
        if enabled { TEXT_SECONDARY } else { TEXT_MUTED },
    );
    if enabled && resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn icon_remove_button(ui: &mut egui::Ui, enabled: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(18.0, 18.0),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    if enabled && resp.hovered() {
        ui.painter()
            .rect_filled(rect, egui::CornerRadius::same(3), BG_DANGER_HOVER);
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let fg = if !enabled {
        TEXT_MUTED
    } else if resp.hovered() {
        RED
    } else {
        TEXT_MUTED
    };
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "×",
        egui::FontId::proportional(13.0),
        fg,
    );
    resp
}

fn compact_action_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(64.0, 20.0),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let bg = if enabled && resp.hovered() {
        BG_CONTROL_HOVER
    } else {
        BG_CONTROL
    };
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(4),
        bg,
        egui::Stroke::new(1.0_f32, BORDER_CONTROL),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.0),
        if enabled { TEXT_PRIMARY } else { TEXT_MUTED },
    );
    if enabled && resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

// --- Wektorowe detale i pasek postępu ---

fn draw_brand_badge(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    p.rect(
        rect,
        egui::CornerRadius::same(5),
        BG_CONTROL,
        egui::Stroke::new(1.0_f32, BORDER_CONTROL),
        egui::StrokeKind::Inside,
    );
    draw_bolt_polygon(p, rect.center(), size * 0.34, ACCENT);
}

fn draw_bolt_polygon(p: &egui::Painter, center: egui::Pos2, scale: f32, color: egui::Color32) {
    let pts = [
        (0.16_f32, -0.96_f32),
        (-0.56, 0.06),
        (-0.02, 0.06),
        (-0.22, 0.96),
        (0.58, -0.10),
        (0.04, -0.10),
    ]
    .map(|(x, y)| egui::pos2(center.x + x * scale, center.y + y * scale));
    p.add(egui::Shape::convex_polygon(
        vec![pts[0], pts[1], pts[2], pts[5]],
        color,
        egui::Stroke::NONE,
    ));
    p.add(egui::Shape::convex_polygon(
        vec![pts[5], pts[2], pts[3], pts[4]],
        color,
        egui::Stroke::NONE,
    ));
}

fn draw_lock_emblem(ui: &mut egui::Ui, w: f32, h: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, h), egui::Sense::hover());
    let p = ui.painter();
    // Pałąk kłódki (łuk u góry)
    let arc_cx = rect.center().x;
    let arc_cy = rect.top() + h * 0.36;
    let arc_r = w * 0.27;
    let mut pts = Vec::with_capacity(17);
    for i in 0..=16 {
        let a = std::f32::consts::PI + std::f32::consts::PI * (i as f32 / 16.0);
        pts.push(egui::pos2(arc_cx + a.cos() * arc_r, arc_cy + a.sin() * arc_r));
    }
    p.add(egui::Shape::line(pts, egui::Stroke::new(2.5_f32, ACCENT)));
    // Korpus kłódki
    let body = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 3.0, rect.top() + h * 0.40),
        egui::pos2(rect.right() - 3.0, rect.bottom() - 2.0),
    );
    p.rect(
        body,
        egui::CornerRadius::same(6),
        BG_CONTROL,
        egui::Stroke::new(1.2_f32, BORDER_CONTROL),
        egui::StrokeKind::Inside,
    );
    // Dziurka od klucza
    let kc = body.center() - egui::vec2(0.0, 2.0);
    p.circle_filled(kc, 3.0, ACCENT);
    p.line_segment(
        [kc, egui::pos2(kc.x, kc.y + 7.0)],
        egui::Stroke::new(2.2_f32, ACCENT),
    );
}

fn draw_archive_emblem(ui: &mut egui::Ui, w: f32, h: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, h), egui::Sense::hover());
    let p = ui.painter();
    p.rect(
        rect,
        egui::CornerRadius::same(6),
        BG_CONTROL,
        egui::Stroke::new(1.0_f32, BORDER_CONTROL),
        egui::StrokeKind::Inside,
    );
    let strip = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 1.0, rect.bottom() - 13.0),
        egui::pos2(rect.right() - 1.0, rect.bottom() - 1.0),
    );
    p.rect_filled(strip, egui::CornerRadius::same(5), ACCENT);
    p.text(
        strip.center(),
        egui::Align2::CENTER_CENTER,
        "BLZ",
        egui::FontId::new(8.5, semibold_family()),
        TEXT_ON_ACCENT,
    );
    let zx = rect.left() + 9.5;
    for i in 0..4 {
        let zy = rect.top() + 7.0 + i as f32 * 5.6;
        let dx = if i % 2 == 0 { -1.5 } else { 1.5 };
        let tooth = egui::Rect::from_center_size(egui::pos2(zx + dx, zy), egui::vec2(4.0, 2.2));
        p.rect_filled(tooth, egui::CornerRadius::same(1), TEXT_SECONDARY);
    }
    draw_bolt_polygon(
        p,
        egui::pos2(rect.center().x + 5.0, rect.top() + 17.0),
        9.5,
        ACCENT,
    );
}

fn paint_dashed_rounded_rect(
    painter: &egui::Painter,
    rect: egui::Rect,
    radius: f32,
    stroke: egui::Stroke,
    dash: f32,
    gap: f32,
) {
    let r = radius.min(rect.width() * 0.5).min(rect.height() * 0.5);
    let draw_dashed_line = |a: egui::Pos2, b: egui::Pos2| {
        let v = b - a;
        let len = v.length();
        if len < 1.0 {
            return;
        }
        let dir = v / len;
        let mut t = 0.0;
        while t < len {
            let t_end = (t + dash).min(len);
            painter.line_segment([a + dir * t, a + dir * t_end], stroke);
            t += dash + gap;
        }
    };

    draw_dashed_line(
        egui::pos2(rect.left() + r, rect.top()),
        egui::pos2(rect.right() - r, rect.top()),
    );
    draw_dashed_line(
        egui::pos2(rect.right(), rect.top() + r),
        egui::pos2(rect.right(), rect.bottom() - r),
    );
    draw_dashed_line(
        egui::pos2(rect.right() - r, rect.bottom()),
        egui::pos2(rect.left() + r, rect.bottom()),
    );
    draw_dashed_line(
        egui::pos2(rect.left(), rect.bottom() - r),
        egui::pos2(rect.left(), rect.top() + r),
    );

    let corners = [
        (
            egui::pos2(rect.right() - r, rect.top() + r),
            -std::f32::consts::FRAC_PI_2,
            0.0,
        ),
        (
            egui::pos2(rect.right() - r, rect.bottom() - r),
            0.0,
            std::f32::consts::FRAC_PI_2,
        ),
        (
            egui::pos2(rect.left() + r, rect.bottom() - r),
            std::f32::consts::FRAC_PI_2,
            std::f32::consts::PI,
        ),
        (
            egui::pos2(rect.left() + r, rect.top() + r),
            std::f32::consts::PI,
            1.5 * std::f32::consts::PI,
        ),
    ];
    for (c, a0, a1) in corners {
        let steps = 5;
        let mut pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let a = a0 + (a1 - a0) * (i as f32 / steps as f32);
            pts.push(egui::pos2(c.x + a.cos() * r, c.y + a.sin() * r));
        }
        painter.add(egui::Shape::line(pts, stroke));
    }
}

fn draw_progress_bar(ui: &mut egui::Ui, frac: f32) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 6.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, egui::CornerRadius::same(3), BG_INPUT);
    let fill_w = (rect.width() * frac.clamp(0.0, 1.0)).max(if frac > 0.0 { 6.0 } else { 0.0 });
    if fill_w > 0.0 {
        let fill_rect = egui::Rect::from_min_size(rect.min, egui::vec2(fill_w, rect.height()));
        p.rect_filled(fill_rect, egui::CornerRadius::same(3), ACCENT);
    }
}

fn draw_speed_sparkline(ui: &mut egui::Ui, history: &VecDeque<f32>, peak_hint: f32) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 32.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect(
        rect,
        egui::CornerRadius::same(5),
        BG_INPUT,
        egui::Stroke::new(1.0_f32, BORDER_LINE),
        egui::StrokeKind::Inside,
    );

    let max_val = history
        .iter()
        .copied()
        .fold(peak_hint.max(50.0), f32::max);
    let pad_x = 6.0;
    let pad_top = 6.0;
    let pad_bot = 4.0;
    let w = (rect.width() - pad_x * 2.0).max(1.0);
    let h = (rect.height() - pad_top - pad_bot).max(1.0);
    let n = history.len();
    let baseline_y = rect.bottom() - pad_bot;

    let points: Vec<egui::Pos2> = history
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = rect.left() + pad_x + (i as f32 / (n - 1) as f32) * w;
            let y = baseline_y - (v / max_val).clamp(0.0, 1.0) * h;
            egui::pos2(x, y)
        })
        .collect();

    let fill_col = egui::Color32::from_rgba_unmultiplied(34, 184, 235, 24);
    for seg in points.windows(2) {
        painter.add(egui::Shape::convex_polygon(
            vec![
                seg[0],
                seg[1],
                egui::pos2(seg[1].x, baseline_y),
                egui::pos2(seg[0].x, baseline_y),
            ],
            fill_col,
            egui::Stroke::NONE,
        ));
    }
    painter.add(egui::Shape::line(
        points,
        egui::Stroke::new(1.5_f32, ACCENT),
    ));
    painter.text(
        egui::pos2(rect.left() + 6.0, rect.top() + 3.0),
        egui::Align2::LEFT_TOP,
        format!("Maks.: {:.0} MB/s", max_val),
        egui::FontId::proportional(10.0),
        TEXT_MUTED,
    );
}

// --- Typografia i styl Windows 11 ---

fn load_first_existing_font(paths: &[&str]) -> Option<Arc<egui::FontData>> {
    for p in paths {
        if let Ok(bytes) = std::fs::read(p) {
            return Some(Arc::new(egui::FontData::from_owned(bytes)));
        }
    }
    None
}

fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    if let Some(regular) = load_first_existing_font(&[
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
    ]) {
        fonts.font_data.insert("win_regular".to_owned(), regular);
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "win_regular".to_owned());
    }

    let mut semibold_chain = Vec::new();
    if let Some(sb) = load_first_existing_font(&[
        r"C:\Windows\Fonts\seguisb.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
    ]) {
        fonts.font_data.insert("win_semibold".to_owned(), sb);
        semibold_chain.push("win_semibold".to_owned());
    }
    if let Some(prop) = fonts.families.get(&egui::FontFamily::Proportional) {
        semibold_chain.extend(prop.iter().cloned());
    }
    fonts.families.insert(semibold_family(), semibold_chain);

    if let Some(mono) = load_first_existing_font(&[
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ]) {
        fonts.font_data.insert("win_mono".to_owned(), mono);
        fonts
            .families
            .entry(egui::FontFamily::Monospace)
            .or_default()
            .insert(0, "win_mono".to_owned());
    }

    ctx.set_fonts(fonts);
}

fn setup_native_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CHROME;
    visuals.window_stroke = egui::Stroke::new(1.0_f32, BORDER_CONTROL);
    visuals.panel_fill = BG_WINDOW;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_CHROME;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = ACCENT_SEL_BG;
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, ACCENT);

    visuals.widgets.noninteractive.bg_fill = BG_CHROME;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER_LINE);

    // Dopasowanie stylu ComboBox i Checkbox do natywnych kontrolek
    visuals.widgets.inactive.bg_fill = BG_INPUT;
    visuals.widgets.inactive.weak_bg_fill = BG_INPUT;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER_CONTROL);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = BG_CONTROL_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_CONTROL_HOVER;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(5);

    visuals.widgets.active.bg_fill = BG_CONTROL_HOVER;
    visuals.widgets.active.weak_bg_fill = BG_CONTROL_HOVER;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(5);

    visuals.widgets.open.bg_fill = BG_CONTROL;
    visuals.widgets.open.weak_bg_fill = BG_CONTROL;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.open.corner_radius = egui::CornerRadius::same(5);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.interact_size.y = 26.0;
    style.spacing.combo_height = 220.0;
    style.spacing.tooltip_width = 230.0;
    style.spacing.button_padding = egui::vec2(8.0, 5.0);
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating = true;
    style.interaction.show_tooltips_only_when_still = false;
    style.interaction.tooltip_delay = 0.22;
    style.interaction.tooltip_grace_time = 0.0;
    ctx.set_style(style);
}

fn load_window_icon() -> Arc<egui::IconData> {
    const ICON_RGBA: &[u8] = include_bytes!("../../assets/blitz_app_64.rgba");
    Arc::new(egui::IconData {
        rgba: ICON_RGBA.to_vec(),
        width: 64,
        height: 64,
    })
}

fn main() -> eframe::Result {
    let initial_paths: Vec<PathBuf> = std::env::args_os()
        .skip(1)
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([860.0, 520.0])
            .with_min_inner_size([680.0, 420.0])
            .with_icon(load_window_icon())
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "BLITZ",
        options,
        Box::new(move |cc| Ok(Box::new(BlitzGuiApp::new(cc, initial_paths)))),
    )
}
