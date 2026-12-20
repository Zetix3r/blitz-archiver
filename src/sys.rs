use std::fs::File;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorityMode {
    NormalZeroLag,
    Background,
    Turbo,
}

impl PriorityMode {
    pub fn default_threads(self, hw_threads: usize) -> usize {
        match self {
            Self::Turbo => hw_threads.max(1),
            Self::NormalZeroLag => {
                if hw_threads >= 8 {
                    hw_threads - 2
                } else if hw_threads >= 4 {
                    hw_threads - 1
                } else {
                    hw_threads.max(1)
                }
            }
            Self::Background => (hw_threads / 2).max(1),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NormalZeroLag => "Zbalansowany",
            Self::Background => "W tle",
            Self::Turbo => "Maksymalna wydajność",
        }
    }
}

pub fn hw_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

/// Otwiera plik do szybkiego sekwencyjnego odczytu (na Windows z `FILE_FLAG_SEQUENTIAL_SCAN`,
/// co poprawia prefetch Cache Managera i zapobiega zapychaniu RAM przy archiwach 50+ GB).
#[cfg(windows)]
pub fn open_sequential_read(path: &Path) -> io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
}

#[cfg(not(windows))]
pub fn open_sequential_read(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Rezerwuje ciągłe klastry na NTFS (`FileAllocationInfo`) BEZ przesuwania EOF i BEZ pułapki VDL!
/// Plik pozostaje o długości 0 B i podczas zapisu sekwencyjnego 0 -> EOF ma zero fragmentacji i zero zerowania.
#[cfg(windows)]
pub fn preallocate_file(file: &File, size: u64) -> bool {
    use std::os::windows::io::AsRawHandle;

    if size == 0 || size > i64::MAX as u64 {
        return false;
    }
    const FILE_ALLOCATION_INFO_CLASS: u32 = 5;

    #[repr(C)]
    struct FileAllocationInfo {
        allocation_size: i64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileInformationByHandle(
            h_file: *mut core::ffi::c_void,
            file_information_class: u32,
            lp_file_information: *const core::ffi::c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }

    let info = FileAllocationInfo {
        allocation_size: size as i64,
    };
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FILE_ALLOCATION_INFO_CLASS,
            (&info as *const FileAllocationInfo).cast(),
            core::mem::size_of::<FileAllocationInfo>() as u32,
        ) != 0
    }
}

#[cfg(not(windows))]
pub fn preallocate_file(_file: &File, _size: u64) -> bool {
    false
}

/// Włącza lub wyłącza atrybut `FILE_ATTRIBUTE_SPARSE_FILE` na NTFS (`FSCTL_SET_SPARSE`).
/// Dla plików zapisywanych poza kolejnością (FastCDC dedup) eliminuje synchroniczne zerowanie VDL na SSD;
/// po zapisaniu wszystkich bajtów flaga jest czysto zdejmowana (`sparse = false`).
#[cfg(windows)]
pub fn set_file_sparse(file: &File, sparse: bool) -> bool {
    use std::os::windows::io::AsRawHandle;

    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;

    #[repr(C)]
    struct FileSetSparseBuffer {
        set_sparse: u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            h_device: *mut core::ffi::c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *const core::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut core::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    let buf = FileSetSparseBuffer {
        set_sparse: u8::from(sparse),
    };
    let mut returned: u32 = 0;
    unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            (&buf as *const FileSetSparseBuffer).cast(),
            core::mem::size_of::<FileSetSparseBuffer>() as u32,
            core::ptr::null_mut(),
            0,
            &mut returned,
            core::ptr::null_mut(),
        ) != 0
    }
}

#[cfg(not(windows))]
pub fn set_file_sparse(_file: &File, _sparse: bool) -> bool {
    false
}

#[cfg(windows)]
pub fn apply_process_priority(mode: PriorityMode) {
    const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
    const IDLE_PRIORITY_CLASS: u32 = 0x0000_0040;
    const PROCESS_MODE_BACKGROUND_BEGIN: u32 = 0x0010_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn SetPriorityClass(h_process: *mut core::ffi::c_void, dw_priority_class: u32) -> i32;
    }

    unsafe {
        let proc = GetCurrentProcess();
        match mode {
            PriorityMode::Turbo => {}
            PriorityMode::NormalZeroLag => {
                SetPriorityClass(proc, BELOW_NORMAL_PRIORITY_CLASS);
            }
            PriorityMode::Background => {
                if SetPriorityClass(proc, PROCESS_MODE_BACKGROUND_BEGIN) == 0 {
                    SetPriorityClass(proc, IDLE_PRIORITY_CLASS);
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub fn apply_process_priority(_mode: PriorityMode) {}

/// Ustawia priorytet TYLKO bieżącego wątku roboczego (używane przez GUI, by okno było zawsze 60 FPS!).
#[cfg(windows)]
pub fn apply_thread_priority(mode: PriorityMode) {
    const THREAD_PRIORITY_NORMAL: i32 = 0;
    const THREAD_PRIORITY_BELOW_NORMAL: i32 = -1;
    const THREAD_PRIORITY_IDLE: i32 = -15;
    const THREAD_MODE_BACKGROUND_BEGIN: i32 = 0x0001_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThread() -> *mut core::ffi::c_void;
        fn SetThreadPriority(h_thread: *mut core::ffi::c_void, n_priority: i32) -> i32;
    }

    unsafe {
        let th = GetCurrentThread();
        match mode {
            PriorityMode::Turbo => {
                SetThreadPriority(th, THREAD_PRIORITY_NORMAL);
            }
            PriorityMode::NormalZeroLag => {
                SetThreadPriority(th, THREAD_PRIORITY_BELOW_NORMAL);
            }
            PriorityMode::Background => {
                if SetThreadPriority(th, THREAD_MODE_BACKGROUND_BEGIN) == 0 {
                    SetThreadPriority(th, THREAD_PRIORITY_IDLE);
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub fn apply_thread_priority(_mode: PriorityMode) {}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::windows::fs::MetadataExt;

    #[test]
    fn ntfs_sparse_and_prealloc_helpers_leave_clean_attributes() {
        const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0200;
        let dir = std::env::temp_dir().join(format!("blitz_sys_ntfs_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Preallocation nie zmienia EOF (0 -> zapis sekwencyjny -> brak pułapki VDL)
        let p_pre = dir.join("prealloc.bin");
        {
            let mut f = File::create(&p_pre).unwrap();
            let _ = preallocate_file(&f, 1024 * 1024);
            assert_eq!(f.metadata().unwrap().len(), 0);
            f.write_all(&vec![0x5Au8; 1024 * 1024]).unwrap();
            assert_eq!(f.metadata().unwrap().len(), 1024 * 1024);
        }

        // 2. Sparse na czas zapisu poza kolejnością, potem zdjęcie flagi sparse (z zerami i danymi)
        for (name, byte_val) in [("sparse_data.bin", 0xABu8), ("sparse_zeros.bin", 0x00u8)] {
            let p = dir.join(name);
            {
                let mut f = File::create(&p).unwrap();
                let marked = set_file_sparse(&f, true);
                f.set_len(2 * 1024 * 1024).unwrap();
                // Najpierw sam koniec pliku (na zwykłym NTFS wywołałoby zerowanie VDL!)
                f.seek(SeekFrom::Start(2 * 1024 * 1024 - 65_536)).unwrap();
                f.write_all(&vec![byte_val; 65_536]).unwrap();
                // Potem początek -> koniec
                f.seek(SeekFrom::Start(0)).unwrap();
                f.write_all(&vec![byte_val; 2 * 1024 * 1024 - 65_536]).unwrap();
                if marked {
                    assert!(
                        set_file_sparse(&f, false),
                        "Zdjęcie flagi sparse po pełnym zapisie musi się udać ({})",
                        name
                    );
                }
            }
            let meta = std::fs::metadata(&p).unwrap();
            assert_eq!(meta.len(), 2 * 1024 * 1024);
            assert_eq!(
                meta.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE,
                0,
                "Plik końcowy nie powinien zachować atrybutu SPARSE ({})",
                name
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}