use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Bezblokadowy licznik postępu współdzielony z GUI (odczyt 60 FPS bez żadnych mutexów!).
pub struct LiveProgress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub dedup_saved: AtomicU64,
    pub cancelled: AtomicBool,
}

impl LiveProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
            dedup_saved: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
        })
    }

    #[inline(always)]
    pub fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
    }

    #[inline(always)]
    pub fn add_done(&self, bytes: u64) {
        self.done.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline(always)]
    pub fn add_dedup(&self, bytes: u64) {
        self.dedup_saved.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline(always)]
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    #[inline(always)]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

struct ProgressState {
    done: AtomicU64,
    total: u64,
    stop: AtomicBool,
    drew_once: AtomicBool,
}

pub struct ProgressBar {
    state: Arc<ProgressState>,
    external: Option<Arc<LiveProgress>>,
    handle: Option<JoinHandle<()>>,
}

impl ProgressBar {
    pub fn start(
        total_bytes: u64,
        label: &'static str,
        enabled: bool,
        external: Option<Arc<LiveProgress>>,
    ) -> Self {
        if let Some(ref ext) = external {
            ext.set_total(total_bytes);
        }

        let state = Arc::new(ProgressState {
            done: AtomicU64::new(0),
            total: total_bytes,
            stop: AtomicBool::new(false),
            drew_once: AtomicBool::new(false),
        });

        let handle = if enabled && total_bytes > 0 {
            let st = Arc::clone(&state);
            Some(thread::spawn(move || {
                let start = Instant::now();
                thread::sleep(Duration::from_millis(120));

                while !st.stop.load(Ordering::Relaxed) {
                    let done = st.done.load(Ordering::Relaxed).min(st.total);
                    let secs = start.elapsed().as_secs_f64().max(0.001);
                    let pct = (done as f64 / st.total as f64) * 100.0;
                    let mb_s = (done as f64 / (1024.0 * 1024.0)) / secs;
                    let eta = if done > 0 && done < st.total {
                        let rem = (st.total - done) as f64;
                        let rate = done as f64 / secs;
                        if rate > 1.0 { rem / rate } else { 0.0 }
                    } else {
                        0.0
                    };

                    let width = 22usize;
                    let filled = ((pct / 100.0) * width as f64).round() as usize;
                    let filled = filled.min(width);
                    let mut bar = String::with_capacity(width);
                    for i in 0..width {
                        if i < filled {
                            bar.push('=');
                        } else if i == filled && filled < width {
                            bar.push('>');
                        } else {
                            bar.push(' ');
                        }
                    }

                    let mut err = io::stderr().lock();
                    let _ = write!(
                        err,
                        "\r{} [{}] {:5.1}% | {:>7.1} MiB/s | ETA {:4.1}s   ",
                        label, bar, pct, mb_s, eta
                    );
                    let _ = err.flush();
                    st.drew_once.store(true, Ordering::Relaxed);

                    thread::sleep(Duration::from_millis(65));
                }
            }))
        } else {
            None
        };

        Self {
            state,
            external,
            handle,
        }
    }

    #[inline(always)]
    pub fn add(&self, bytes: u64) {
        self.state.done.fetch_add(bytes, Ordering::Relaxed);
        if let Some(ref ext) = self.external {
            ext.add_done(bytes);
        }
    }

    #[inline(always)]
    pub fn add_dedup(&self, bytes: u64) {
        if let Some(ref ext) = self.external {
            ext.add_dedup(bytes);
        }
    }

    pub fn finish(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.state.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if self.state.drew_once.swap(false, Ordering::Relaxed) {
            let mut err = io::stderr().lock();
            let _ = write!(
                err,
                "\r                                                                              \r"
            );
            let _ = err.flush();
        }
    }
}

impl Drop for ProgressBar {
    fn drop(&mut self) {
        self.stop_inner();
    }
}