pub fn is_known_incompressible_ext(ext: &str) -> bool {
    matches!(
        ext,
        "mp4" | "mkv" | "webm" | "avi" | "mov" | "mp3" | "aac" | "ogg" | "flac"
            | "jpg" | "jpeg" | "png" | "webp" | "avif" | "heic" | "gif"
            | "zip" | "rar" | "7z" | "gz" | "xz" | "zst" | "bz2" | "lz4" | "br"
            | "docx" | "xlsx" | "pptx" | "apk" | "jar" | "whl"
    )
}

pub fn should_bypass_compression(data: &[u8]) -> bool {
    if data.len() < 1024 {
        return false;
    }

    let mut counts = [0u32; 256];
    let sample_len = 1024usize;
    let total_samples: usize;

    if data.len() <= sample_len * 4 {
        for &b in data {
            counts[b as usize] += 1;
        }
        total_samples = data.len();
    } else {
        let max_start = data.len() - sample_len;
        let offsets = [
            max_start / 10,
            (max_start * 35) / 100,
            (max_start * 65) / 100,
            (max_start * 90) / 100,
        ];
        for start in offsets {
            for &b in &data[start..start + sample_len] {
                counts[b as usize] += 1;
            }
        }
        total_samples = sample_len * 4;
    }

    let inv_total = 1.0f64 / (total_samples as f64);
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) * inv_total;
            entropy -= p * p.log2();
        }
    }

    entropy > 7.85
}