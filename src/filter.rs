use crate::codec::{blitz_v3, fast_lz};
use anyhow::{bail, Result};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterId {
    None = 0,
    BcjX86 = 1,
    Delta1 = 2,
    Shuffle2Delta = 3,
    Shuffle4Delta = 4,
    Shuffle4 = 5,
    BcjX86Smart = 6,
}

impl FilterId {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::BcjX86),
            2 => Ok(Self::Delta1),
            3 => Ok(Self::Shuffle2Delta),
            4 => Ok(Self::Shuffle4Delta),
            5 => Ok(Self::Shuffle4),
            6 => Ok(Self::BcjX86Smart),
            _ => bail!("Nieznany filter_id: {}", v),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::BcjX86 => "BCJ",
            Self::Delta1 => "Delta1",
            Self::Shuffle2Delta => "Shuf2+D",
            Self::Shuffle4Delta => "Shuf4+D",
            Self::Shuffle4 => "Shuf4",
            Self::BcjX86Smart => "BCJ2",
        }
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let inv = 1.0f64 / (data.len() as f64);
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) * inv;
            h -= p * p.log2();
        }
    }
    h
}

/// Realna estymacja rozmiaru po LZ77 + rANS na małej próbce (~25 us).
#[inline]
fn estimate_lz_rans(sample: &[u8]) -> (usize, f64) {
    let lz = fast_lz::compress(sample);
    let est = (lz.len() as f64) * (shannon_entropy(&lz) / 8.0);
    (lz.len(), est)
}

fn looks_like_x86(sample: &[u8]) -> bool {
    if sample.len() < 4096 {
        return false;
    }
    let mut zeros = 0usize;
    let mut e8_total = 0usize;
    let mut e8_valid = 0usize;

    let limit = sample.len() - 5;
    let mut i = 0usize;
    while i < limit {
        let b = sample[i];
        if b == 0 {
            zeros += 1;
        } else if b == 0xE8 {
            e8_total += 1;
            let hi = sample[i + 4];
            if hi == 0x00 || hi == 0xFF {
                e8_valid += 1;
                i += 5;
                continue;
            }
        }
        i += 1;
    }

    zeros < (sample.len() * 7) / 10 && e8_valid >= 16 && e8_valid * 100 >= e8_total * 35
}

/// Zbiera 3-punktową próbkę z bloku (15%, 45%, 75%), aby nie przeoczyć sekcji `.text` ani struktur binarnych.
fn build_multi_sample(data: &[u8], slice_len: usize) -> Vec<u8> {
    if data.len() <= slice_len * 3 {
        return data.to_vec();
    }
    let max_start = data.len() - slice_len;
    let starts = [
        (max_start * 15) / 100,
        (max_start * 45) / 100,
        (max_start * 75) / 100,
    ];
    let mut out = Vec::with_capacity(slice_len * 3);
    for s in starts {
        out.extend_from_slice(&data[s..s + slice_len]);
    }
    out
}

/// Dobiera filtr TYLKO wtedy, gdy realnie zmniejsza estymację LZ+rANS na próbce!
pub fn auto_select_filter(data: &[u8]) -> FilterId {
    auto_select_filter_for_level(data, 2)
}

/// Dobór filtra dostosowany do poziomu kompresji:
/// - L2: szybki estymator FastLz + entropia (zero narzutu na Turbo).
/// - L3/L4: próbkowanie 3-punktowe + realna weryfikacja BlitzV3 na próbce (łapie BCJ na `.exe`/`.dll`
///   i chroni przed nietrafionym Shuffle na danych mieszanych).
pub fn auto_select_filter_for_level(data: &[u8], level: u8) -> FilterId {
    if data.len() < 8192 {
        return FilterId::None;
    }

    if level <= 2 {
        let sample_len = data.len().min(24 * 1024);
        let start = ((data.len() - sample_len) * 3) / 10;
        let sample = &data[start..start + sample_len];

        let (raw_lz_len, est_raw) = estimate_lz_rans(sample);
        if est_raw <= 64.0 {
            return FilterId::None;
        }

        if looks_like_x86(sample) {
            let mut bcj = sample.to_vec();
            bcj_x86_encode(&mut bcj);
            let (_, est_bcj) = estimate_lz_rans(&bcj);
            if est_bcj < est_raw * 0.97 {
                return FilterId::BcjX86;
            }
        }

        if raw_lz_len * 100 < sample.len() * 45 {
            return FilterId::None;
        }

        let candidates = [
            (FilterId::Delta1, delta1_encode(sample)),
            (FilterId::Shuffle2Delta, shuffle_delta_encode(sample, 2)),
            (FilterId::Shuffle4Delta, shuffle_delta_encode(sample, 4)),
            (FilterId::Shuffle4, shuffle_only_encode(sample, 4)),
        ];

        let mut best_id = FilterId::None;
        let mut best_est = est_raw * 0.94;

        for (fid, transformed) in candidates {
            let (_, est) = estimate_lz_rans(&transformed);
            if est < best_est {
                best_est = est;
                best_id = fid;
            }
        }

        return best_id;
    }

    // L3 / L4: 3-punktowa próbka (do 3 x 24 KiB = 72 KiB) i realna weryfikacja BlitzV3
    let slice_len = if level >= 4 { 32 * 1024 } else { 24 * 1024 };
    let sample = build_multi_sample(data, slice_len);
    let (raw_lz_len, est_raw) = estimate_lz_rans(&sample);
    if est_raw <= 64.0 {
        return FilterId::None;
    }

    // Sprawdź sygnaturę x86 w dowolnym z 3 okien bloku (np. sekcja .text w .exe/.dll)
    let has_x86 = if data.len() <= slice_len * 3 {
        looks_like_x86(data)
    } else {
        let max_start = data.len() - slice_len;
        [15usize, 45, 75]
            .iter()
            .any(|&pct| {
                let s = (max_start * pct) / 100;
                looks_like_x86(&data[s..s + slice_len])
            })
    };

    let mut short_list: Vec<(FilterId, Vec<u8>)> = Vec::with_capacity(4);
    if has_x86 {
        let mut bcj_smart = sample.clone();
        bcj_x86_smart_encode(&mut bcj_smart);
        short_list.push((FilterId::BcjX86Smart, bcj_smart));

        let mut bcj = sample.clone();
        bcj_x86_encode(&mut bcj);
        short_list.push((FilterId::BcjX86, bcj));
    }

    if raw_lz_len * 100 >= sample.len() * 35 {
        let mut best_struct: Option<(FilterId, Vec<u8>, f64)> = None;
        for (fid, transformed) in [
            (FilterId::Delta1, delta1_encode(&sample)),
            (FilterId::Shuffle2Delta, shuffle_delta_encode(&sample, 2)),
            (FilterId::Shuffle4Delta, shuffle_delta_encode(&sample, 4)),
            (FilterId::Shuffle4, shuffle_only_encode(&sample, 4)),
        ] {
            let (_, est) = estimate_lz_rans(&transformed);
            if est < est_raw * 0.96 {
                if best_struct.as_ref().map_or(true, |b| est < b.2) {
                    best_struct = Some((fid, transformed, est));
                }
            }
        }
        if let Some((fid, transformed, _)) = best_struct {
            short_list.push((fid, transformed));
        }
    }

    if short_list.is_empty() {
        return FilterId::None;
    }

    // Realny pomiar prawdziwym BlitzV3 L2 na próbce (eliminuje fałszywe trafienia Shuf4+D i precyzyjnie łapie BCJ!)
    let base_len = blitz_v3::compress(&sample, 2).len();
    let mut best_id = FilterId::None;
    let mut best_len = base_len - (base_len / 200); // wymagamy min. 0.5% realnego zysku

    for (fid, transformed) in short_list {
        let clen = blitz_v3::compress(&transformed, 2).len();
        if clen < best_len {
            best_len = clen;
            best_id = fid;
        }
    }

    best_id
}

pub fn apply_filter(id: FilterId, data: &[u8]) -> Vec<u8> {
    match id {
        FilterId::None => data.to_vec(),
        FilterId::BcjX86 => {
            let mut out = data.to_vec();
            bcj_x86_encode(&mut out);
            out
        }
        FilterId::BcjX86Smart => {
            let mut out = data.to_vec();
            bcj_x86_smart_encode(&mut out);
            out
        }
        FilterId::Delta1 => delta1_encode(data),
        FilterId::Shuffle2Delta => shuffle_delta_encode(data, 2),
        FilterId::Shuffle4Delta => shuffle_delta_encode(data, 4),
        FilterId::Shuffle4 => shuffle_only_encode(data, 4),
    }
}

pub fn reverse_filter(id: FilterId, mut data: Vec<u8>) -> Vec<u8> {
    match id {
        FilterId::None => data,
        FilterId::BcjX86 => {
            bcj_x86_decode(&mut data);
            data
        }
        FilterId::BcjX86Smart => {
            bcj_x86_smart_decode(&mut data);
            data
        }
        FilterId::Delta1 => delta1_decode(&data),
        FilterId::Shuffle2Delta => shuffle_delta_decode(&data, 2),
        FilterId::Shuffle4Delta => shuffle_delta_decode(&data, 4),
        FilterId::Shuffle4 => shuffle_only_decode(&data, 4),
    }
}

/// Selektywny filtr x86/x86-64 BCJ (100% ścisła bijekcja przez warunek braku 0xE8/0xE9 w oknie
/// `prev_end..i` w odległości <= 3 B): konwertuje `0xE8`/`0xE9` z bajtem znaku `0x00`/`0xFF`
/// (±16 MiB skok rel32), nie psując fałszywych bajtów `0xE8`/`0xE9` w sekcjach `.rdata`/`.rsrc`!
fn bcj_x86_smart_encode(data: &mut [u8]) {
    let n = data.len();
    let mut i = 0usize;
    let mut prev_end = 0usize;
    while i + 5 <= n {
        let op = data[i];
        if (op == 0xE8 || op == 0xE9) && (data[i + 4] == 0x00 || data[i + 4] == 0xFF) {
            let check_from = prev_end.max(i.saturating_sub(3));
            let conflict = data[check_from..i]
                .iter()
                .any(|&b| b == 0xE8 || b == 0xE9);
            if !conflict {
                let lo24 = (data[i + 1] as u32)
                    | ((data[i + 2] as u32) << 8)
                    | ((data[i + 3] as u32) << 16);
                let abs24 = lo24.wrapping_add((i + 5) as u32) & 0x00FF_FFFF;
                data[i + 1] = abs24 as u8;
                data[i + 2] = (abs24 >> 8) as u8;
                data[i + 3] = (abs24 >> 16) as u8;
                i += 5;
                prev_end = i;
                continue;
            }
        }
        i += 1;
    }
}

fn bcj_x86_smart_decode(data: &mut [u8]) {
    let n = data.len();
    let mut i = 0usize;
    let mut prev_end = 0usize;
    while i + 5 <= n {
        let op = data[i];
        if (op == 0xE8 || op == 0xE9) && (data[i + 4] == 0x00 || data[i + 4] == 0xFF) {
            let check_from = prev_end.max(i.saturating_sub(3));
            let conflict = data[check_from..i]
                .iter()
                .any(|&b| b == 0xE8 || b == 0xE9);
            if !conflict {
                let abs24 = (data[i + 1] as u32)
                    | ((data[i + 2] as u32) << 8)
                    | ((data[i + 3] as u32) << 16);
                let rel24 = abs24.wrapping_sub((i + 5) as u32) & 0x00FF_FFFF;
                data[i + 1] = rel24 as u8;
                data[i + 2] = (rel24 >> 8) as u8;
                data[i + 3] = (rel24 >> 16) as u8;
                i += 5;
                prev_end = i;
                continue;
            }
        }
        i += 1;
    }
}

fn bcj_x86_encode(data: &mut [u8]) {
    let n = data.len();
    let mut i = 0usize;
    while i + 5 <= n {
        let op = data[i];
        if op == 0xE8 || op == 0xE9 {
            let rel = u32::from_le_bytes(data[i + 1..i + 5].try_into().unwrap());
            let abs = rel.wrapping_add((i + 5) as u32);
            data[i + 1..i + 5].copy_from_slice(&abs.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn bcj_x86_decode(data: &mut [u8]) {
    let n = data.len();
    let mut i = 0usize;
    while i + 5 <= n {
        let op = data[i];
        if op == 0xE8 || op == 0xE9 {
            let abs = u32::from_le_bytes(data[i + 1..i + 5].try_into().unwrap());
            let rel = abs.wrapping_sub((i + 5) as u32);
            data[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn delta1_encode(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut prev = 0u8;
    for (o, &b) in out.iter_mut().zip(data.iter()) {
        *o = b.wrapping_sub(prev);
        prev = b;
    }
    out
}

fn delta1_decode(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut prev = 0u8;
    for (o, &b) in out.iter_mut().zip(data.iter()) {
        prev = prev.wrapping_add(b);
        *o = prev;
    }
    out
}

fn shuffle_only_encode(data: &[u8], stride: usize) -> Vec<u8> {
    let n = data.len();
    if n < stride * 2 {
        return data.to_vec();
    }
    let mut out = vec![0u8; n];
    let count = n / stride;
    let tail_start = count * stride;
    let mut pos = 0usize;

    for lane in 0..stride {
        let mut idx = lane;
        for _ in 0..count {
            out[pos] = data[idx];
            pos += 1;
            idx += stride;
        }
    }
    if tail_start < n {
        out[pos..].copy_from_slice(&data[tail_start..]);
    }
    out
}

fn shuffle_only_decode(data: &[u8], stride: usize) -> Vec<u8> {
    let n = data.len();
    if n < stride * 2 {
        return data.to_vec();
    }
    let mut out = vec![0u8; n];
    let count = n / stride;
    let tail_start = count * stride;
    let mut pos = 0usize;

    for lane in 0..stride {
        let mut idx = lane;
        for _ in 0..count {
            out[idx] = data[pos];
            pos += 1;
            idx += stride;
        }
    }
    if tail_start < n {
        out[tail_start..].copy_from_slice(&data[pos..]);
    }
    out
}

fn shuffle_delta_encode(data: &[u8], stride: usize) -> Vec<u8> {
    let n = data.len();
    if n < stride * 2 {
        return data.to_vec();
    }
    let mut out = vec![0u8; n];
    let count = n / stride;
    let tail_start = count * stride;
    let mut pos = 0usize;

    for lane in 0..stride {
        let mut prev = 0u8;
        let mut idx = lane;
        for _ in 0..count {
            let b = data[idx];
            out[pos] = b.wrapping_sub(prev);
            prev = b;
            pos += 1;
            idx += stride;
        }
    }
    if tail_start < n {
        out[pos..].copy_from_slice(&data[tail_start..]);
    }
    out
}

fn shuffle_delta_decode(data: &[u8], stride: usize) -> Vec<u8> {
    let n = data.len();
    if n < stride * 2 {
        return data.to_vec();
    }
    let mut out = vec![0u8; n];
    let count = n / stride;
    let tail_start = count * stride;
    let mut pos = 0usize;

    for lane in 0..stride {
        let mut prev = 0u8;
        let mut idx = lane;
        for _ in 0..count {
            prev = prev.wrapping_add(data[pos]);
            out[idx] = prev;
            pos += 1;
            idx += stride;
        }
    }
    if tail_start < n {
        out[tail_start..].copy_from_slice(&data[pos..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_filters_exact_bijection() {
        for len in [0usize, 1, 2, 3, 4, 5, 7, 13, 1024, 65_537] {
            let raw: Vec<u8> = (0..len)
                .map(|i| ((i as u32).wrapping_mul(2_654_435_761) >> 24) as u8)
                .collect();
            for fid in [
                FilterId::None,
                FilterId::BcjX86,
                FilterId::BcjX86Smart,
                FilterId::Delta1,
                FilterId::Shuffle2Delta,
                FilterId::Shuffle4Delta,
                FilterId::Shuffle4,
            ] {
                let enc = apply_filter(fid, &raw);
                let dec = reverse_filter(fid, enc);
                assert_eq!(raw, dec, "Błąd filtra {:?} dla len={}", fid, len);
            }
        }

        // Test patologiczny na gęstym strumieniu {0xE8, 0xE9, 0x00, 0xFF, 0x01} (weryfikacja bijekcji BCJ2!)
        let alphabet = [0xE8u8, 0xE9, 0x00, 0xFF, 0x01, 0xFE, 0x10];
        let mut s = 0x1234_5678u32;
        let dense: Vec<u8> = (0..100_003)
            .map(|_| {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                alphabet[((s >> 24) as usize) % alphabet.len()]
            })
            .collect();
        let enc = apply_filter(FilterId::BcjX86Smart, &dense);
        let dec = reverse_filter(FilterId::BcjX86Smart, enc);
        assert_eq!(dense, dec, "BcjX86Smart musi być ścisłą bijekcją nawet na gęstym 0xE8/0xE9!");
    }
}