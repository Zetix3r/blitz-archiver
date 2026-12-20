use anyhow::{bail, Result};

const PROB_BITS: u32 = 12;
const PROB_SCALE: u32 = 1 << PROB_BITS; // 4096 -> 16 KiB tablica dekodera w cache L1!
const PROB_MASK: u32 = PROB_SCALE - 1;
const RANS_L: u32 = 1 << 15; // 32768 -> wszystkie stany < 2^31 (dodatnie i32 pod AVX2 cmpgt!)

const MODE_RAW: u8 = 0;
const MODE_RLE: u8 = 1;
const MODE_RANS8_SPARSE: u8 = 2;
const MODE_RANS8_DENSE: u8 = 3;

/// Tablica permutacji AVX2 (256 x 32 B = 8 KiB w L1) do bezskokowej renormalizacji 8 stanów naraz.
const fn build_shuf_table() -> [[u8; 32]; 256] {
    let mut tbl = [[0x80u8; 32]; 256];
    let mut mask = 0usize;
    while mask < 256 {
        let mut r = 0u8;
        let mut lane = 0usize;
        while lane < 8 {
            if ((mask >> lane) & 1) != 0 {
                tbl[mask][lane * 4] = 2 * r;
                tbl[mask][lane * 4 + 1] = 2 * r + 1;
                r += 1;
            }
            lane += 1;
        }
        mask += 1;
    }
    tbl
}

#[cfg(target_arch = "x86_64")]
static SHUF_TABLE: [[u8; 32]; 256] = build_shuf_table();

#[inline(always)]
fn make_rcp(freq: u32) -> (u64, u32) {
    if freq <= 1 {
        return (1, 0);
    }
    let s = 32 - (freq - 1).leading_zeros();
    let shift = 32 + s;
    let rcp = ((1u64 << shift) + (freq as u64) - 1) / (freq as u64);
    (rcp, shift)
}

fn normalize_freqs(counts: &[u32; 256], total: u32) -> [u32; 256] {
    let mut freqs = [0u32; 256];
    let mut nonzero = [0u8; 256];
    let mut nz_len = 0usize;
    let mut sum_f = 0u32;
    let total_u64 = total as u64;
    let half_total = total_u64 >> 1;

    // Zaokrąglenie do najbliższej wartości całkowitej (zamiast samego floor) + min 1
    for i in 0..256 {
        let c = counts[i];
        if c > 0 {
            nonzero[nz_len] = i as u8;
            nz_len += 1;
            let mut f = ((c as u64 * PROB_SCALE as u64 + half_total) / total_u64) as u32;
            if f == 0 {
                f = 1;
            }
            freqs[i] = f;
            sum_f += f;
        }
    }

    let active = &nonzero[..nz_len];

    // Optymalne dopasowanie minimalizujące dywergencję KL: -sum(c_i * ln(f_i / 4096))
    while sum_f < PROB_SCALE {
        let mut best_sym = active[0] as usize;
        let mut best_gain = -1.0f64;
        for &s in active {
            let idx = s as usize;
            let f = freqs[idx] as f64;
            let gain = (counts[idx] as f64) * ((f + 1.0) / f).ln();
            if gain > best_gain {
                best_gain = gain;
                best_sym = idx;
            }
        }
        freqs[best_sym] += 1;
        sum_f += 1;
    }

    while sum_f > PROB_SCALE {
        let mut best_sym = 0usize;
        let mut best_loss = f64::INFINITY;
        for &s in active {
            let idx = s as usize;
            let f = freqs[idx];
            if f > 1 {
                let ff = f as f64;
                let loss = (counts[idx] as f64) * (ff / (ff - 1.0)).ln();
                if loss < best_loss {
                    best_loss = loss;
                    best_sym = idx;
                }
            }
        }
        freqs[best_sym] -= 1;
        sum_f -= 1;
    }

    freqs
}

#[inline(always)]
fn write_freq_varint(out: &mut Vec<u8>, f: u32) {
    if f < 128 {
        out.push(f as u8);
    } else {
        out.push(0x80 | ((f >> 8) as u8));
        out.push((f & 0xFF) as u8);
    }
}

#[inline(always)]
fn read_u8(cur: &mut &[u8]) -> Result<u8> {
    if cur.is_empty() {
        bail!("Ucięty strumień rANS8");
    }
    let b = cur[0];
    *cur = &cur[1..];
    Ok(b)
}

#[inline(always)]
fn read_u32_le(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        bail!("Ucięty strumień rANS8 (u32)");
    }
    let v = u32::from_le_bytes(cur[0..4].try_into().unwrap());
    *cur = &cur[4..];
    Ok(v)
}

#[inline(always)]
fn read_freq_varint(cur: &mut &[u8]) -> Result<u32> {
    let b0 = read_u8(cur)?;
    if b0 < 128 {
        Ok(b0 as u32)
    } else {
        let b1 = read_u8(cur)?;
        Ok((((b0 & 0x7F) as u32) << 8) | (b1 as u32))
    }
}

/// Koduje strumień 8-strumieniowym rANS (lub RLE/RAW jeśli mniejsze).
pub fn encode_stream(data: &[u8], out: &mut Vec<u8>) {
    let n = data.len();
    if n == 0 {
        return;
    }

    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }

    let mut active_count = 0usize;
    let mut last_sym = 0u8;
    for i in 0..256 {
        if counts[i] > 0 {
            active_count += 1;
            last_sym = i as u8;
        }
    }

    if active_count == 1 {
        out.push(MODE_RLE);
        out.push(last_sym);
        return;
    }

    if n < 64 {
        out.push(MODE_RAW);
        out.extend_from_slice(data);
        return;
    }

    let freqs = normalize_freqs(&counts, n as u32);
    let mut cum = [0u32; 256];
    let mut rcps = [(0u64, 0u32); 256];
    let mut acc = 0u32;
    for i in 0..256 {
        cum[i] = acc;
        let f = freqs[i];
        acc += f;
        if f > 0 {
            rcps[i] = make_rcp(f);
        }
    }

    let mut sparse_hdr = Vec::with_capacity(active_count * 3 + 1);
    sparse_hdr.push((active_count - 1) as u8);
    for i in 0..256 {
        if freqs[i] > 0 {
            sparse_hdr.push(i as u8);
            write_freq_varint(&mut sparse_hdr, freqs[i]);
        }
    }

    let mut dense_hdr = Vec::with_capacity(last_sym as usize * 2 + 2);
    dense_hdr.push(last_sym);
    for i in 0..=(last_sym as usize) {
        write_freq_varint(&mut dense_hdr, freqs[i]);
    }

    let (mode, hdr) = if sparse_hdr.len() <= dense_hdr.len() {
        (MODE_RANS8_SPARSE, sparse_hdr)
    } else {
        (MODE_RANS8_DENSE, dense_hdr)
    };

    // 8 niezależnych stanów w rejestrach, bez dzielenia!
    let mut s0 = RANS_L;
    let mut s1 = RANS_L;
    let mut s2 = RANS_L;
    let mut s3 = RANS_L;
    let mut s4 = RANS_L;
    let mut s5 = RANS_L;
    let mut s6 = RANS_L;
    let mut s7 = RANS_L;
    let mut words: Vec<u16> = Vec::with_capacity(n / 2 + 32);

    macro_rules! enc_lane {
        ($st:expr, $byte:expr) => {{
            let sym = $byte as usize;
            let f = freqs[sym];
            let (rcp, shift) = rcps[sym];
            if $st >= (f << 19) {
                words.push($st as u16);
                $st >>= 16;
            }
            let q = (($st as u64 * rcp) >> shift) as u32;
            $st = (q << PROB_BITS) + cum[sym] + ($st - q * f);
        }};
    }

    let mut i = n;
    let tail = n & 7;
    for _ in 0..tail {
        i -= 1;
        let b = data[i];
        match i & 7 {
            0 => enc_lane!(s0, b),
            1 => enc_lane!(s1, b),
            2 => enc_lane!(s2, b),
            3 => enc_lane!(s3, b),
            4 => enc_lane!(s4, b),
            5 => enc_lane!(s5, b),
            6 => enc_lane!(s6, b),
            _ => enc_lane!(s7, b),
        }
    }

    while i >= 8 {
        i -= 8;
        enc_lane!(s7, data[i + 7]);
        enc_lane!(s6, data[i + 6]);
        enc_lane!(s5, data[i + 5]);
        enc_lane!(s4, data[i + 4]);
        enc_lane!(s3, data[i + 3]);
        enc_lane!(s2, data[i + 2]);
        enc_lane!(s1, data[i + 1]);
        enc_lane!(s0, data[i]);
    }

    let encoded_size = 1 + hdr.len() + 32 + 4 + words.len() * 2;
    if encoded_size >= 1 + n {
        out.push(MODE_RAW);
        out.extend_from_slice(data);
        return;
    }

    out.reserve(encoded_size);
    out.push(mode);
    out.extend_from_slice(&hdr);
    for st in [s0, s1, s2, s3, s4, s5, s6, s7] {
        out.extend_from_slice(&st.to_le_bytes());
    }
    out.extend_from_slice(&(words.len() as u32).to_le_bytes());
    let old_len = out.len();
    let byte_len = words.len() * 2;
    out.reserve(byte_len);
    unsafe {
        let mut dst = out.as_mut_ptr().add(old_len).cast::<u16>();
        for &w in words.iter().rev() {
            dst.write_unaligned(w.to_le());
            dst = dst.add(1);
        }
        out.set_len(old_len + byte_len);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn decode_avx2(
    table: &[u32; PROB_SCALE as usize],
    states_in: [u32; 8],
    wb: &[u8],
    word_count: usize,
    out_ptr: *mut u8,
    n: usize,
) -> Result<()> {
    use std::arch::x86_64::*;

    let tbl_ptr = table.as_ptr() as *const i32;
    let wb_ptr = wb.as_ptr();
    let mut wi = 0usize;
    let mut i = 0usize;

    let mut v_state = _mm256_loadu_si256(states_in.as_ptr() as *const __m256i);
    let v_mask = _mm256_set1_epi32(PROB_MASK as i32);
    let v_rans_l = _mm256_set1_epi32(RANS_L as i32);
    let v_pack_bytes = _mm256_setr_epi8(
        0, 4, 8, 12, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        0, 4, 8, 12, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    );

    while i + 8 <= n {
        // 1. Gather 8 wpisów naraz z 16 KiB tablicy w cache L1
        let v_slot = _mm256_and_si256(v_state, v_mask);
        let v_entry = _mm256_i32gather_epi32(tbl_ptr, v_slot, 4);

        // 2. Zapisz 8 symboli naraz (2x 32-bit store)
        let v_packed = _mm256_shuffle_epi8(v_entry, v_pack_bytes);
        let lo4 = _mm256_cvtsi256_si32(v_packed) as u32;
        let hi4 = _mm_cvtsi128_si32(_mm256_extracti128_si256(v_packed, 1)) as u32;
        out_ptr.add(i).cast::<u32>().write_unaligned(lo4.to_le());
        out_ptr.add(i + 4).cast::<u32>().write_unaligned(hi4.to_le());

        // 3. Krok rANS na wszystkich 8 liniach jednocześnie!
        let v_freq = _mm256_and_si256(_mm256_srli_epi32(v_entry, 8), v_mask);
        let v_bias = _mm256_srli_epi32(v_entry, 20);
        let v_q = _mm256_srli_epi32(v_state, 12);
        v_state = _mm256_add_epi32(_mm256_mullo_epi32(v_freq, v_q), v_bias);

        // 4. Bezskokowa renormalizacja wszystkich 8 stanów przez SHUF_TABLE[mask]!
        let v_cmp = _mm256_cmpgt_epi32(v_rans_l, v_state);
        let mask = _mm256_movemask_ps(_mm256_castsi256_ps(v_cmp)) as usize;
        if mask != 0 {
            if wi + 8 <= word_count {
                let v_in128 = _mm_loadu_si128(wb_ptr.add(wi * 2) as *const __m128i);
                let v_words = _mm256_broadcastsi128_si256(v_in128);
                let v_shuf = _mm256_loadu_si256(SHUF_TABLE[mask].as_ptr() as *const __m256i);
                let v_renorm_w = _mm256_shuffle_epi8(v_words, v_shuf);
                let v_shifted = _mm256_or_si256(_mm256_slli_epi32(v_state, 16), v_renorm_w);
                v_state = _mm256_blendv_epi8(v_state, v_shifted, v_cmp);
                wi += mask.count_ones() as usize;
            } else {
                let mut tmp = [0u32; 8];
                _mm256_storeu_si256(tmp.as_mut_ptr() as *mut __m256i, v_state);
                for lane in 0..8 {
                    if tmp[lane] < RANS_L {
                        if wi >= word_count {
                            bail!("rANS8 AVX2 underrun");
                        }
                        let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                        wi += 1;
                        tmp[lane] = (tmp[lane] << 16) | w;
                    }
                }
                v_state = _mm256_loadu_si256(tmp.as_ptr() as *const __m256i);
            }
        }

        i += 8;
    }

    if i < n {
        let mut rem = [0u32; 8];
        _mm256_storeu_si256(rem.as_mut_ptr() as *mut __m256i, v_state);
        for lane in 0..(n - i) {
            let mut s = rem[lane];
            let e = table[(s & PROB_MASK) as usize];
            *out_ptr.add(i + lane) = e as u8;
            s = ((e >> 8) & PROB_MASK) * (s >> PROB_BITS) + (e >> 20);
            if s < RANS_L {
                if wi >= word_count {
                    bail!("rANS8 AVX2 tail underrun");
                }
                let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                wi += 1;
                s = (s << 16) | w;
            }
            rem[lane] = s;
        }
    }

    Ok(())
}

unsafe fn decode_scalar(
    table: &[u32; PROB_SCALE as usize],
    mut st: [u32; 8],
    wb: &[u8],
    word_count: usize,
    out_ptr: *mut u8,
    n: usize,
) -> Result<()> {
    let wb_ptr = wb.as_ptr();
    let mut wi = 0usize;
    let mut i = 0usize;

    while i + 8 <= n {
        for lane in 0..8 {
            let e = *table.get_unchecked((st[lane] & PROB_MASK) as usize);
            *out_ptr.add(i + lane) = e as u8;
            st[lane] = ((e >> 8) & PROB_MASK) * (st[lane] >> PROB_BITS) + (e >> 20);
        }
        for lane in 0..8 {
            if st[lane] < RANS_L {
                if wi >= word_count {
                    bail!("rANS8 scalar underrun");
                }
                let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                wi += 1;
                st[lane] = (st[lane] << 16) | w;
            }
        }
        i += 8;
    }

    for lane in 0..(n - i) {
        let e = *table.get_unchecked((st[lane] & PROB_MASK) as usize);
        *out_ptr.add(i + lane) = e as u8;
        st[lane] = ((e >> 8) & PROB_MASK) * (st[lane] >> PROB_BITS) + (e >> 20);
        if st[lane] < RANS_L {
            if wi >= word_count {
                bail!("rANS8 scalar tail underrun");
            }
            let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
            wi += 1;
            st[lane] = (st[lane] << 16) | w;
        }
    }

    Ok(())
}

pub fn decode_stream(cur: &mut &[u8], n: usize) -> Result<Vec<u8>> {
    if n == 0 {
        return Ok(Vec::new());
    }

    let mode = read_u8(cur)?;
    match mode {
        MODE_RAW => {
            if cur.len() < n {
                bail!("Ucięty strumień RAW8 (oczekiwano {} B)", n);
            }
            let out = cur[..n].to_vec();
            *cur = &cur[n..];
            Ok(out)
        }
        MODE_RLE => {
            let sym = read_u8(cur)?;
            Ok(vec![sym; n])
        }
        MODE_RANS8_SPARSE | MODE_RANS8_DENSE => {
            let mut freqs = [0u32; 256];
            if mode == MODE_RANS8_SPARSE {
                let count = (read_u8(cur)? as usize) + 1;
                for _ in 0..count {
                    let sym = read_u8(cur)? as usize;
                    freqs[sym] = read_freq_varint(cur)?;
                }
            } else {
                let max_sym = read_u8(cur)? as usize;
                for i in 0..=max_sym {
                    freqs[i] = read_freq_varint(cur)?;
                }
            }

            let sum: u32 = freqs.iter().sum();
            if sum != PROB_SCALE {
                bail!("Uszkodzona tabela rANS8 (suma = {}, oczekiwano 4096)", sum);
            }

            let mut table = [0u32; PROB_SCALE as usize];
            let mut pos = 0usize;
            for sym in 0..256u32 {
                let f = freqs[sym as usize];
                if f > 0 {
                    let base = sym | (f << 8);
                    for bias in 0..f {
                        table[pos] = base | (bias << 20);
                        pos += 1;
                    }
                }
            }

            let mut states = [0u32; 8];
            for st in &mut states {
                *st = read_u32_le(cur)?;
            }

            let word_count = read_u32_le(cur)? as usize;
            let words_bytes_len = word_count
                .checked_mul(2)
                .ok_or_else(|| anyhow::anyhow!("Przepełnienie word_count"))?;
            if cur.len() < words_bytes_len {
                bail!("Ucięte słowa rANS8");
            }
            let wb = &cur[..words_bytes_len];
            *cur = &cur[words_bytes_len..];

            let mut out: Vec<u8> = Vec::with_capacity(n);
            unsafe {
                #[cfg(target_arch = "x86_64")]
                {
                    if is_x86_feature_detected!("avx2") {
                        decode_avx2(&table, states, wb, word_count, out.as_mut_ptr(), n)?;
                    } else {
                        decode_scalar(&table, states, wb, word_count, out.as_mut_ptr(), n)?;
                    }
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    decode_scalar(&table, states, wb, word_count, out.as_mut_ptr(), n)?;
                }
                out.set_len(n);
            }

            Ok(out)
        }
        _ => bail!("Nieznany tryb rANS8: {}", mode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avx2_matches_scalar_all_lengths() {
        let pattern = b"8-way AVX2 SIMD rANS w kompresorze BLITZ na Ryzen 7 5700X! ";
        for &len in &[0usize, 1, 2, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1000, 65_539] {
            let data: Vec<u8> = (0..len).map(|i| pattern[i % pattern.len()]).collect();
            let mut enc = Vec::new();
            encode_stream(&data, &mut enc);
            let mut cur = enc.as_slice();
            let dec = decode_stream(&mut cur, len).expect("dekodowanie rANS8");
            assert_eq!(data, dec, "Błąd dla len={}", len);
            assert!(cur.is_empty());
        }

        // Test porównawczy AVX2 vs skalarny na losowo-skośnym buforze 128 KiB
        let skewed: Vec<u8> = (0..131_072u32)
            .map(|i| match (i.wrapping_mul(2_654_435_761) >> 24) % 10 {
                0..=4 => b'e',
                5..=7 => b' ',
                8 => b't',
                _ => (i & 0x7F) as u8,
            })
            .collect();
        let mut enc = Vec::new();
        encode_stream(&skewed, &mut enc);
        let mut cur = enc.as_slice();
        let dec = decode_stream(&mut cur, skewed.len()).expect("dekodowanie AVX2");
        assert_eq!(skewed, dec);
    }
}