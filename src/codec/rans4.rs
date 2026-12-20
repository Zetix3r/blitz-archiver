#![allow(dead_code)]
use anyhow::{bail, Result};

const PROB_BITS: u32 = 12;
const PROB_SCALE: u32 = 1 << PROB_BITS; // 4096 -> tablica dekodera 16 KiB w L1 cache
const PROB_MASK: u32 = PROB_SCALE - 1;
const RANS_L: u32 = 1 << 15; // 32768 -> stany < 2^31

const MODE_RAW: u8 = 0;
const MODE_RLE: u8 = 1;
const MODE_RANS4_SPARSE: u8 = 2;
const MODE_RANS4_DENSE: u8 = 3;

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
    let mut max_sym = 0usize;
    let mut max_cnt = 0u32;

    for i in 0..256 {
        let c = counts[i];
        if c > 0 {
            nonzero[nz_len] = i as u8;
            nz_len += 1;
            let mut f = ((c as u64 * PROB_SCALE as u64) / total as u64) as u32;
            if f == 0 {
                f = 1;
            }
            freqs[i] = f;
            sum_f += f;
            if c > max_cnt {
                max_cnt = c;
                max_sym = i;
            }
        }
    }

    if sum_f < PROB_SCALE {
        freqs[max_sym] += PROB_SCALE - sum_f;
    } else if sum_f > PROB_SCALE {
        let mut need = sum_f - PROB_SCALE;
        let active = &mut nonzero[..nz_len];
        active.sort_unstable_by(|&a, &b| freqs[b as usize].cmp(&freqs[a as usize]));
        while need > 0 {
            for &sym in active.iter() {
                if need == 0 {
                    break;
                }
                let f = freqs[sym as usize];
                if f > 1 {
                    let take = if f > 2 { ((f - 1) >> 1).max(1) } else { 1 }.min(need);
                    freqs[sym as usize] -= take;
                    need -= take;
                }
            }
        }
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
        bail!("Ucięty strumień rANS");
    }
    let b = cur[0];
    *cur = &cur[1..];
    Ok(b)
}

#[inline(always)]
fn read_u32_le(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        bail!("Ucięty strumień rANS (u32)");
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

    if n < 48 {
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
        (MODE_RANS4_SPARSE, sparse_hdr)
    } else {
        (MODE_RANS4_DENSE, dense_hdr)
    };

    // Rozwinięty 4-way koder w 4 rejestrach (s0..s3), bez dzielenia!
    let mut s0 = RANS_L;
    let mut s1 = RANS_L;
    let mut s2 = RANS_L;
    let mut s3 = RANS_L;
    let mut words: Vec<u16> = Vec::with_capacity(n / 2 + 16);

    let mut i = n;
    let tail = n & 3;
    for _ in 0..tail {
        i -= 1;
        let sym = data[i] as usize;
        let f = freqs[sym];
        let start = cum[sym];
        let (rcp, shift) = rcps[sym];
        let s_ref = match i & 3 {
            0 => &mut s0,
            1 => &mut s1,
            2 => &mut s2,
            _ => &mut s3,
        };
        let mut x = *s_ref;
        if x >= (f << 19) {
            words.push(x as u16);
            x >>= 16;
        }
        let q = ((x as u64 * rcp) >> shift) as u32;
        *s_ref = (q << PROB_BITS) + start + (x - q * f);
    }

    while i >= 4 {
        i -= 4;
        {
            let sym = data[i + 3] as usize;
            let f = freqs[sym];
            let (rcp, shift) = rcps[sym];
            if s3 >= (f << 19) {
                words.push(s3 as u16);
                s3 >>= 16;
            }
            let q = ((s3 as u64 * rcp) >> shift) as u32;
            s3 = (q << PROB_BITS) + cum[sym] + (s3 - q * f);
        }
        {
            let sym = data[i + 2] as usize;
            let f = freqs[sym];
            let (rcp, shift) = rcps[sym];
            if s2 >= (f << 19) {
                words.push(s2 as u16);
                s2 >>= 16;
            }
            let q = ((s2 as u64 * rcp) >> shift) as u32;
            s2 = (q << PROB_BITS) + cum[sym] + (s2 - q * f);
        }
        {
            let sym = data[i + 1] as usize;
            let f = freqs[sym];
            let (rcp, shift) = rcps[sym];
            if s1 >= (f << 19) {
                words.push(s1 as u16);
                s1 >>= 16;
            }
            let q = ((s1 as u64 * rcp) >> shift) as u32;
            s1 = (q << PROB_BITS) + cum[sym] + (s1 - q * f);
        }
        {
            let sym = data[i] as usize;
            let f = freqs[sym];
            let (rcp, shift) = rcps[sym];
            if s0 >= (f << 19) {
                words.push(s0 as u16);
                s0 >>= 16;
            }
            let q = ((s0 as u64 * rcp) >> shift) as u32;
            s0 = (q << PROB_BITS) + cum[sym] + (s0 - q * f);
        }
    }

    let encoded_size = 1 + hdr.len() + 16 + 4 + words.len() * 2;
    if encoded_size >= 1 + n {
        out.push(MODE_RAW);
        out.extend_from_slice(data);
        return;
    }

    out.reserve(encoded_size);
    out.push(mode);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&s0.to_le_bytes());
    out.extend_from_slice(&s1.to_le_bytes());
    out.extend_from_slice(&s2.to_le_bytes());
    out.extend_from_slice(&s3.to_le_bytes());
    out.extend_from_slice(&(words.len() as u32).to_le_bytes());
    for &w in words.iter().rev() {
        out.extend_from_slice(&w.to_le_bytes());
    }
}

pub fn decode_stream(cur: &mut &[u8], n: usize) -> Result<Vec<u8>> {
    if n == 0 {
        return Ok(Vec::new());
    }

    let mode = read_u8(cur)?;
    match mode {
        MODE_RAW => {
            if cur.len() < n {
                bail!("Ucięty strumień RAW (oczekiwano {} B)", n);
            }
            let out = cur[..n].to_vec();
            *cur = &cur[n..];
            Ok(out)
        }
        MODE_RLE => {
            let sym = read_u8(cur)?;
            Ok(vec![sym; n])
        }
        MODE_RANS4_SPARSE | MODE_RANS4_DENSE => {
            let mut freqs = [0u32; 256];
            if mode == MODE_RANS4_SPARSE {
                let count = (read_u8(cur)? as usize) + 1;
                for _ in 0..count {
                    let sym = read_u8(cur)? as usize;
                    let f = read_freq_varint(cur)?;
                    freqs[sym] = f;
                }
            } else {
                let max_sym = read_u8(cur)? as usize;
                for i in 0..=max_sym {
                    freqs[i] = read_freq_varint(cur)?;
                }
            }

            let sum: u32 = freqs.iter().sum();
            if sum != PROB_SCALE {
                bail!("Uszkodzona tabela rANS (suma = {}, oczekiwano 4096)", sum);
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

            let mut s0 = read_u32_le(cur)?;
            let mut s1 = read_u32_le(cur)?;
            let mut s2 = read_u32_le(cur)?;
            let mut s3 = read_u32_le(cur)?;

            let word_count = read_u32_le(cur)? as usize;
            let words_bytes_len = word_count
                .checked_mul(2)
                .ok_or_else(|| anyhow::anyhow!("Przepełnienie word_count"))?;
            if cur.len() < words_bytes_len {
                bail!("Ucięte słowa rANS");
            }
            let wb = &cur[..words_bytes_len];
            *cur = &cur[words_bytes_len..];

            let mut out = Vec::with_capacity(n);
            let out_ptr: *mut u8 = out.as_mut_ptr();
            let tbl_ptr: *const u32 = table.as_ptr();
            let wb_ptr: *const u8 = wb.as_ptr();
            let mut wi = 0usize;
            let mut i = 0usize;

            // Szybka pętla 4-way: zero sprawdzeń granic w 99.99% iteracji!
            unsafe {
                while i + 4 <= n {
                    let e0 = *tbl_ptr.add((s0 & PROB_MASK) as usize);
                    let e1 = *tbl_ptr.add((s1 & PROB_MASK) as usize);
                    let e2 = *tbl_ptr.add((s2 & PROB_MASK) as usize);
                    let e3 = *tbl_ptr.add((s3 & PROB_MASK) as usize);

                    *out_ptr.add(i) = e0 as u8;
                    *out_ptr.add(i + 1) = e1 as u8;
                    *out_ptr.add(i + 2) = e2 as u8;
                    *out_ptr.add(i + 3) = e3 as u8;

                    s0 = ((e0 >> 8) & PROB_MASK) * (s0 >> PROB_BITS) + (e0 >> 20);
                    s1 = ((e1 >> 8) & PROB_MASK) * (s1 >> PROB_BITS) + (e1 >> 20);
                    s2 = ((e2 >> 8) & PROB_MASK) * (s2 >> PROB_BITS) + (e2 >> 20);
                    s3 = ((e3 >> 8) & PROB_MASK) * (s3 >> PROB_BITS) + (e3 >> 20);

                    if wi + 4 <= word_count {
                        if s0 < RANS_L {
                            let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                            wi += 1;
                            s0 = (s0 << 16) | w;
                        }
                        if s1 < RANS_L {
                            let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                            wi += 1;
                            s1 = (s1 << 16) | w;
                        }
                        if s2 < RANS_L {
                            let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                            wi += 1;
                            s2 = (s2 << 16) | w;
                        }
                        if s3 < RANS_L {
                            let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                            wi += 1;
                            s3 = (s3 << 16) | w;
                        }
                    } else {
                        for s_ref in [&mut s0, &mut s1, &mut s2, &mut s3] {
                            if *s_ref < RANS_L {
                                if wi >= word_count {
                                    bail!("rANS underrun");
                                }
                                let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                                wi += 1;
                                *s_ref = (*s_ref << 16) | w;
                            }
                        }
                    }

                    i += 4;
                }

                let mut rem = [s0, s1, s2, s3];
                for lane in 0..(n - i) {
                    let mut s = rem[lane];
                    let e = *tbl_ptr.add((s & PROB_MASK) as usize);
                    *out_ptr.add(i + lane) = e as u8;
                    s = ((e >> 8) & PROB_MASK) * (s >> PROB_BITS) + (e >> 20);
                    if s < RANS_L {
                        if wi >= word_count {
                            bail!("rANS underrun tail");
                        }
                        let w = u16::from_le(wb_ptr.add(wi * 2).cast::<u16>().read_unaligned()) as u32;
                        wi += 1;
                        s = (s << 16) | w;
                    }
                    rem[lane] = s;
                }

                out.set_len(n);
            }

            Ok(out)
        }
        _ => bail!("Nieznany tryb rANS: {}", mode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_modes() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![42],
            vec![7; 10_000],
            b"short string".to_vec(),
            b"To jest test kodera 4-way rANS w projekcie BLITZ! ".repeat(2000),
            (0..65_537u32).map(|i| ((i * i) % 251) as u8).collect(),
        ];

        for data in cases {
            let mut enc = Vec::new();
            encode_stream(&data, &mut enc);
            let mut cur = enc.as_slice();
            let dec = decode_stream(&mut cur, data.len()).expect("dekodowanie rANS");
            assert_eq!(data, dec);
            assert!(cur.is_empty());
        }
    }
}