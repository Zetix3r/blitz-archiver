use anyhow::{bail, Result};

const HASH_LOG: usize = 14;
const HASH_SIZE: usize = 1 << HASH_LOG;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MFLIMIT: usize = 12;
const MAX_OFFSET: usize = 65_535;

#[inline(always)]
fn read_u32_le(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap())
}

#[inline(always)]
fn read_u64_le(data: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap())
}

#[inline(always)]
fn hash4(v: u32) -> usize {
    (v.wrapping_mul(2_654_435_761u32) >> (32 - HASH_LOG)) as usize
}

#[inline(always)]
fn write_extra_len(out: &mut Vec<u8>, mut extra: usize) {
    while extra >= 255 {
        out.push(255);
        extra -= 255;
    }
    out.push(extra as u8);
}

pub fn compress(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(src.len() + src.len() / 255 + 16);
    let mut anchor = 0usize;

    if src.len() >= MFLIMIT {
        let mut table = vec![u32::MAX; HASH_SIZE];
        let limit = src.len() - MFLIMIT;
        let match_limit = src.len() - LAST_LITERALS;
        let mut ip = 0usize;

        while ip <= limit {
            let val = read_u32_le(src, ip);
            let h = hash4(val);
            let cand_u32 = table[h];
            table[h] = ip as u32;

            if cand_u32 != u32::MAX {
                let cand = cand_u32 as usize;
                if ip > cand && (ip - cand) <= MAX_OFFSET && read_u32_le(src, cand) == val {
                    let mut match_len = MIN_MATCH;
                    while ip + match_len + 8 <= match_limit {
                        let diff = read_u64_le(src, cand + match_len)
                            ^ read_u64_le(src, ip + match_len);
                        if diff == 0 {
                            match_len += 8;
                        } else {
                            match_len += (diff.trailing_zeros() >> 3) as usize;
                            break;
                        }
                    }
                    while ip + match_len < match_limit
                        && src[cand + match_len] == src[ip + match_len]
                    {
                        match_len += 1;
                    }

                    let lit_len = ip - anchor;
                    let match_code = match_len - MIN_MATCH;
                    let token = ((lit_len.min(15) as u8) << 4) | (match_code.min(15) as u8);
                    out.push(token);

                    if lit_len >= 15 {
                        write_extra_len(&mut out, lit_len - 15);
                    }
                    out.extend_from_slice(&src[anchor..ip]);

                    let offset = (ip - cand) as u16;
                    out.extend_from_slice(&offset.to_le_bytes());

                    if match_code >= 15 {
                        write_extra_len(&mut out, match_code - 15);
                    }

                    ip += match_len;
                    anchor = ip;

                    if ip <= limit {
                        let prev = ip - 2;
                        let ph = hash4(read_u32_le(src, prev));
                        table[ph] = prev as u32;
                    }
                    continue;
                }
            }

            let step = 1 + ((ip - anchor) >> 6);
            ip += step;
        }
    }

    let last_lits = &src[anchor..];
    let lit_len = last_lits.len();
    out.push((lit_len.min(15) as u8) << 4);
    if lit_len >= 15 {
        write_extra_len(&mut out, lit_len - 15);
    }
    out.extend_from_slice(last_lits);

    out
}

pub fn decompress(src: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    if expected_size == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(expected_size);
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if ip >= src.len() {
                    bail!("Uszkodzony strumień FastLz (lit_len)");
                }
                let b = src[ip] as usize;
                ip += 1;
                lit_len = lit_len
                    .checked_add(b)
                    .ok_or_else(|| anyhow::anyhow!("Przepełnienie lit_len w FastLz"))?;
                if lit_len > src.len() - ip || lit_len > expected_size - out.len() {
                    bail!("Uszkodzony strumień FastLz (przekroczenie bufora literałów)");
                }
                if b != 255 {
                    break;
                }
            }
        }

        if lit_len > src.len() - ip || lit_len > expected_size - out.len() {
            bail!("Uszkodzony strumień FastLz (przekroczenie bufora literałów)");
        }
        out.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        if ip == src.len() {
            break;
        }

        if src.len() - ip < 2 {
            bail!("Uszkodzony strumień FastLz (brak offsetu)");
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            bail!("Uszkodzony strumień FastLz (nieprawidłowy offset {})", offset);
        }

        let mut match_len = ((token & 0x0F) as usize) + MIN_MATCH;
        if (token & 0x0F) == 15 {
            loop {
                if ip >= src.len() {
                    bail!("Uszkodzony strumień FastLz (match_len)");
                }
                let b = src[ip] as usize;
                ip += 1;
                match_len = match_len
                    .checked_add(b)
                    .ok_or_else(|| anyhow::anyhow!("Przepełnienie match_len w FastLz"))?;
                if match_len > expected_size - out.len() {
                    bail!("Uszkodzony strumień FastLz (przekroczenie bufora match)");
                }
                if b != 255 {
                    break;
                }
            }
        }

        if match_len > expected_size - out.len() {
            bail!("Uszkodzony strumień FastLz (przekroczenie bufora match)");
        }

        let start = out.len() - offset;
        if offset >= match_len {
            out.extend_from_within(start..start + match_len);
        } else {
            for i in 0..match_len {
                let b = out[start + i];
                out.push(b);
            }
        }
    }

    if out.len() != expected_size {
        bail!(
            "Błąd rozmiaru FastLz: oczekiwano {} B, otrzymano {} B",
            expected_size,
            out.len()
        );
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_various_inputs() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"abc".to_vec(),
            vec![b'A'; 100_000],
            b"To jest test kompresora BLITZ! To jest test kompresora BLITZ! ".repeat(500),
            (0..50_000u32)
                .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
                .collect(),
        ];

        for data in cases {
            let comp = compress(&data);
            let decomp = decompress(&comp, data.len()).expect("dekompresja musi zadziałać");
            assert_eq!(data, decomp);
        }
    }
}