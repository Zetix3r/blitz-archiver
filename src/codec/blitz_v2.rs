#![allow(dead_code)]
use crate::codec::rans4;
use anyhow::{bail, Result};

const WINDOW_MAX: usize = 16 * 1024 * 1024;
const SUB_BLOCK_SIZE: usize = 128 * 1024;
const SUB_BLOCK_L4: usize = 64 * 1024;
const HASH3_LOG: usize = 14;
const HASH3_SIZE: usize = 1 << HASH3_LOG;

const CHAIN_SIZE: usize = 1 << 20; // 1 MiB głęboki łańcuch dla L4!
const CHAIN_MASK: usize = CHAIN_SIZE - 1;
const HEAD4_L4_LOG: usize = 16;
const HEAD4_L4_SIZE: usize = 1 << HEAD4_L4_LOG;
const HASH7_L4_LOG: usize = 16;
const HASH7_L4_BUCKETS: usize = 1 << HASH7_L4_LOG;

const LAST_LITERALS: usize = 8;
const MIN_MATCH_REP: usize = 3;
const MIN_MATCH_HASH: usize = 4;

const SUB_RAW: u8 = 0;
const SUB_COMP: u8 = 1;
const SUB_RESET_REP: u8 = 0x80;

const LEN_BASE: [usize; 48] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 24, 28, 36, 44, 60, 76, 108,
    140, 204, 268, 396, 524, 780, 1036, 1548, 2060, 3084, 4108, 6156, 8204, 12300, 16396, 24588,
    32780, 49164, 65548, 98316, 131084, 196620,
];

const LEN_BITS: [u8; 48] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8,
    8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16,
];

#[inline(always)]
fn encode_len(val: usize) -> (u8, u32, u8) {
    if val < 16 {
        return (val as u8, 0, 0);
    }
    let v = (val - 12) as u32;
    let msb = 31 - v.leading_zeros();
    let bits = msb - 1;
    let half = (v >> bits) & 1;
    let code = (14 + (bits * 2) + half) as u8;
    let extra = v & ((1u32 << bits) - 1);
    (code, extra, bits as u8)
}

#[inline(always)]
fn read_u32_le(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap())
}

#[inline(always)]
fn read_u64_le(data: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap())
}

#[inline(always)]
fn hash4_and_tag<const LOG: usize>(val: u32) -> (usize, u32) {
    let mixed = val.wrapping_mul(2_654_435_761u32);
    let h = (mixed >> (32 - LOG)) as usize;
    let tag = (mixed >> 9) & 0xFF;
    (h, tag)
}

#[inline(always)]
fn hash7_and_tag<const LOG: usize>(val64: u64) -> (usize, u32) {
    let v56 = val64 & 0x00FF_FFFF_FFFF_FFFF;
    let mixed = v56.wrapping_mul(0x9E37_79B9_7F4A_7C15u64);
    let h = (mixed >> (64 - LOG)) as usize;
    let tag = ((mixed >> 40) & 0xFF) as u32;
    (h, tag)
}

#[inline(always)]
fn hash3(val32: u32) -> usize {
    let v24 = val32 & 0x00FF_FFFF;
    (v24.wrapping_mul(2_654_435_761u32) >> (32 - HASH3_LOG)) as usize
}

#[inline(always)]
fn match_len_fast(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
    let mut ml = 0usize;
    while b + ml + 8 <= limit {
        let diff = read_u64_le(data, a + ml) ^ read_u64_le(data, b + ml);
        if diff == 0 {
            ml += 8;
        } else {
            return ml + (diff.trailing_zeros() >> 3) as usize;
        }
    }
    while b + ml < limit && data[a + ml] == data[b + ml] {
        ml += 1;
    }
    ml
}

#[derive(Clone, Copy)]
struct Match {
    ml: usize,
    offset: usize,
    rep_idx: u8,
    score: usize,
}

#[inline(always)]
fn score_match(ml: usize, off: usize, rep: [usize; 3]) -> Option<Match> {
    let rep_idx = if off == rep[0] {
        0
    } else if off == rep[1] {
        1
    } else if off == rep[2] {
        2
    } else {
        3
    };

    if rep_idx == 3 {
        if ml == 3 && off >= 2048 {
            return None;
        }
        if ml == 4 && off >= (1 << 16) {
            return None;
        }
        if ml == 5 && off >= (1 << 20) {
            return None;
        }
    }

    let off_bits = match rep_idx {
        0 => 0,
        1 | 2 => 1,
        _ => 3 + (31 - (off as u32).leading_zeros()) as usize,
    };
    let score = ml * 6 + 32 - off_bits;

    Some(Match {
        ml,
        offset: off,
        rep_idx,
        score,
    })
}

#[inline(always)]
fn check_reps(win: &[u8], ip: usize, match_limit: usize, rep: [usize; 3]) -> Option<Match> {
    let mut best: Option<Match> = None;
    for k in 0..3 {
        let r = rep[k];
        if r <= ip {
            let cand = ip - r;
            if win[cand] == win[ip]
                && win[cand + 1] == win[ip + 1]
                && win[cand + 2] == win[ip + 2]
            {
                let ml = MIN_MATCH_REP + match_len_fast(win, cand + 3, ip + 3, match_limit);
                let score = ml * 6 + 32 - if k == 0 { 0 } else { 1 };
                if best.map_or(true, |b| score > b.score) {
                    best = Some(Match {
                        ml,
                        offset: r,
                        rep_idx: k as u8,
                        score,
                    });
                }
            }
        }
    }
    best
}

struct BitWriter {
    buf: u64,
    bits: u32,
    out: Vec<u8>,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: 0,
            bits: 0,
            out: Vec::with_capacity(cap),
        }
    }

    fn clear(&mut self) {
        self.buf = 0;
        self.bits = 0;
        self.out.clear();
    }

    #[inline(always)]
    fn write(&mut self, val: u32, nbits: u8) {
        if nbits == 0 {
            return;
        }
        self.buf |= (val as u64) << self.bits;
        self.bits += nbits as u32;
        if self.bits >= 32 {
            self.out.extend_from_slice(&(self.buf as u32).to_le_bytes());
            self.buf >>= 32;
            self.bits -= 32;
        }
    }

    fn finish_slice(&mut self) -> &[u8] {
        while self.bits > 0 {
            self.out.push(self.buf as u8);
            self.buf >>= 8;
            self.bits = self.bits.saturating_sub(8);
        }
        &self.out
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    #[inline(always)]
    fn read(&mut self, nbits: u8) -> Result<u32> {
        if nbits == 0 {
            return Ok(0);
        }
        let n = nbits as u32;
        if self.bits < n {
            if self.data.len() - self.pos >= 4 {
                let w = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
                self.buf |= (w as u64) << self.bits;
                self.pos += 4;
                self.bits += 32;
            } else {
                while self.bits < n {
                    if self.pos >= self.data.len() {
                        bail!("Ucięty strumień extra_bits");
                    }
                    self.buf |= (self.data[self.pos] as u64) << self.bits;
                    self.pos += 1;
                    self.bits += 8;
                }
            }
        }
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }
}

#[inline(always)]
fn emit_seq(
    win: &[u8],
    anchor: usize,
    ip: usize,
    m: Match,
    rep: &mut [usize; 3],
    literals: &mut Vec<u8>,
    ll_codes: &mut Vec<u8>,
    ml_codes: &mut Vec<u8>,
    of_codes: &mut Vec<u8>,
    bw: &mut BitWriter,
) {
    let lit_len = ip - anchor;
    literals.extend_from_slice(&win[anchor..ip]);
    let (ll_c, ll_ex, ll_b) = encode_len(lit_len);
    ll_codes.push(ll_c);
    bw.write(ll_ex, ll_b);

    match m.rep_idx {
        0 => of_codes.push(0),
        1 => {
            of_codes.push(1);
            rep.swap(0, 1);
        }
        2 => {
            of_codes.push(2);
            *rep = [rep[2], rep[0], rep[1]];
        }
        _ => {
            let off = m.offset;
            let nbits = (31 - (off as u32).leading_zeros()) as u8;
            of_codes.push(3 + nbits);
            let extra = (off - (1usize << nbits)) as u32;
            bw.write(extra, nbits);
            *rep = [off, rep[0], rep[1]];
        }
    }

    let ml_val = m.ml - MIN_MATCH_REP;
    let (ml_c, ml_ex, ml_b) = encode_len(ml_val);
    ml_codes.push(ml_c);
    bw.write(ml_ex, ml_b);
}

#[inline]
fn flush_sub_block(
    win: &[u8],
    sub_start: usize,
    sub_end: usize,
    anchor: usize,
    reset_flag: u8,
    saved_rep: [usize; 3],
    rep: &mut [usize; 3],
    literals: &mut Vec<u8>,
    ll_codes: &[u8],
    ml_codes: &[u8],
    of_codes: &[u8],
    bw: &mut BitWriter,
    sub_encoded: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    let sub_len = sub_end - sub_start;
    let trailing = &win[anchor..sub_end];
    let trailing_len = trailing.len();
    literals.extend_from_slice(trailing);

    let extra_slice = bw.finish_slice();
    let seq_count = ll_codes.len();

    sub_encoded.clear();
    sub_encoded.push(SUB_COMP | reset_flag);
    sub_encoded.extend_from_slice(&(sub_len as u32).to_le_bytes());
    sub_encoded.extend_from_slice(&(seq_count as u32).to_le_bytes());
    sub_encoded.extend_from_slice(&(trailing_len as u32).to_le_bytes());
    sub_encoded.extend_from_slice(&(literals.len() as u32).to_le_bytes());

    rans4::encode_stream(literals, sub_encoded);
    rans4::encode_stream(ll_codes, sub_encoded);
    rans4::encode_stream(ml_codes, sub_encoded);
    rans4::encode_stream(of_codes, sub_encoded);

    sub_encoded.extend_from_slice(&(extra_slice.len() as u32).to_le_bytes());
    sub_encoded.extend_from_slice(extra_slice);

    if sub_encoded.len() < sub_len + 5 {
        out.extend_from_slice(sub_encoded);
    } else {
        *rep = saved_rep;
        out.push(SUB_RAW | reset_flag);
        out.extend_from_slice(&(sub_len as u32).to_le_bytes());
        out.extend_from_slice(&win[sub_start..sub_end]);
    }
}

pub fn compress(src: &[u8], level: u8) -> Vec<u8> {
    match level {
        // L2: 256 KiB Hash4 + 128 KiB Hash7 = 384 KiB -> CAŁE W PRYWATNYM L2 CACHE RYZENA!
        0..=2 => compress_bucketed::<14, 4, 15, 1, 2>(src),
        // L3: 1 MiB 8-way Hash4 + 512 KiB 2-way Hash7 + 64 KiB Hash3 + podwójny lazy
        3 => compress_bucketed::<15, 8, 16, 2, 3>(src),
        // L4: Głęboki Hash Chain (32 kandydatów, okno 1 MiB) + Hash7 (16 MiB) + 64 KiB podbloki!
        _ => compress_l4_chain(src),
    }
}

#[inline(always)]
fn insert_bucketed<
    const H4_LOG: usize,
    const SLOTS: usize,
    const H7_LOG: usize,
    const H7_SLOTS: usize,
    const LEVEL: u8,
>(
    win: &[u8],
    pos: usize,
    table4: &mut [u32],
    table7: &mut [u32],
    table3: &mut [u32],
) {
    if pos == 0 {
        return;
    }
    let val64 = read_u64_le(win, pos);
    let val32 = val64 as u32;

    let (h4, tag4) = hash4_and_tag::<H4_LOG>(val32);
    let base4 = h4 * SLOTS;
    for s in (1..SLOTS).rev() {
        table4[base4 + s] = table4[base4 + s - 1];
    }
    table4[base4] = (tag4 << 24) | (pos as u32);

    let (h7, tag7) = hash7_and_tag::<H7_LOG>(val64);
    let base7 = h7 * H7_SLOTS;
    if H7_SLOTS == 2 {
        table7[base7 + 1] = table7[base7];
    }
    table7[base7] = (tag7 << 24) | (pos as u32);

    if LEVEL >= 3 {
        let h3 = hash3(val32);
        table3[h3] = pos as u32;
    }
}

#[inline(always)]
fn find_bucketed<
    const H4_LOG: usize,
    const SLOTS: usize,
    const H7_LOG: usize,
    const H7_SLOTS: usize,
    const LEVEL: u8,
>(
    win: &[u8],
    ip: usize,
    match_limit: usize,
    rep: [usize; 3],
    table4: &mut [u32],
    table7: &mut [u32],
    table3: &mut [u32],
) -> Option<Match> {
    let mut best = check_reps(win, ip, match_limit, rep);

    let val64 = read_u64_le(win, ip);
    let val32 = val64 as u32;

    // Hash7 (długie dopasowania do 16 MiB)
    let (h7, tag7) = hash7_and_tag::<H7_LOG>(val64);
    let base7 = h7 * H7_SLOTS;
    let mask56 = 0x00FF_FFFF_FFFF_FFFFu64;
    let v56 = val64 & mask56;

    for s in 0..H7_SLOTS {
        let entry = table7[base7 + s];
        if entry == 0 {
            break;
        }
        if (entry >> 24) != tag7 {
            continue;
        }
        let cand = (entry & 0x00FF_FFFF) as usize;
        if cand >= ip {
            continue;
        }
        if (read_u64_le(win, cand) & mask56) != v56 {
            continue;
        }
        let ml = 7 + match_len_fast(win, cand + 7, ip + 7, match_limit);
        if let Some(m) = score_match(ml, ip - cand, rep) {
            if best.map_or(true, |b| m.score > b.score) {
                best = Some(m);
            }
        }
    }

    let (h4, tag4) = hash4_and_tag::<H4_LOG>(val32);
    let base4 = h4 * SLOTS;

    // Early exit na L2: jeśli rep lub Hash7 już znalazł długi match >= 32 B, pomiń skan Hash4!
    let skip_h4 = LEVEL == 2 && best.map_or(false, |b| b.ml >= 32);
    if !skip_h4 {
        for s in 0..SLOTS {
            let entry = table4[base4 + s];
            if entry == 0 {
                break;
            }
            if (entry >> 24) != tag4 {
                continue;
            }
            let cand = (entry & 0x00FF_FFFF) as usize;
            if cand >= ip {
                continue;
            }
            if read_u32_le(win, cand) != val32 {
                continue;
            }
            let ml = MIN_MATCH_HASH + match_len_fast(win, cand + 4, ip + 4, match_limit);
            if let Some(m) = score_match(ml, ip - cand, rep) {
                if best.map_or(true, |b| m.score > b.score) {
                    best = Some(m);
                }
            }
        }
    }

    if LEVEL >= 3 {
        let h3 = hash3(val32);
        let cand3 = table3[h3];
        if ip > 0 {
            table3[h3] = ip as u32;
        }
        if cand3 != 0 {
            let cand = cand3 as usize;
            if cand < ip && (ip - cand) < 2048 {
                if (read_u32_le(win, cand) & 0x00FF_FFFF) == (val32 & 0x00FF_FFFF) {
                    let ml = 3 + match_len_fast(win, cand + 3, ip + 3, match_limit);
                    if let Some(m) = score_match(ml, ip - cand, rep) {
                        if best.map_or(true, |b| m.score > b.score) {
                            best = Some(m);
                        }
                    }
                }
            }
        }
    }

    if ip > 0 {
        for s in (1..SLOTS).rev() {
            table4[base4 + s] = table4[base4 + s - 1];
        }
        table4[base4] = (tag4 << 24) | (ip as u32);

        if H7_SLOTS == 2 {
            table7[base7 + 1] = table7[base7];
        }
        table7[base7] = (tag7 << 24) | (ip as u32);
    }

    best
}

fn compress_bucketed<
    const H4_LOG: usize,
    const SLOTS: usize,
    const H7_LOG: usize,
    const H7_SLOTS: usize,
    const LEVEL: u8,
>(
    src: &[u8],
) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }

    let mut table4 = vec![0u32; (1 << H4_LOG) * SLOTS];
    let mut table7 = vec![0u32; (1 << H7_LOG) * H7_SLOTS];
    let mut table3 = if LEVEL >= 3 {
        vec![0u32; HASH3_SIZE]
    } else {
        Vec::new()
    };

    let mut out = Vec::with_capacity(src.len() / 2 + 1024);
    let mut literals = Vec::with_capacity(SUB_BLOCK_SIZE);
    let mut ll_codes = Vec::with_capacity(SUB_BLOCK_SIZE / 4);
    let mut ml_codes = Vec::with_capacity(SUB_BLOCK_SIZE / 4);
    let mut of_codes = Vec::with_capacity(SUB_BLOCK_SIZE / 4);
    let mut bw = BitWriter::with_capacity(SUB_BLOCK_SIZE / 2);
    let mut sub_encoded = Vec::with_capacity(SUB_BLOCK_SIZE + 1024);

    for (win_idx, win) in src.chunks(WINDOW_MAX).enumerate() {
        if win_idx > 0 {
            table4.fill(0);
            table7.fill(0);
            if LEVEL >= 3 {
                table3.fill(0);
            }
        }
        let mut rep = [1usize, 4, 8];
        let mut first_in_win = win_idx > 0;

        let mut sub_start = 0usize;
        while sub_start < win.len() {
            let sub_end = (sub_start + SUB_BLOCK_SIZE).min(win.len());
            let sub_len = sub_end - sub_start;
            let reset_flag = if first_in_win { SUB_RESET_REP } else { 0 };
            first_in_win = false;

            if sub_len < 32 {
                out.push(SUB_RAW | reset_flag);
                out.extend_from_slice(&(sub_len as u32).to_le_bytes());
                out.extend_from_slice(&win[sub_start..sub_end]);
                sub_start = sub_end;
                continue;
            }

            let saved_rep = rep;
            literals.clear();
            ll_codes.clear();
            ml_codes.clear();
            of_codes.clear();
            bw.clear();

            let match_limit = sub_end - LAST_LITERALS;
            let search_limit = sub_end - 12;
            let mut ip = sub_start;
            let mut anchor = sub_start;

            while ip <= search_limit {
                if let Some(mut m1) = find_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                    win,
                    ip,
                    match_limit,
                    rep,
                    &mut table4,
                    &mut table7,
                    &mut table3,
                ) {
                    let mut checked_next = false;

                    if ip + 1 <= search_limit && m1.ml < 128 {
                        checked_next = true;
                        if let Some(m2) = find_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                            win,
                            ip + 1,
                            match_limit,
                            rep,
                            &mut table4,
                            &mut table7,
                            &mut table3,
                        ) {
                            if m2.score > m1.score + 6 {
                                ip += 1;
                                m1 = m2;
                                checked_next = false;

                                if LEVEL >= 3 && ip + 1 <= search_limit && m1.ml < 128 {
                                    checked_next = true;
                                    if let Some(m3) =
                                        find_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                                            win,
                                            ip + 1,
                                            match_limit,
                                            rep,
                                            &mut table4,
                                            &mut table7,
                                            &mut table3,
                                        )
                                    {
                                        if m3.score > m1.score + 6 {
                                            ip += 1;
                                            m1 = m3;
                                            checked_next = false;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    emit_seq(
                        win,
                        anchor,
                        ip,
                        m1,
                        &mut rep,
                        &mut literals,
                        &mut ll_codes,
                        &mut ml_codes,
                        &mut of_codes,
                        &mut bw,
                    );

                    let match_end = ip + m1.ml;
                    let ins_start = if checked_next { ip + 2 } else { ip + 1 };
                    let ins_end = match_end.min(search_limit + 1);

                    if LEVEL >= 3 {
                        if ins_start < ins_end {
                            if ins_end - ins_start <= 24 {
                                for p in ins_start..ins_end {
                                    insert_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                                        win, p, &mut table4, &mut table7, &mut table3,
                                    );
                                }
                            } else {
                                for p in ins_start..(ins_start + 4) {
                                    insert_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                                        win, p, &mut table4, &mut table7, &mut table3,
                                    );
                                }
                                for p in (ins_end - 4)..ins_end {
                                    insert_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                                        win, p, &mut table4, &mut table7, &mut table3,
                                    );
                                }
                            }
                        }
                    } else if ins_start < ins_end {
                        insert_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                            win, ins_start, &mut table4, &mut table7, &mut table3,
                        );
                        if ins_end >= ins_start + 3 {
                            insert_bucketed::<H4_LOG, SLOTS, H7_LOG, H7_SLOTS, LEVEL>(
                                win, ins_end - 2, &mut table4, &mut table7, &mut table3,
                            );
                        }
                    }

                    ip = match_end;
                    anchor = ip;
                } else {
                    let step = if LEVEL >= 3 {
                        1
                    } else {
                        1 + ((ip - anchor) >> 8)
                    };
                    ip += step;
                }
            }

            flush_sub_block(
                win,
                sub_start,
                sub_end,
                anchor,
                reset_flag,
                saved_rep,
                &mut rep,
                &mut literals,
                &ll_codes,
                &ml_codes,
                &of_codes,
                &mut bw,
                &mut sub_encoded,
                &mut out,
            );
            sub_start = sub_end;
        }
    }

    out
}

#[inline(always)]
fn insert_l4(
    win: &[u8],
    pos: usize,
    head4: &mut [u32],
    prev: &mut [u32],
    table7: &mut [u32],
    table3: &mut [u32],
) {
    if pos == 0 {
        return;
    }
    let val64 = read_u64_le(win, pos);
    let val32 = val64 as u32;

    let (h4, _) = hash4_and_tag::<HEAD4_L4_LOG>(val32);
    prev[pos & CHAIN_MASK] = head4[h4];
    head4[h4] = pos as u32;

    let (h7, tag7) = hash7_and_tag::<HASH7_L4_LOG>(val64);
    let base7 = h7 * 2;
    table7[base7 + 1] = table7[base7];
    table7[base7] = (tag7 << 24) | (pos as u32);

    table3[hash3(val32)] = pos as u32;
}

#[inline(always)]
fn find_l4_chain(
    win: &[u8],
    ip: usize,
    match_limit: usize,
    rep: [usize; 3],
    head4: &mut [u32],
    prev: &mut [u32],
    table7: &mut [u32],
    table3: &mut [u32],
) -> Option<Match> {
    let mut best = check_reps(win, ip, match_limit, rep);

    let val64 = read_u64_le(win, ip);
    let val32 = val64 as u32;

    // 1. Hash7 (16 MiB daleki zasięg)
    let (h7, tag7) = hash7_and_tag::<HASH7_L4_LOG>(val64);
    let base7 = h7 * 2;
    let mask56 = 0x00FF_FFFF_FFFF_FFFFu64;
    let v56 = val64 & mask56;

    for s in 0..2 {
        let entry = table7[base7 + s];
        if entry == 0 {
            break;
        }
        if (entry >> 24) != tag7 {
            continue;
        }
        let cand = (entry & 0x00FF_FFFF) as usize;
        if cand >= ip {
            continue;
        }
        if (read_u64_le(win, cand) & mask56) != v56 {
            continue;
        }
        let ml = 7 + match_len_fast(win, cand + 7, ip + 7, match_limit);
        if let Some(m) = score_match(ml, ip - cand, rep) {
            if best.map_or(true, |b| m.score > b.score) {
                best = Some(m);
            }
        }
    }

    // 2. Głęboki Hash4 Chain (do 32 kandydatów w oknie 1 MiB!)
    let (h4, _) = hash4_and_tag::<HEAD4_L4_LOG>(val32);
    let mut cand = head4[h4] as usize;
    let mut steps = 0usize;
    while cand > 0 && cand < ip && (ip - cand) < CHAIN_SIZE && steps < 32 {
        steps += 1;
        let best_ml = best.map_or(0, |b| b.ml);
        let quick_ok = if best_ml >= 6 {
            win[cand + best_ml - 1] == win[ip + best_ml - 1]
        } else {
            true
        };
        if quick_ok && read_u32_le(win, cand) == val32 {
            let ml = MIN_MATCH_HASH + match_len_fast(win, cand + 4, ip + 4, match_limit);
            if let Some(m) = score_match(ml, ip - cand, rep) {
                if best.map_or(true, |b| m.score > b.score) {
                    best = Some(m);
                    if ml >= 256 {
                        break;
                    }
                }
            }
        }
        let next = prev[cand & CHAIN_MASK] as usize;
        if next >= cand {
            break;
        }
        cand = next;
    }

    // 3. Hash3 (bliskie 3-bajtowe dopasowania < 2048 B)
    let h3 = hash3(val32);
    let cand3 = table3[h3];
    if ip > 0 {
        table3[h3] = ip as u32;
    }
    if cand3 != 0 {
        let c = cand3 as usize;
        if c < ip && (ip - c) < 2048 && (read_u32_le(win, c) & 0x00FF_FFFF) == (val32 & 0x00FF_FFFF) {
            let ml = 3 + match_len_fast(win, c + 3, ip + 3, match_limit);
            if let Some(m) = score_match(ml, ip - c, rep) {
                if best.map_or(true, |b| m.score > b.score) {
                    best = Some(m);
                }
            }
        }
    }

    // Aktualizacja łańcucha i Hash7
    if ip > 0 {
        prev[ip & CHAIN_MASK] = head4[h4];
        head4[h4] = ip as u32;
        table7[base7 + 1] = table7[base7];
        table7[base7] = (tag7 << 24) | (ip as u32);
    }

    best
}

/// Level 4 (RAR5-Hunter): głęboki Hash Chain 32 + 64 KiB podbloki entropii!
fn compress_l4_chain(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }

    let mut head4 = vec![0u32; HEAD4_L4_SIZE];
    let mut prev = vec![0u32; CHAIN_SIZE];
    let mut table7 = vec![0u32; HASH7_L4_BUCKETS * 2];
    let mut table3 = vec![0u32; HASH3_SIZE];

    let mut out = Vec::with_capacity(src.len() / 2 + 1024);
    let mut literals = Vec::with_capacity(SUB_BLOCK_L4);
    let mut ll_codes = Vec::with_capacity(SUB_BLOCK_L4 / 4);
    let mut ml_codes = Vec::with_capacity(SUB_BLOCK_L4 / 4);
    let mut of_codes = Vec::with_capacity(SUB_BLOCK_L4 / 4);
    let mut bw = BitWriter::with_capacity(SUB_BLOCK_L4 / 2);
    let mut sub_encoded = Vec::with_capacity(SUB_BLOCK_L4 + 1024);

    for (win_idx, win) in src.chunks(WINDOW_MAX).enumerate() {
        if win_idx > 0 {
            head4.fill(0);
            prev.fill(0);
            table7.fill(0);
            table3.fill(0);
        }
        let mut rep = [1usize, 4, 8];
        let mut first_in_win = win_idx > 0;

        let mut sub_start = 0usize;
        while sub_start < win.len() {
            let sub_end = (sub_start + SUB_BLOCK_L4).min(win.len());
            let sub_len = sub_end - sub_start;
            let reset_flag = if first_in_win { SUB_RESET_REP } else { 0 };
            first_in_win = false;

            if sub_len < 32 {
                out.push(SUB_RAW | reset_flag);
                out.extend_from_slice(&(sub_len as u32).to_le_bytes());
                out.extend_from_slice(&win[sub_start..sub_end]);
                sub_start = sub_end;
                continue;
            }

            let saved_rep = rep;
            literals.clear();
            ll_codes.clear();
            ml_codes.clear();
            of_codes.clear();
            bw.clear();

            let match_limit = sub_end - LAST_LITERALS;
            let search_limit = sub_end - 12;
            let mut ip = sub_start;
            let mut anchor = sub_start;

            while ip <= search_limit {
                if let Some(mut m1) = find_l4_chain(
                    win,
                    ip,
                    match_limit,
                    rep,
                    &mut head4,
                    &mut prev,
                    &mut table7,
                    &mut table3,
                ) {
                    let mut checked_next = false;

                    if ip + 1 <= search_limit && m1.ml < 192 {
                        checked_next = true;
                        if let Some(m2) = find_l4_chain(
                            win,
                            ip + 1,
                            match_limit,
                            rep,
                            &mut head4,
                            &mut prev,
                            &mut table7,
                            &mut table3,
                        ) {
                            if m2.score > m1.score + 6 {
                                ip += 1;
                                m1 = m2;
                                checked_next = false;

                                if ip + 1 <= search_limit && m1.ml < 192 {
                                    checked_next = true;
                                    if let Some(m3) = find_l4_chain(
                                        win,
                                        ip + 1,
                                        match_limit,
                                        rep,
                                        &mut head4,
                                        &mut prev,
                                        &mut table7,
                                        &mut table3,
                                    ) {
                                        if m3.score > m1.score + 6 {
                                            ip += 1;
                                            m1 = m3;
                                            checked_next = false;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    emit_seq(
                        win,
                        anchor,
                        ip,
                        m1,
                        &mut rep,
                        &mut literals,
                        &mut ll_codes,
                        &mut ml_codes,
                        &mut of_codes,
                        &mut bw,
                    );

                    let match_end = ip + m1.ml;
                    let ins_start = if checked_next { ip + 2 } else { ip + 1 };
                    let ins_end = match_end.min(search_limit + 1);
                    if ins_start < ins_end {
                        if ins_end - ins_start <= 64 {
                            for p in ins_start..ins_end {
                                insert_l4(win, p, &mut head4, &mut prev, &mut table7, &mut table3);
                            }
                        } else {
                            for p in ins_start..(ins_start + 8) {
                                insert_l4(win, p, &mut head4, &mut prev, &mut table7, &mut table3);
                            }
                            for p in (ins_end - 8)..ins_end {
                                insert_l4(win, p, &mut head4, &mut prev, &mut table7, &mut table3);
                            }
                        }
                    }

                    ip = match_end;
                    anchor = ip;
                } else {
                    ip += 1;
                }
            }

            flush_sub_block(
                win,
                sub_start,
                sub_end,
                anchor,
                reset_flag,
                saved_rep,
                &mut rep,
                &mut literals,
                &ll_codes,
                &ml_codes,
                &of_codes,
                &mut bw,
                &mut sub_encoded,
                &mut out,
            );
            sub_start = sub_end;
        }
    }

    out
}

#[inline(always)]
fn read_u8_slice(cur: &mut &[u8]) -> Result<u8> {
    if cur.is_empty() {
        bail!("Ucięty strumień BlitzV2");
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

#[inline(always)]
fn read_u32_slice(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        bail!("Ucięty strumień BlitzV2 (u32)");
    }
    let v = u32::from_le_bytes(cur[0..4].try_into().unwrap());
    *cur = &cur[4..];
    Ok(v)
}

pub fn decompress(src: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    if expected_size == 0 {
        return Ok(Vec::new());
    }

    let mut out: Vec<u8> = Vec::with_capacity(expected_size);
    let dst: *mut u8 = out.as_mut_ptr();
    let mut out_pos = 0usize;
    let mut cur = src;
    let mut rep = [1usize, 4, 8];

    while out_pos < expected_size {
        let flags = read_u8_slice(&mut cur)?;
        if (flags & SUB_RESET_REP) != 0 {
            rep = [1, 4, 8];
        }
        let mode = flags & 0x7F;
        let sub_len = read_u32_slice(&mut cur)? as usize;
        if sub_len == 0 || sub_len > expected_size - out_pos {
            bail!("BlitzV2: nieprawidłowy rozmiar podbloku");
        }

        if mode == SUB_RAW {
            if cur.len() < sub_len {
                bail!("BlitzV2: ucięty podblok RAW");
            }
            unsafe {
                std::ptr::copy_nonoverlapping(cur.as_ptr(), dst.add(out_pos), sub_len);
            }
            out_pos += sub_len;
            cur = &cur[sub_len..];
            continue;
        }

        if mode != SUB_COMP {
            bail!("BlitzV2: nieznany tryb podbloku {}", mode);
        }

        let seq_count = read_u32_slice(&mut cur)? as usize;
        let trailing_len = read_u32_slice(&mut cur)? as usize;
        let total_lits = read_u32_slice(&mut cur)? as usize;
        if seq_count > sub_len / MIN_MATCH_REP || trailing_len > sub_len || total_lits > sub_len {
            bail!("BlitzV2: nieprawidłowe metadane podbloku (ochrona OOM)");
        }

        let literals = rans4::decode_stream(&mut cur, total_lits)?;
        let ll_codes = rans4::decode_stream(&mut cur, seq_count)?;
        let ml_codes = rans4::decode_stream(&mut cur, seq_count)?;
        let of_codes = rans4::decode_stream(&mut cur, seq_count)?;

        let extra_len = read_u32_slice(&mut cur)? as usize;
        if cur.len() < extra_len {
            bail!("BlitzV2: ucięty strumień extra_bits");
        }
        let extra_bytes = &cur[..extra_len];
        cur = &cur[extra_len..];

        let mut br = BitReader::new(extra_bytes);
        let mut lit_pos = 0usize;
        let sub_target_end = out_pos + sub_len;
        let lit_ptr = literals.as_ptr();

        for i in 0..seq_count {
            let llc = ll_codes[i] as usize;
            if llc >= 48 {
                bail!("BlitzV2: nieprawidłowy kod lit_len {}", llc);
            }
            let lit_len = LEN_BASE[llc] + br.read(LEN_BITS[llc])? as usize;
            if lit_len > literals.len() - lit_pos || lit_len > sub_target_end - out_pos {
                bail!("BlitzV2: przekroczenie literałów");
            }
            if lit_len > 0 {
                unsafe {
                    std::ptr::copy_nonoverlapping(lit_ptr.add(lit_pos), dst.add(out_pos), lit_len);
                }
                out_pos += lit_len;
                lit_pos += lit_len;
            }

            let oc = of_codes[i];
            let offset = match oc {
                0 => rep[0],
                1 => {
                    let r = rep[1];
                    rep.swap(0, 1);
                    r
                }
                2 => {
                    let r = rep[2];
                    rep = [r, rep[0], rep[1]];
                    r
                }
                3..=26 => {
                    let nbits = oc - 3;
                    let off = (1usize << nbits) + br.read(nbits)? as usize;
                    rep = [off, rep[0], rep[1]];
                    off
                }
                _ => bail!("BlitzV2: nieprawidłowy kod offsetu {}", oc),
            };

            let mlc = ml_codes[i] as usize;
            if mlc >= 48 {
                bail!("BlitzV2: nieprawidłowy kod match_len {}", mlc);
            }
            let match_len = MIN_MATCH_REP + LEN_BASE[mlc] + br.read(LEN_BITS[mlc])? as usize;

            if offset == 0 || offset > out_pos || match_len > sub_target_end - out_pos {
                bail!("BlitzV2: nieprawidłowy match (off={}, ml={})", offset, match_len);
            }

            let src_pos = out_pos - offset;
            let wild_ok = offset >= 8
                && out_pos
                    .checked_add(match_len)
                    .and_then(|v| v.checked_add(8))
                    .map_or(false, |e| e <= expected_size);
            unsafe {
                if wild_ok {
                    let mut copied = 0usize;
                    while copied < match_len {
                        let w = dst.add(src_pos + copied).cast::<u64>().read_unaligned();
                        dst.add(out_pos + copied).cast::<u64>().write_unaligned(w);
                        copied += 8;
                    }
                } else if offset == 1 {
                    let b = *dst.add(src_pos);
                    std::ptr::write_bytes(dst.add(out_pos), b, match_len);
                } else if offset >= match_len {
                    std::ptr::copy_nonoverlapping(dst.add(src_pos), dst.add(out_pos), match_len);
                } else {
                    for j in 0..match_len {
                        *dst.add(out_pos + j) = *dst.add(src_pos + j);
                    }
                }
            }
            out_pos += match_len;
        }

        if trailing_len > literals.len() - lit_pos || trailing_len != sub_target_end - out_pos {
            bail!("BlitzV2: błąd końcowych literałów podbloku");
        }
        if trailing_len > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(lit_ptr.add(lit_pos), dst.add(out_pos), trailing_len);
            }
            out_pos += trailing_len;
        }
    }

    if out_pos != expected_size {
        bail!(
            "BlitzV2: błąd rozmiaru końcowego ({} != {})",
            out_pos,
            expected_size
        );
    }
    if !cur.is_empty() {
        bail!("BlitzV2: nieoczekiwane nadmiarowe dane w strumieniu");
    }

    unsafe {
        out.set_len(expected_size);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_levels_and_edge_cases() {
        let mut mixed = Vec::new();
        mixed.extend_from_slice(&b"BlitzV2 test silnika z L2-cache + L3 + L4 Chain + rANS4! ".repeat(4000));
        mixed.extend((0..150_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8));
        mixed.extend_from_slice(&vec![0xAA; 140_000]);

        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![1],
            b"krotki tekst".to_vec(),
            vec![b'Z'; 200_000],
            mixed,
        ];

        for level in [2u8, 3u8, 4u8] {
            for data in &cases {
                let comp = compress(data, level);
                let dec = decompress(&comp, data.len()).expect("dekompresja BlitzV2");
                assert_eq!(data, &dec, "Błąd dla level={} len={}", level, data.len());
            }
        }
    }

    #[test]
    fn rejects_oom_bomb_subblock_counts() {
        // Podblok SUB_COMP z sub_len=64 i seq_count=u32::MAX + MODE_RLE (nie może alokować 4 GiB)
        let mut crafted = Vec::new();
        crafted.push(SUB_COMP);
        crafted.extend_from_slice(&64u32.to_le_bytes()); // sub_len
        crafted.extend_from_slice(&u32::MAX.to_le_bytes()); // seq_count
        crafted.extend_from_slice(&0u32.to_le_bytes()); // trailing_len
        crafted.extend_from_slice(&u32::MAX.to_le_bytes()); // total_lits
        crafted.extend_from_slice(&[1, 0]); // MODE_RLE = 0
        assert!(decompress(&crafted, 64).is_err());

        // sub_len = 0
        let zero_sub = [SUB_RAW, 0, 0, 0, 0];
        assert!(decompress(&zero_sub, 16).is_err());
    }
}