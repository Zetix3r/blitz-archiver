use crate::codec::rans8;
use anyhow::{bail, Result};

const WINDOW_MAX: usize = 16 * 1024 * 1024;
const SUB_BLOCK_L2: usize = 128 * 1024;
const SUB_BLOCK_DEEP: usize = 256 * 1024; // 256 KiB na L3/L4 -> mniejszy narzut nagłówków LIT16/LIT64!

const HASH3_DEEP_LOG: usize = 15;
const HASH3_DEEP_SLOTS: usize = 2;
const HASH3_DEEP_SIZE: usize = (1 << HASH3_DEEP_LOG) * HASH3_DEEP_SLOTS;

const CHAIN_L3_SIZE: usize = 1 << 20; // 1 MiB łańcuch dla L3
const CHAIN_L3_MASK: usize = CHAIN_L3_SIZE - 1;
const HEAD4_L3_LOG: usize = 17;
const HEAD4_L3_SIZE: usize = 1 << HEAD4_L3_LOG;
const HASH7_L3_LOG: usize = 16;
const HASH7_L3_BUCKETS: usize = 1 << HASH7_L3_LOG;

const BT_L4_SIZE: usize = 1 << 22; // 4 MiB okno drzewa binarnego BT4 dla L4!
const BT_L4_MASK: usize = BT_L4_SIZE - 1;
const HEAD4_L4_LOG: usize = 18;
const HEAD4_L4_SIZE: usize = 1 << HEAD4_L4_LOG;
const HASH7_L4_LOG: usize = 16;
const HASH7_L4_SLOTS: usize = 4;
const HASH7_L4_SIZE: usize = (1 << HASH7_L4_LOG) * HASH7_L4_SLOTS;

const LAST_LITERALS: usize = 8;
const MIN_MATCH_REP: usize = 3;
const MIN_MATCH_HASH: usize = 4;

const SUB_RAW: u8 = 0;
const SUB_COMP_LIT0: u8 = 1;
const SUB_COMP_LIT4: u8 = 2;
const SUB_COMP_LIT16: u8 = 3;
const SUB_COMP_LIT64: u8 = 4;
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

const OFF_HI_BASE: [usize; 40] = [
    4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072,
    4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144,
    393216, 524288, 786432, 1048576, 1572864, 2097152, 3145728,
];

const OFF_HI_BITS: [u8; 40] = [
    1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20,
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
fn encode_offset(off: usize) -> (u8, Option<u8>, u32, u8) {
    if off <= 15 {
        return ((2 + off) as u8, None, 0, 0);
    }
    let lo = (off & 3) as u8;
    let hi = (off >> 2) as u32;
    let msb = 31 - hi.leading_zeros();
    let bits = msb - 1;
    let half = (hi >> bits) & 1;
    let code = (16 + bits * 2 + half) as u8;
    let extra = hi & ((1u32 << bits) - 1);
    (code, Some(lo), extra, bits as u8)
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
fn hash3_deep(val32: u32) -> usize {
    let v24 = val32 & 0x00FF_FFFF;
    (v24.wrapping_mul(2_654_435_761u32) >> (32 - HASH3_DEEP_LOG)) as usize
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
        _ => {
            let base_bits = 3 + (31 - (off as u32).leading_zeros()) as usize;
            if off >= 16 && (off & 3) == 0 {
                base_bits - 1
            } else {
                base_bits
            }
        }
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

struct SubBuffers {
    literals: Vec<u8>,
    lit_ctxs: Vec<u8>, // przechowuje prev >> 2 (0..63) dla LIT64/LIT16/LIT4
    ll_codes: Vec<u8>,
    ml_codes: Vec<u8>,
    of_codes: Vec<u8>,
    align_codes: Vec<u8>,
    bw: BitWriter,
    buckets64: Vec<Vec<u8>>,
    buckets16: [Vec<u8>; 16],
    buckets4: [Vec<u8>; 4],
    lit0_buf: Vec<u8>,
    lit4_buf: Vec<u8>,
    lit16_buf: Vec<u8>,
    lit64_buf: Vec<u8>,
    sub_encoded: Vec<u8>,
}

impl SubBuffers {
    fn new(cap: usize, track_ctx: bool) -> Self {
        let ctx_cap = if track_ctx { cap } else { 0 };
        let buckets64 = if track_ctx {
            (0..64).map(|_| Vec::with_capacity(ctx_cap / 32)).collect()
        } else {
            Vec::new()
        };
        Self {
            literals: Vec::with_capacity(cap),
            lit_ctxs: Vec::with_capacity(ctx_cap),
            ll_codes: Vec::with_capacity(cap / 4),
            ml_codes: Vec::with_capacity(cap / 4),
            of_codes: Vec::with_capacity(cap / 4),
            align_codes: Vec::with_capacity(cap / 4),
            bw: BitWriter::with_capacity(cap / 2),
            buckets64,
            buckets16: std::array::from_fn(|_| Vec::with_capacity(ctx_cap / 8)),
            buckets4: std::array::from_fn(|_| Vec::with_capacity(ctx_cap / 4)),
            lit0_buf: Vec::with_capacity(cap + 256),
            lit4_buf: Vec::with_capacity(ctx_cap + 512),
            lit16_buf: Vec::with_capacity(ctx_cap + 2048),
            lit64_buf: Vec::with_capacity(ctx_cap + 4096),
            sub_encoded: Vec::with_capacity(cap + 4096),
        }
    }

    fn clear_for_sub(&mut self) {
        self.literals.clear();
        self.lit_ctxs.clear();
        self.ll_codes.clear();
        self.ml_codes.clear();
        self.of_codes.clear();
        self.align_codes.clear();
        self.bw.clear();
    }
}

#[inline(always)]
fn push_lits<const TRACK_CTX: bool>(
    win: &[u8],
    sub_start: usize,
    from: usize,
    to: usize,
    sb: &mut SubBuffers,
) {
    if from >= to {
        return;
    }
    sb.literals.extend_from_slice(&win[from..to]);
    if TRACK_CTX {
        let mut prev = if from > sub_start { win[from - 1] } else { 0u8 };
        for &b in &win[from..to] {
            sb.lit_ctxs.push(prev >> 2);
            prev = b;
        }
    }
}

#[inline(always)]
fn emit_seq<const TRACK_CTX: bool>(
    win: &[u8],
    sub_start: usize,
    anchor: usize,
    ip: usize,
    m: Match,
    rep: &mut [usize; 3],
    sb: &mut SubBuffers,
) {
    debug_assert_eq!(
        &win[ip - m.offset..ip - m.offset + m.ml],
        &win[ip..ip + m.ml],
        "Nieprawidłowe dopasowanie LZ77!"
    );
    let lit_len = ip - anchor;
    push_lits::<TRACK_CTX>(win, sub_start, anchor, ip, sb);

    let (ll_c, ll_ex, ll_b) = encode_len(lit_len);
    sb.ll_codes.push(ll_c);
    sb.bw.write(ll_ex, ll_b);

    match m.rep_idx {
        0 => sb.of_codes.push(0),
        1 => {
            sb.of_codes.push(1);
            rep.swap(0, 1);
        }
        2 => {
            sb.of_codes.push(2);
            *rep = [rep[2], rep[0], rep[1]];
        }
        _ => {
            let off = m.offset;
            let (oc, align_opt, ex, nb) = encode_offset(off);
            sb.of_codes.push(oc);
            if let Some(lo) = align_opt {
                sb.align_codes.push(lo);
            }
            sb.bw.write(ex, nb);
            *rep = [off, rep[0], rep[1]];
        }
    }

    let ml_val = m.ml - MIN_MATCH_REP;
    let (ml_c, ml_ex, ml_b) = encode_len(ml_val);
    sb.ml_codes.push(ml_c);
    sb.bw.write(ml_ex, ml_b);
}

fn flush_sub_block<const TRACK_CTX: bool>(
    win: &[u8],
    sub_start: usize,
    sub_end: usize,
    anchor: usize,
    reset_flag: u8,
    saved_rep: [usize; 3],
    rep: &mut [usize; 3],
    sb: &mut SubBuffers,
    out: &mut Vec<u8>,
) {
    let sub_len = sub_end - sub_start;
    let trailing_len = sub_end - anchor;
    push_lits::<TRACK_CTX>(win, sub_start, anchor, sub_end, sb);

    let seq_count = sb.ll_codes.len();
    let total_lits = sb.literals.len();

    // 1. Płaskie LIT0 (na Turbo L2 jedyny tryb -> zero narzutu i błyskawiczne memcpy przy unpack!)
    sb.lit0_buf.clear();
    sb.lit0_buf.extend_from_slice(&(total_lits as u32).to_le_bytes());
    rans8::encode_stream(&sb.literals, &mut sb.lit0_buf);

    let mut best_mode = SUB_COMP_LIT0;
    let mut best_lit_len = sb.lit0_buf.len();

    // 2. Na L3 i L4 sprawdzamy 64-, 16- i 4-kontekstowe literały (wybieramy ściśle najmniejszy!)
    if TRACK_CTX && total_lits >= 6144 {
        for b in &mut sb.buckets64 {
            b.clear();
        }
        for (&lit, &ctx) in sb.literals.iter().zip(sb.lit_ctxs.iter()) {
            sb.buckets64[ctx as usize].push(lit);
        }

        let mut mask = 0u64;
        for c in 0..64 {
            if !sb.buckets64[c].is_empty() {
                mask |= 1u64 << c;
            }
        }
        sb.lit64_buf.clear();
        sb.lit64_buf.extend_from_slice(&mask.to_le_bytes());
        for c in 0..64 {
            if !sb.buckets64[c].is_empty() {
                sb.lit64_buf
                    .extend_from_slice(&(sb.buckets64[c].len() as u32).to_le_bytes());
                rans8::encode_stream(&sb.buckets64[c], &mut sb.lit64_buf);
            }
        }

        if sb.lit64_buf.len() < best_lit_len {
            best_mode = SUB_COMP_LIT64;
            best_lit_len = sb.lit64_buf.len();
        }
    }

    if TRACK_CTX && total_lits >= 2048 {
        for b in &mut sb.buckets16 {
            b.clear();
        }
        for (&lit, &ctx) in sb.literals.iter().zip(sb.lit_ctxs.iter()) {
            sb.buckets16[(ctx >> 2) as usize].push(lit);
        }

        let mut mask = 0u16;
        for c in 0..16 {
            if !sb.buckets16[c].is_empty() {
                mask |= 1u16 << c;
            }
        }
        sb.lit16_buf.clear();
        sb.lit16_buf.extend_from_slice(&mask.to_le_bytes());
        for c in 0..16 {
            if !sb.buckets16[c].is_empty() {
                sb.lit16_buf
                    .extend_from_slice(&(sb.buckets16[c].len() as u32).to_le_bytes());
                rans8::encode_stream(&sb.buckets16[c], &mut sb.lit16_buf);
            }
        }

        if sb.lit16_buf.len() < best_lit_len {
            best_mode = SUB_COMP_LIT16;
            best_lit_len = sb.lit16_buf.len();
        }
    }

    if TRACK_CTX && total_lits >= 1024 {
        for b in &mut sb.buckets4 {
            b.clear();
        }
        for (&lit, &ctx) in sb.literals.iter().zip(sb.lit_ctxs.iter()) {
            sb.buckets4[(ctx >> 4) as usize].push(lit);
        }

        let mut mask = 0u8;
        for c in 0..4 {
            if !sb.buckets4[c].is_empty() {
                mask |= 1u8 << c;
            }
        }
        sb.lit4_buf.clear();
        sb.lit4_buf.push(mask);
        for c in 0..4 {
            if !sb.buckets4[c].is_empty() {
                sb.lit4_buf
                    .extend_from_slice(&(sb.buckets4[c].len() as u32).to_le_bytes());
                rans8::encode_stream(&sb.buckets4[c], &mut sb.lit4_buf);
            }
        }

        if sb.lit4_buf.len() < best_lit_len {
            best_mode = SUB_COMP_LIT4;
        }
    }

    sb.sub_encoded.clear();
    sb.sub_encoded.push(best_mode | reset_flag);
    sb.sub_encoded.extend_from_slice(&(sub_len as u32).to_le_bytes());
    sb.sub_encoded.extend_from_slice(&(seq_count as u32).to_le_bytes());
    sb.sub_encoded.extend_from_slice(&(trailing_len as u32).to_le_bytes());

    match best_mode {
        SUB_COMP_LIT0 => sb.sub_encoded.extend_from_slice(&sb.lit0_buf),
        SUB_COMP_LIT4 => sb.sub_encoded.extend_from_slice(&sb.lit4_buf),
        SUB_COMP_LIT16 => sb.sub_encoded.extend_from_slice(&sb.lit16_buf),
        _ => sb.sub_encoded.extend_from_slice(&sb.lit64_buf),
    }

    rans8::encode_stream(&sb.ll_codes, &mut sb.sub_encoded);
    rans8::encode_stream(&sb.ml_codes, &mut sb.sub_encoded);
    rans8::encode_stream(&sb.of_codes, &mut sb.sub_encoded);

    sb.sub_encoded
        .extend_from_slice(&(sb.align_codes.len() as u32).to_le_bytes());
    rans8::encode_stream(&sb.align_codes, &mut sb.sub_encoded);

    let extra_slice = sb.bw.finish_slice();
    sb.sub_encoded
        .extend_from_slice(&(extra_slice.len() as u32).to_le_bytes());
    sb.sub_encoded.extend_from_slice(extra_slice);

    if sb.sub_encoded.len() < sub_len + 5 {
        out.extend_from_slice(&sb.sub_encoded);
    } else {
        *rep = saved_rep;
        out.push(SUB_RAW | reset_flag);
        out.extend_from_slice(&(sub_len as u32).to_le_bytes());
        out.extend_from_slice(&win[sub_start..sub_end]);
    }
}

pub fn compress(src: &[u8], level: u8) -> Vec<u8> {
    match level {
        // Turbo L2: 384 KiB w prywatnym L2 cache + czyste LIT0 + alignment-aware offsety + AVX2!
        0..=2 => compress_l2_turbo(src),
        // L3: Głęboki Hash4 Chain (24 kroki, 1 MiB) + 2-way Hash7 (16 MiB) + 2-way Hash3 + podwójny lazy + LIT64/16/4!
        3 => compress_l3_deep(src),
        // L4: 2-przebiegowy pełnopodblokowy DP Optimal Parser (256 KiB) + 4 MiB Chain (64 kroki) + 4-way Hash7 + LIT64!
        _ => compress_l4_optimal(src),
    }
}

#[inline(always)]
fn insert_l2(win: &[u8], pos: usize, table4: &mut [u32], table7: &mut [u32]) {
    if pos == 0 {
        return;
    }
    let val64 = read_u64_le(win, pos);
    let val32 = val64 as u32;

    let (h4, tag4) = hash4_and_tag::<14>(val32);
    let base4 = h4 * 4;
    table4[base4 + 3] = table4[base4 + 2];
    table4[base4 + 2] = table4[base4 + 1];
    table4[base4 + 1] = table4[base4];
    table4[base4] = (tag4 << 24) | (pos as u32);

    let (h7, tag7) = hash7_and_tag::<15>(val64);
    table7[h7] = (tag7 << 24) | (pos as u32);
}

#[inline(always)]
fn find_l2(
    win: &[u8],
    ip: usize,
    match_limit: usize,
    rep: [usize; 3],
    table4: &mut [u32],
    table7: &mut [u32],
) -> Option<Match> {
    let mut best = check_reps(win, ip, match_limit, rep);

    let val64 = read_u64_le(win, ip);
    let val32 = val64 as u32;

    let (h7, tag7) = hash7_and_tag::<15>(val64);
    let entry7 = table7[h7];
    if entry7 != 0 && (entry7 >> 24) == tag7 {
        let cand = (entry7 & 0x00FF_FFFF) as usize;
        if cand < ip {
            let mask56 = 0x00FF_FFFF_FFFF_FFFFu64;
            if (read_u64_le(win, cand) & mask56) == (val64 & mask56) {
                let ml = 7 + match_len_fast(win, cand + 7, ip + 7, match_limit);
                if let Some(m) = score_match(ml, ip - cand, rep) {
                    if best.map_or(true, |b| m.score > b.score) {
                        best = Some(m);
                    }
                }
            }
        }
    }

    let (h4, tag4) = hash4_and_tag::<14>(val32);
    let base4 = h4 * 4;
    let skip_h4 = best.map_or(false, |b| b.ml >= 24);
    if !skip_h4 {
        for s in 0..4 {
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

    if ip > 0 {
        table4[base4 + 3] = table4[base4 + 2];
        table4[base4 + 2] = table4[base4 + 1];
        table4[base4 + 1] = table4[base4];
        table4[base4] = (tag4 << 24) | (ip as u32);
        table7[h7] = (tag7 << 24) | (ip as u32);
    }

    best
}

fn compress_l2_turbo(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }

    let mut table4 = vec![0u32; (1 << 14) * 4];
    let mut table7 = vec![0u32; 1 << 15];
    let mut out = Vec::with_capacity(src.len() / 2 + 1024);
    let mut sb = SubBuffers::new(SUB_BLOCK_L2, false);

    for (win_idx, win) in src.chunks(WINDOW_MAX).enumerate() {
        if win_idx > 0 {
            table4.fill(0);
            table7.fill(0);
        }
        let mut rep = [1usize, 4, 8];
        let mut first_in_win = win_idx > 0;

        let mut sub_start = 0usize;
        while sub_start < win.len() {
            let sub_end = (sub_start + SUB_BLOCK_L2).min(win.len());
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
            sb.clear_for_sub();

            let match_limit = sub_end - LAST_LITERALS;
            let search_limit = sub_end - 12;
            let mut ip = sub_start;
            let mut anchor = sub_start;

            while ip <= search_limit {
                if let Some(mut m1) =
                    find_l2(win, ip, match_limit, rep, &mut table4, &mut table7)
                {
                    let mut checked_next = false;

                    if ip + 1 <= search_limit && m1.ml < 20 {
                        checked_next = true;
                        if let Some(m2) =
                            find_l2(win, ip + 1, match_limit, rep, &mut table4, &mut table7)
                        {
                            if m2.score > m1.score + 6 {
                                ip += 1;
                                m1 = m2;
                                checked_next = false;
                            }
                        }
                    }

                    emit_seq::<false>(win, sub_start, anchor, ip, m1, &mut rep, &mut sb);

                    let match_end = ip + m1.ml;
                    let ins_start = if checked_next { ip + 2 } else { ip + 1 };
                    let ins_end = match_end.min(search_limit + 1);
                    if ins_start < ins_end {
                        insert_l2(win, ins_start, &mut table4, &mut table7);
                        if ins_end >= ins_start + 3 {
                            insert_l2(win, ins_end - 2, &mut table4, &mut table7);
                        }
                    }

                    ip = match_end;
                    anchor = ip;
                } else {
                    ip += 1 + ((ip - anchor) >> 8);
                }
            }

            flush_sub_block::<false>(
                win,
                sub_start,
                sub_end,
                anchor,
                reset_flag,
                saved_rep,
                &mut rep,
                &mut sb,
                &mut out,
            );
            sub_start = sub_end;
        }
    }

    out
}

// =========================================================================
// LEVEL 3: GŁĘBOKI HASH4 CHAIN (24 KROKI, 1 MiB) + 2-WAY HASH3/7 + LAZY2
// =========================================================================

#[inline(always)]
fn score_match_deep(ml: usize, off: usize, rep: [usize; 3]) -> Option<Match> {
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
        if ml == 3 && off >= 4096 {
            return None;
        }
        if ml == 4 && off >= (1 << 17) {
            return None;
        }
        if ml == 5 && off >= (1 << 21) {
            return None;
        }
    }

    // Punktacja w 1/4 bita (precyzyjniejsza niż w L2: lepiej wycenia rep[0] i alignment!)
    let off_cost_q4 = match rep_idx {
        0 => 6,
        1 => 10,
        2 => 12,
        _ => {
            if off <= 15 {
                20
            } else {
                let (_, lo, _, nb) = encode_offset(off);
                let align_q4 = match lo.unwrap_or(0) {
                    0 => 4,
                    2 => 7,
                    _ => 9,
                };
                18 + (nb as usize) * 4 + align_q4
            }
        }
    };
    let score = ml * 28 + 160 - off_cost_q4;

    Some(Match {
        ml,
        offset: off,
        rep_idx,
        score,
    })
}

#[inline(always)]
fn insert_l3(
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

    let (h4, _) = hash4_and_tag::<HEAD4_L3_LOG>(val32);
    prev[pos & CHAIN_L3_MASK] = head4[h4];
    head4[h4] = pos as u32;

    let (h7, tag7) = hash7_and_tag::<HASH7_L3_LOG>(val64);
    let base7 = h7 * 2;
    table7[base7 + 1] = table7[base7];
    table7[base7] = (tag7 << 24) | (pos as u32);

    let b3 = hash3_deep(val32) * HASH3_DEEP_SLOTS;
    table3[b3 + 1] = table3[b3];
    table3[b3] = pos as u32;
}

#[inline(always)]
fn find_l3_chain(
    win: &[u8],
    ip: usize,
    match_limit: usize,
    rep: [usize; 3],
    head4: &mut [u32],
    prev: &mut [u32],
    table7: &mut [u32],
    table3: &mut [u32],
) -> Option<Match> {
    let mut best: Option<Match> = None;

    // 1. Repeat Offsets
    for k in 0..3 {
        let r = rep[k];
        if r <= ip {
            let cand = ip - r;
            if win[cand] == win[ip]
                && win[cand + 1] == win[ip + 1]
                && win[cand + 2] == win[ip + 2]
            {
                let ml = MIN_MATCH_REP + match_len_fast(win, cand + 3, ip + 3, match_limit);
                if let Some(m) = score_match_deep(ml, r, rep) {
                    if best.map_or(true, |b| m.score > b.score) {
                        best = Some(m);
                    }
                }
            }
        }
    }

    let val64 = read_u64_le(win, ip);
    let val32 = val64 as u32;

    // 2. Hash7 (2-way, zasięg pełne 16 MiB)
    let (h7, tag7) = hash7_and_tag::<HASH7_L3_LOG>(val64);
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
        if let Some(m) = score_match_deep(ml, ip - cand, rep) {
            if best.map_or(true, |b| m.score > b.score) {
                best = Some(m);
            }
        }
    }

    // 3. Hash4 Chain (24 kroki w oknie 1 MiB)
    let (h4, _) = hash4_and_tag::<HEAD4_L3_LOG>(val32);
    let skip_h4 = best.map_or(false, |b| b.ml >= 96);
    if !skip_h4 {
        let mut cand = head4[h4] as usize;
        let mut steps = 0usize;
        while cand > 0 && cand < ip && (ip - cand) < CHAIN_L3_SIZE && steps < 24 {
            steps += 1;
            let best_ml = best.map_or(0, |b| b.ml);
            let quick_ok = if best_ml >= 5 && ip + best_ml - 1 < match_limit {
                win[cand + best_ml - 1] == win[ip + best_ml - 1]
            } else {
                true
            };
            if quick_ok && read_u32_le(win, cand) == val32 {
                let ml = MIN_MATCH_HASH + match_len_fast(win, cand + 4, ip + 4, match_limit);
                if let Some(m) = score_match_deep(ml, ip - cand, rep) {
                    if best.map_or(true, |b| m.score > b.score) {
                        best = Some(m);
                        if ml >= 128 {
                            break;
                        }
                    }
                }
            }
            let next = prev[cand & CHAIN_L3_MASK] as usize;
            if next >= cand {
                break;
            }
            cand = next;
        }
    }

    // 4. Hash3 (2-way, bliskie dopasowania < 4096 B)
    let b3 = hash3_deep(val32) * HASH3_DEEP_SLOTS;
    for s in 0..HASH3_DEEP_SLOTS {
        let cand3 = table3[b3 + s] as usize;
        if cand3 == 0 || cand3 >= ip {
            continue;
        }
        if (ip - cand3) < 4096
            && (read_u32_le(win, cand3) & 0x00FF_FFFF) == (val32 & 0x00FF_FFFF)
        {
            let ml = 3 + match_len_fast(win, cand3 + 3, ip + 3, match_limit);
            if let Some(m) = score_match_deep(ml, ip - cand3, rep) {
                if best.map_or(true, |b| m.score > b.score) {
                    best = Some(m);
                }
            }
        }
    }

    if ip > 0 {
        prev[ip & CHAIN_L3_MASK] = head4[h4];
        head4[h4] = ip as u32;
        table7[base7 + 1] = table7[base7];
        table7[base7] = (tag7 << 24) | (ip as u32);
        table3[b3 + 1] = table3[b3];
        table3[b3] = ip as u32;
    }

    best
}

fn compress_l3_deep(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }

    let mut head4 = vec![0u32; HEAD4_L3_SIZE];
    let mut prev = vec![0u32; CHAIN_L3_SIZE];
    let mut table7 = vec![0u32; HASH7_L3_BUCKETS * 2];
    let mut table3 = vec![0u32; HASH3_DEEP_SIZE];

    let mut out = Vec::with_capacity(src.len() / 2 + 1024);
    let mut sb = SubBuffers::new(SUB_BLOCK_DEEP, true);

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
            let sub_end = (sub_start + SUB_BLOCK_DEEP).min(win.len());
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
            sb.clear_for_sub();

            let match_limit = sub_end - LAST_LITERALS;
            let search_limit = sub_end - 12;
            let mut ip = sub_start;
            let mut anchor = sub_start;

            while ip <= search_limit {
                if let Some(mut m1) = find_l3_chain(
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

                    if ip + 1 <= search_limit && m1.ml < 128 {
                        checked_next = true;
                        if let Some(m2) = find_l3_chain(
                            win,
                            ip + 1,
                            match_limit,
                            rep,
                            &mut head4,
                            &mut prev,
                            &mut table7,
                            &mut table3,
                        ) {
                            if m2.score > m1.score + 24 {
                                ip += 1;
                                m1 = m2;
                                checked_next = false;

                                if ip + 1 <= search_limit && m1.ml < 128 {
                                    checked_next = true;
                                    if let Some(m3) = find_l3_chain(
                                        win,
                                        ip + 1,
                                        match_limit,
                                        rep,
                                        &mut head4,
                                        &mut prev,
                                        &mut table7,
                                        &mut table3,
                                    ) {
                                        if m3.score > m1.score + 24 {
                                            ip += 1;
                                            m1 = m3;
                                            checked_next = false;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    emit_seq::<true>(win, sub_start, anchor, ip, m1, &mut rep, &mut sb);

                    let match_end = ip + m1.ml;
                    let ins_start = if checked_next { ip + 2 } else { ip + 1 };
                    let ins_end = match_end.min(search_limit + 1);
                    if ins_start < ins_end {
                        if ins_end - ins_start <= 48 {
                            for p in ins_start..ins_end {
                                insert_l3(win, p, &mut head4, &mut prev, &mut table7, &mut table3);
                            }
                        } else {
                            for p in ins_start..(ins_start + 16) {
                                insert_l3(win, p, &mut head4, &mut prev, &mut table7, &mut table3);
                            }
                            for p in (ins_end - 16)..ins_end {
                                insert_l3(win, p, &mut head4, &mut prev, &mut table7, &mut table3);
                            }
                        }
                    }

                    ip = match_end;
                    anchor = ip;
                } else {
                    ip += 1;
                }
            }

            flush_sub_block::<true>(
                win,
                sub_start,
                sub_end,
                anchor,
                reset_flag,
                saved_rep,
                &mut rep,
                &mut sb,
                &mut out,
            );
            sub_start = sub_end;
        }
    }

    out
}

// =========================================================================
// LEVEL 4: 2-PRZEBIEGOWY PEŁNOPODBLOKOWY DP OPTIMAL PARSER (256 KiB)
// =========================================================================

#[derive(Clone, Copy)]
struct OptNode {
    price: u32,
    prev_pos: u32,
    ml: u32,
    offset: u32,
    rep: [u32; 3],
    lit_run: u32,
    rep_idx: u8,
}

#[inline(always)]
fn next_rep_u32(rep: [u32; 3], off: u32, rep_idx: u8) -> [u32; 3] {
    match rep_idx {
        0 => rep,
        1 => [rep[1], rep[0], rep[2]],
        2 => [rep[2], rep[0], rep[1]],
        _ => [off, rep[0], rep[1]],
    }
}

#[inline(always)]
fn rep_idx_of(off: u32, rep: [u32; 3]) -> u8 {
    if off == rep[0] {
        0
    } else if off == rep[1] {
        1
    } else if off == rep[2] {
        2
    } else {
        3
    }
}

/// Dokładny model kosztu entropii (w 1/16 bita) dla wszystkich 5 strumieni podbloku BlitzV3.
struct OptPrices {
    lit: Box<[[u16; 256]; 64]>,
    ll_code: [u16; 48],
    ml_code: [u16; 48],
    of_code: [u16; 58],
    align: [u16; 4],
}

impl OptPrices {
    fn initial(sub: &[u8]) -> Self {
        let mut counts = vec![[0u32; 256]; 64];
        let mut totals = [0u32; 64];
        let mut glob = [0u32; 256];
        let mut prev = 0u8;
        for &b in sub {
            counts[(prev >> 2) as usize][b as usize] += 1;
            totals[(prev >> 2) as usize] += 1;
            glob[b as usize] += 1;
            prev = b;
        }
        let lit = Self::build_lit_table(&counts, &totals, &glob, sub.len() as u32);

        let mut ll_code = [96u16; 48];
        ll_code[0] = 28;
        for i in 1..16 {
            ll_code[i] = (48 + i * 3) as u16;
        }
        for i in 16..48 {
            ll_code[i] = (96 + (i - 16) * 2).min(176) as u16;
        }

        let mut ml_code = [96u16; 48];
        for i in 0..16 {
            ml_code[i] = (44 + i * 3) as u16;
        }
        for i in 16..48 {
            ml_code[i] = (92 + (i - 16) * 2).min(176) as u16;
        }

        let mut of_code = [96u16; 58];
        of_code[0] = 24;
        of_code[1] = 44;
        of_code[2] = 52;
        for i in 3..18 {
            of_code[i] = 84;
        }
        for i in 18..58 {
            of_code[i] = (68 + (i - 18)).min(128) as u16;
        }

        Self {
            lit,
            ll_code,
            ml_code,
            of_code,
            align: [18, 34, 28, 34],
        }
    }

    fn build_lit_table(
        counts: &[[u32; 256]],
        totals: &[u32; 64],
        glob: &[u32; 256],
        glob_tot: u32,
    ) -> Box<[[u16; 256]; 64]> {
        let mut lit = Box::new([[128u16; 256]; 64]);
        let g_tot_f = (glob_tot as f32) + 256.0;
        let log_g_tot = g_tot_f.log2();
        let mut glob_cost = [128u16; 256];
        for b in 0..256 {
            let bits = (log_g_tot - ((glob[b] as f32) + 0.5).log2()).clamp(0.5, 12.0);
            glob_cost[b] = (bits * 16.0) as u16;
        }

        // Oblicz również konteksty 16-stanowe (prev >> 4) jako dokładniejszy fallback dla rzadkich wiader 64-ctx
        let mut counts16 = [[0u32; 256]; 16];
        let mut totals16 = [0u32; 16];
        for ctx in 0..64 {
            let c16 = ctx >> 2;
            totals16[c16] += totals[ctx];
            for b in 0..256 {
                counts16[c16][b] += counts[ctx][b];
            }
        }
        let mut cost16 = [[128u16; 256]; 16];
        for c16 in 0..16 {
            let tot = totals16[c16];
            if tot < 32 {
                cost16[c16] = glob_cost;
                continue;
            }
            let log_tot = ((tot as f32) + 16.0).log2();
            for b in 0..256 {
                let c = counts16[c16][b];
                if c > 0 {
                    let bits = (log_tot - ((c as f32) + 0.25).log2()).clamp(0.5, 12.0);
                    cost16[c16][b] = (bits * 16.0) as u16;
                } else {
                    cost16[c16][b] = glob_cost[b].saturating_add(12).min(192);
                }
            }
        }

        // Gdy podblok ma mało literałów (< 6144), flush_sub_block wybierze co najwyżej LIT16/LIT4/LIT0
        let use_ctx64 = glob_tot >= 6144;
        for ctx in 0..64 {
            let tot = totals[ctx];
            if !use_ctx64 || tot < 128 {
                lit[ctx] = cost16[ctx >> 2];
                continue;
            }
            let log_tot = ((tot as f32) + 8.0).log2();
            for b in 0..256 {
                let c = counts[ctx][b];
                if c > 0 {
                    let bits = (log_tot - ((c as f32) + 0.25).log2()).clamp(0.5, 12.0);
                    lit[ctx][b] = (bits * 16.0) as u16;
                } else {
                    lit[ctx][b] = cost16[ctx >> 2][b].saturating_add(12).min(192);
                }
            }
        }
        lit
    }

    fn build_sym_costs<const N: usize>(counts: &[u32; N], default_cost: u16) -> [u16; N] {
        let tot: u32 = counts.iter().sum();
        if tot == 0 {
            return [default_cost; N];
        }
        let log_tot = ((tot as f32) + (N as f32) * 0.25).log2();
        let mut out = [default_cost; N];
        for i in 0..N {
            let c = counts[i];
            let bits = if c > 0 {
                (log_tot - ((c as f32) + 0.25).log2()).clamp(0.5, 13.0)
            } else {
                (log_tot + 2.0).clamp(6.0, 14.0)
            };
            out[i] = (bits * 16.0) as u16;
        }
        out
    }

    fn from_pass1(
        lit_counts: &[[u32; 256]],
        lit_totals: &[u32; 64],
        lit_glob: &[u32; 256],
        lit_glob_tot: u32,
        ll_counts: &[u32; 48],
        ml_counts: &[u32; 48],
        of_counts: &[u32; 58],
        align_counts: &[u32; 4],
    ) -> Self {
        Self {
            lit: Self::build_lit_table(lit_counts, lit_totals, lit_glob, lit_glob_tot),
            ll_code: Self::build_sym_costs(ll_counts, 96),
            ml_code: Self::build_sym_costs(ml_counts, 96),
            of_code: Self::build_sym_costs(of_counts, 96),
            align: Self::build_sym_costs(align_counts, 32),
        }
    }

    #[inline(always)]
    fn ll_price(&self, lit_run: usize) -> u32 {
        if lit_run < 16 {
            return self.ll_code[lit_run] as u32;
        }
        let (c, _, nb) = encode_len(lit_run);
        self.ll_code[c as usize] as u32 + ((nb as u32) << 4)
    }

    #[inline(always)]
    fn ml_price(&self, ml: usize) -> u32 {
        let v = ml - MIN_MATCH_REP;
        if v < 16 {
            return self.ml_code[v] as u32;
        }
        let (c, _, nb) = encode_len(v);
        self.ml_code[c as usize] as u32 + ((nb as u32) << 4)
    }

    #[inline(always)]
    fn of_price(&self, off: usize, rep_idx: u8) -> u32 {
        match rep_idx {
            0 => self.of_code[0] as u32,
            1 => self.of_code[1] as u32,
            2 => self.of_code[2] as u32,
            _ => {
                if off <= 15 {
                    self.of_code[2 + off] as u32
                } else {
                    let (oc, lo, _, nb) = encode_offset(off);
                    self.of_code[oc as usize] as u32
                        + self.align[lo.unwrap() as usize] as u32
                        + ((nb as u32) << 4)
                }
            }
        }
    }
}

/// Wstawia pozycję do drzewa binarnego BT4 (wersja skip — bez zbierania dopasowań).
#[inline(always)]
fn bt4_skip_l4(
    win: &[u8],
    ip: usize,
    head4: &mut [u32],
    son: &mut [u32],
    table7: &mut [u32],
    table3: &mut [u32],
) {
    if ip == 0 {
        return;
    }
    let val64 = read_u64_le(win, ip);
    let val32 = val64 as u32;

    let (h4, _) = hash4_and_tag::<HEAD4_L4_LOG>(val32);
    let mut cur = head4[h4] as usize;
    head4[h4] = ip as u32;

    let mut ptr1 = (ip & BT_L4_MASK) * 2;
    let mut ptr0 = ptr1 + 1;
    let mut len0 = 0usize;
    let mut len1 = 0usize;
    let mut depth = 16usize;
    let bt_limit = (ip + 256).min(win.len());

    loop {
        if depth == 0 || cur == 0 || cur >= ip || (ip - cur) >= BT_L4_SIZE {
            son[ptr0] = 0;
            son[ptr1] = 0;
            break;
        }
        depth -= 1;
        let mut len = len0.min(len1);
        len += match_len_fast(win, cur + len, ip + len, bt_limit);
        let c_base = (cur & BT_L4_MASK) * 2;
        if ip + len == bt_limit {
            son[ptr1] = son[c_base];
            son[ptr0] = son[c_base + 1];
            break;
        }
        if win[cur + len] < win[ip + len] {
            son[ptr1] = cur as u32;
            ptr1 = c_base + 1;
            let next = son[ptr1] as usize;
            if next >= cur {
                son[ptr0] = 0;
                son[ptr1] = 0;
                break;
            }
            cur = next;
            len1 = len;
        } else {
            son[ptr0] = cur as u32;
            ptr0 = c_base;
            let next = son[ptr0] as usize;
            if next >= cur {
                son[ptr0] = 0;
                son[ptr1] = 0;
                break;
            }
            cur = next;
            len0 = len;
        }
    }

    let (h7, tag7) = hash7_and_tag::<HASH7_L4_LOG>(val64);
    let base7 = h7 * HASH7_L4_SLOTS;
    table7[base7 + 3] = table7[base7 + 2];
    table7[base7 + 2] = table7[base7 + 1];
    table7[base7 + 1] = table7[base7];
    table7[base7] = (tag7 << 24) | (ip as u32);

    let b3 = hash3_deep(val32) * HASH3_DEEP_SLOTS;
    table3[b3 + 1] = table3[b3];
    table3[b3] = ip as u32;
}

/// Zbiera statyczne dopasowania Pareto przez drzewo binarne BT4 (4 MiB, O(log N)) + 4-way Hash7 (16 MiB)!
#[allow(clippy::too_many_arguments)]
fn collect_subblock_matches(
    win: &[u8],
    sub_start: usize,
    match_limit: usize,
    search_limit: usize,
    head4: &mut [u32],
    son: &mut [u32],
    table7: &mut [u32],
    table3: &mut [u32],
    match_offs: &mut Vec<u32>,
    matches: &mut Vec<(u32, u32)>,
) {
    let n_dp = match_limit - sub_start;
    match_offs.clear();
    match_offs.resize(n_dp + 1, 0);
    matches.clear();

    let mut skip_until = 0usize;
    let mask56 = 0x00FF_FFFF_FFFF_FFFFu64;

    for rel_p in 0..n_dp {
        match_offs[rel_p] = matches.len() as u32;
        if rel_p < skip_until {
            continue;
        }
        let ip = sub_start + rel_p;
        if ip > search_limit {
            continue;
        }

        let start_idx = matches.len();
        let mut best_ml = 0usize;
        let mut best_off = 0u32;

        // 0. Szybki test RLE (offset = 1)
        if ip >= 1
            && win[ip - 1] == win[ip]
            && win[ip - 1] == win[ip + 1]
            && win[ip - 1] == win[ip + 2]
        {
            let ml = MIN_MATCH_REP + match_len_fast(win, ip + 2, ip + 3, match_limit);
            matches.push((ml as u32, 1));
            best_ml = ml;
            best_off = 1;
        }

        let val64 = read_u64_le(win, ip);
        let val32 = val64 as u32;

        // 1. Hash3 (2-way, bliskie dopasowania < 4096 B)
        let b3 = hash3_deep(val32) * HASH3_DEEP_SLOTS;
        let mut best3_ml = 2usize;
        for s in 0..HASH3_DEEP_SLOTS {
            let c = table3[b3 + s] as usize;
            if c == 0 || c >= ip {
                continue;
            }
            let off = ip - c;
            if off < 4096 && (read_u32_le(win, c) & 0x00FF_FFFF) == (val32 & 0x00FF_FFFF) {
                let ml = 3 + match_len_fast(win, c + 3, ip + 3, match_limit);
                if ml > best3_ml {
                    best3_ml = ml;
                    matches.push((ml as u32, off as u32));
                    if ml > best_ml {
                        best_ml = ml;
                        best_off = off as u32;
                    }
                }
            }
        }

        // 2. Drzewo Binarne BT4 (4 MiB okno, 64 kroki -> O(log N), odporne na kolizje 4-bajtowe!)
        let (h4, _) = hash4_and_tag::<HEAD4_L4_LOG>(val32);
        if ip > 0 {
            let mut cur = head4[h4] as usize;
            head4[h4] = ip as u32;

            let mut ptr1 = (ip & BT_L4_MASK) * 2;
            let mut ptr0 = ptr1 + 1;
            let mut len0 = 0usize;
            let mut len1 = 0usize;
            let mut bt_best_ml = 3usize;
            let mut depth = if best_ml >= 256 { 8usize } else { 128usize };
            let bt_limit = (ip + 256).min(win.len());
            let max_ml = match_limit - ip;

            loop {
                if depth == 0 || cur == 0 || cur >= ip || (ip - cur) >= BT_L4_SIZE {
                    son[ptr0] = 0;
                    son[ptr1] = 0;
                    break;
                }
                depth -= 1;
                let mut len = len0.min(len1);
                len += match_len_fast(win, cur + len, ip + len, bt_limit);

                let c_base = (cur & BT_L4_MASK) * 2;
                if ip + len == bt_limit {
                    let full_len = if len == 256 && ip + 256 < match_limit {
                        256 + match_len_fast(win, cur + 256, ip + 256, match_limit)
                    } else {
                        len.min(max_ml)
                    };
                    if full_len > bt_best_ml {
                        let off = (ip - cur) as u32;
                        if best_ml < 256 {
                            matches.push((full_len as u32, off));
                        }
                        if full_len > best_ml {
                            best_ml = full_len;
                            best_off = off;
                        }
                    }
                    son[ptr1] = son[c_base];
                    son[ptr0] = son[c_base + 1];
                    break;
                }

                let emit_len = len.min(max_ml);
                if emit_len > bt_best_ml {
                    bt_best_ml = emit_len;
                    let off = (ip - cur) as u32;
                    if best_ml < 256 {
                        matches.push((emit_len as u32, off));
                    }
                    if emit_len > best_ml {
                        best_ml = emit_len;
                        best_off = off;
                    }
                }

                if win[cur + len] < win[ip + len] {
                    son[ptr1] = cur as u32;
                    ptr1 = c_base + 1;
                    let next = son[ptr1] as usize;
                    if next >= cur {
                        son[ptr0] = 0;
                        son[ptr1] = 0;
                        break;
                    }
                    cur = next;
                    len1 = len;
                } else {
                    son[ptr0] = cur as u32;
                    ptr0 = c_base;
                    let next = son[ptr0] as usize;
                    if next >= cur {
                        son[ptr0] = 0;
                        son[ptr1] = 0;
                        break;
                    }
                    cur = next;
                    len0 = len;
                }
            }
        }

        // 3. 4-way Hash7 (daleki zasięg pełne 16 MiB — łapie dopasowania > 4 MiB poza BT4!)
        let (h7, tag7) = hash7_and_tag::<HASH7_L4_LOG>(val64);
        let base7 = h7 * HASH7_L4_SLOTS;
        if best_ml < 256 {
            let v56 = val64 & mask56;
            let mut h7_best_ml = 6usize;
            for s in 0..HASH7_L4_SLOTS {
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
                if ml > h7_best_ml {
                    h7_best_ml = ml;
                    let off = (ip - cand) as u32;
                    matches.push((ml as u32, off));
                    if ml > best_ml {
                        best_ml = ml;
                        best_off = off;
                    }
                    if ml >= 256 {
                        break;
                    }
                }
            }
        }

        // Aktualizuj Hash7 i Hash3
        if ip > 0 {
            table7[base7 + 3] = table7[base7 + 2];
            table7[base7 + 2] = table7[base7 + 1];
            table7[base7 + 1] = table7[base7];
            table7[base7] = (tag7 << 24) | (ip as u32);
            table3[b3 + 1] = table3[b3];
            table3[b3] = ip as u32;
        }

        // Strażnik O(N) dla gigantycznych dopasowań (>= 256 B)
        if best_ml >= 256 {
            matches.truncate(start_idx);
            matches.push((best_ml as u32, best_off));
            let g_end = ip + best_ml;
            let ins_end = g_end.min(search_limit + 1);
            for p in (ip + 1)..(ip + 9).min(ins_end) {
                bt4_skip_l4(win, p, head4, son, table7, table3);
            }
            if ins_end > ip + 16 {
                for p in (ins_end - 8)..ins_end {
                    bt4_skip_l4(win, p, head4, son, table7, table3);
                }
            }
            skip_until = rel_p + best_ml;
        }
    }

    match_offs[n_dp] = matches.len() as u32;
}

/// Uruchamia jeden pełnopodblokowy przebieg DP na wcześniej zebranych dopasowaniach
/// z teleskopowym (przyrostowym) rozliczaniem kosztu `ll_price` — zero zniekształcenia na korzyść literałów!
#[allow(clippy::too_many_arguments)]
fn run_dp_pass(
    win: &[u8],
    sub_start: usize,
    n_dp: usize,
    initial_rep: [usize; 3],
    prices: &OptPrices,
    match_offs: &[u32],
    matches: &[(u32, u32)],
    dp: &mut [OptNode],
    path: &mut Vec<(u32, u32, u8)>,
) {
    dp[0] = OptNode {
        price: 0,
        prev_pos: 0,
        ml: 0,
        offset: 0,
        rep: [
            initial_rep[0] as u32,
            initial_rep[1] as u32,
            initial_rep[2] as u32,
        ],
        lit_run: 0,
        rep_idx: 3,
    };
    for node in &mut dp[1..=n_dp] {
        node.price = u32::MAX;
    }

    let match_limit = sub_start + n_dp;
    let ll0_price = prices.ll_price(0);

    for pos in 0..n_dp {
        let cur = dp[pos];
        if cur.price == u32::MAX {
            continue;
        }
        let abs_ip = sub_start + pos;
        let rem = n_dp - pos;

        // Przejście 1: Literał + przyrostowa zmiana kosztu ll_code (teleskopowa suma -> 0 ukrytego rabatu!)
        let prev_b = if abs_ip > sub_start {
            win[abs_ip - 1]
        } else {
            0u8
        };
        let lit_p = prices.lit[(prev_b >> 2) as usize][win[abs_ip] as usize] as i64;
        let next_run = cur.lit_run + 1;
        let ll_delta: i64 = if cur.lit_run == 0 {
            prices.ll_price(1) as i64
        } else {
            (prices.ll_price(next_run as usize) as i64)
                - (prices.ll_price(cur.lit_run as usize) as i64)
        };
        let lp = (cur.price as i64 + lit_p + ll_delta).max(0) as u32;
        if lp < dp[pos + 1].price {
            dp[pos + 1] = OptNode {
                price: lp,
                prev_pos: pos as u32,
                ml: 0,
                offset: 0,
                rep: cur.rep,
                lit_run: next_run,
                rep_idx: 3,
            };
        }

        if rem < MIN_MATCH_REP {
            continue;
        }

        let m_start = match_offs[pos] as usize;
        let m_end = match_offs[pos + 1] as usize;
        let static_slice = &matches[m_start..m_end];
        // Jeśli cur.lit_run > 0, pełny ll_price(cur.lit_run) został już zapłacony przyrostowo!
        let ll_p = if cur.lit_run == 0 { ll0_price } else { 0 };

        macro_rules! relax_match {
            ($m_len:expr, $m_off:expr, $m_ri:expr) => {{
                let ml_full: usize = $m_len;
                let off_u32: u32 = $m_off;
                let ri: u8 = $m_ri;
                let seq_base = cur.price + ll_p + prices.of_price(off_u32 as usize, ri);
                let nrep = next_rep_u32(cur.rep, off_u32, ri);

                let cap = ml_full.min(48);
                for l in MIN_MATCH_REP..=cap {
                    let mp = seq_base + prices.ml_price(l);
                    let dst_node = &mut dp[pos + l];
                    if mp < dst_node.price {
                        *dst_node = OptNode {
                            price: mp,
                            prev_pos: pos as u32,
                            ml: l as u32,
                            offset: off_u32,
                            rep: nrep,
                            lit_run: 0,
                            rep_idx: ri,
                        };
                    }
                }
                if ml_full > 48 {
                    let extra_lens: [usize; 3] = if ml_full <= 256 {
                        [ml_full - 2, ml_full - 1, ml_full]
                    } else {
                        [ml_full, ml_full, ml_full]
                    };
                    let cnt_e = if ml_full <= 256 { 3 } else { 1 };
                    for &l in &extra_lens[..cnt_e] {
                        let mp = seq_base + prices.ml_price(l);
                        let dst_node = &mut dp[pos + l];
                        if mp < dst_node.price {
                            *dst_node = OptNode {
                                price: mp,
                                prev_pos: pos as u32,
                                ml: l as u32,
                                offset: off_u32,
                                rep: nrep,
                                lit_run: 0,
                                rep_idx: ri,
                            };
                        }
                    }
                }
            }};
        }

        // Przejście 2a: dynamiczne repeat offsets (jeśli nie ma ich już w static_slice)
        let rep_lim = if static_slice.is_empty() {
            (abs_ip + 64).min(match_limit)
        } else {
            match_limit
        };
        for k in 0..3 {
            let r = cur.rep[k] as usize;
            if r <= abs_ip {
                let r_u32 = r as u32;
                if static_slice.iter().any(|&(_, o)| o == r_u32) {
                    continue;
                }
                let cand = abs_ip - r;
                if win[cand] == win[abs_ip]
                    && win[cand + 1] == win[abs_ip + 1]
                    && win[cand + 2] == win[abs_ip + 2]
                {
                    let ml = MIN_MATCH_REP + match_len_fast(win, cand + 3, abs_ip + 3, rep_lim);
                    relax_match!(ml, r_u32, k as u8);
                }
            }
        }

        // Przejście 2b: statyczne dopasowania Pareto
        for &(m_len_u32, m_off_u32) in static_slice {
            let m_len = (m_len_u32 as usize).min(rem);
            if m_len < MIN_MATCH_REP {
                continue;
            }
            let m_ri = rep_idx_of(m_off_u32, cur.rep);
            relax_match!(m_len, m_off_u32, m_ri);
        }
    }

    // Backtracking: odtwórz optymalną ścieżkę od n_dp do 0
    path.clear();
    let mut p = n_dp;
    while p > 0 {
        let node = dp[p];
        path.push((node.ml, node.offset, node.rep_idx));
        p = node.prev_pos as usize;
    }
    path.reverse();
}

fn compress_l4_optimal(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }

    let mut head4 = vec![0u32; HEAD4_L4_SIZE];
    let mut son = vec![0u32; BT_L4_SIZE * 2];
    let mut table7 = vec![0u32; HASH7_L4_SIZE];
    let mut table3 = vec![0u32; HASH3_DEEP_SIZE];

    let mut out = Vec::with_capacity(src.len() / 2 + 1024);
    let mut sb = SubBuffers::new(SUB_BLOCK_DEEP, true);

    let mut match_offs: Vec<u32> = Vec::with_capacity(SUB_BLOCK_DEEP + 1);
    let mut matches: Vec<(u32, u32)> = Vec::with_capacity(SUB_BLOCK_DEEP * 3);
    let mut dp = vec![
        OptNode {
            price: u32::MAX,
            prev_pos: 0,
            ml: 0,
            offset: 0,
            rep: [1, 4, 8],
            lit_run: 0,
            rep_idx: 3,
        };
        SUB_BLOCK_DEEP + 1
    ];
    let mut path: Vec<(u32, u32, u8)> = Vec::with_capacity(SUB_BLOCK_DEEP / 2);

    let mut lit_counts = vec![[0u32; 256]; 64];
    let mut lit_totals = [0u32; 64];
    let mut lit_glob = [0u32; 256];

    for (win_idx, win) in src.chunks(WINDOW_MAX).enumerate() {
        if win_idx > 0 {
            head4.fill(0);
            son.fill(0);
            table7.fill(0);
            table3.fill(0);
        }
        let mut rep = [1usize, 4, 8];
        let mut first_in_win = win_idx > 0;

        let mut sub_start = 0usize;
        while sub_start < win.len() {
            let sub_end = (sub_start + SUB_BLOCK_DEEP).min(win.len());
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
            sb.clear_for_sub();

            let match_limit = sub_end - LAST_LITERALS;
            let search_limit = sub_end - 12;
            let n_dp = match_limit - sub_start;

            // 1. Jednorazowe zebranie dopasowań Pareto przez drzewo binarne BT4 + Hash7 + Hash3
            collect_subblock_matches(
                win,
                sub_start,
                match_limit,
                search_limit,
                &mut head4,
                &mut son,
                &mut table7,
                &mut table3,
                &mut match_offs,
                &mut matches,
            );

            // 2. Iteracyjny 3-przebiegowy DP (Przebieg 1 -> Przebieg 2 -> Przebieg 3 z dokładną entropią!)
            let mut cur_prices = OptPrices::initial(&win[sub_start..sub_end]);
            for pass in 0..3 {
                run_dp_pass(
                    win,
                    sub_start,
                    n_dp,
                    rep,
                    &cur_prices,
                    &match_offs,
                    &matches,
                    &mut dp,
                    &mut path,
                );
                if pass == 2 {
                    break;
                }

                for row in &mut lit_counts {
                    row.fill(0);
                }
                lit_totals.fill(0);
                lit_glob.fill(0);
                let mut lit_glob_tot = 0u32;
                let mut ll_counts = [0u32; 48];
                let mut ml_counts = [0u32; 48];
                let mut of_counts = [0u32; 58];
                let mut align_counts = [0u32; 4];

                let mut ip = sub_start;
                let mut anchor = sub_start;
                for &(ml, off, ri) in &path {
                    if ml == 0 {
                        ip += 1;
                    } else {
                        if anchor < ip {
                            let mut prev_b = if anchor > sub_start {
                                win[anchor - 1]
                            } else {
                                0u8
                            };
                            for &b in &win[anchor..ip] {
                                let ctx = (prev_b >> 2) as usize;
                                lit_counts[ctx][b as usize] += 1;
                                lit_totals[ctx] += 1;
                                lit_glob[b as usize] += 1;
                                lit_glob_tot += 1;
                                prev_b = b;
                            }
                        }
                        let (ll_c, _, _) = encode_len(ip - anchor);
                        ll_counts[ll_c as usize] += 1;
                        let (ml_c, _, _) = encode_len(ml as usize - MIN_MATCH_REP);
                        ml_counts[ml_c as usize] += 1;
                        match ri {
                            0 => of_counts[0] += 1,
                            1 => of_counts[1] += 1,
                            2 => of_counts[2] += 1,
                            _ => {
                                let (oc, lo_opt, _, _) = encode_offset(off as usize);
                                of_counts[oc as usize] += 1;
                                if let Some(lo) = lo_opt {
                                    align_counts[lo as usize] += 1;
                                }
                            }
                        }
                        ip += ml as usize;
                        anchor = ip;
                    }
                }
                if anchor < sub_end {
                    let mut prev_b = if anchor > sub_start {
                        win[anchor - 1]
                    } else {
                        0u8
                    };
                    for &b in &win[anchor..sub_end] {
                        let ctx = (prev_b >> 2) as usize;
                        lit_counts[ctx][b as usize] += 1;
                        lit_totals[ctx] += 1;
                        lit_glob[b as usize] += 1;
                        lit_glob_tot += 1;
                        prev_b = b;
                    }
                }

                cur_prices = OptPrices::from_pass1(
                    &lit_counts,
                    &lit_totals,
                    &lit_glob,
                    lit_glob_tot,
                    &ll_counts,
                    &ml_counts,
                    &of_counts,
                    &align_counts,
                );
            }

            // 3. Emisja końcowych sekwencji z przebiegu 3
            let mut emit_ip = sub_start;
            let mut emit_anchor = sub_start;
            for &(ml, off, ri) in &path {
                if ml == 0 {
                    emit_ip += 1;
                } else {
                    emit_seq::<true>(
                        win,
                        sub_start,
                        emit_anchor,
                        emit_ip,
                        Match {
                            ml: ml as usize,
                            offset: off as usize,
                            rep_idx: ri,
                            score: 0,
                        },
                        &mut rep,
                        &mut sb,
                    );
                    emit_ip += ml as usize;
                    emit_anchor = emit_ip;
                }
            }

            debug_assert_eq!(emit_ip, match_limit);
            debug_assert_eq!(
                rep,
                [
                    dp[n_dp].rep[0] as usize,
                    dp[n_dp].rep[1] as usize,
                    dp[n_dp].rep[2] as usize
                ]
            );

            flush_sub_block::<true>(
                win,
                sub_start,
                sub_end,
                emit_anchor,
                reset_flag,
                saved_rep,
                &mut rep,
                &mut sb,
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
        bail!("Ucięty strumień BlitzV3");
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

#[inline(always)]
fn read_u16_slice(cur: &mut &[u8]) -> Result<u16> {
    if cur.len() < 2 {
        bail!("Ucięty strumień BlitzV3 (u16)");
    }
    let v = u16::from_le_bytes(cur[0..2].try_into().unwrap());
    *cur = &cur[2..];
    Ok(v)
}

#[inline(always)]
fn read_u32_slice(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        bail!("Ucięty strumień BlitzV3 (u32)");
    }
    let v = u32::from_le_bytes(cur[0..4].try_into().unwrap());
    *cur = &cur[4..];
    Ok(v)
}

#[inline(always)]
fn read_u64_slice(cur: &mut &[u8]) -> Result<u64> {
    if cur.len() < 8 {
        bail!("Ucięty strumień BlitzV3 (u64)");
    }
    let v = u64::from_le_bytes(cur[0..8].try_into().unwrap());
    *cur = &cur[8..];
    Ok(v)
}

enum LitSource {
    Flat {
        data: Vec<u8>,
        pos: usize,
    },
    Ctx {
        shift: u8,
        _buckets: Box<[Vec<u8>; 64]>,
        ptrs: [*const u8; 64],
        ends: [*const u8; 64],
    },
}

impl LitSource {
    #[inline(always)]
    unsafe fn write_lits(
        &mut self,
        count: usize,
        dst: *mut u8,
        out_pos: &mut usize,
        sub_start_out: usize,
        sub_target_end: usize,
    ) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        if count > sub_target_end - *out_pos {
            bail!("BlitzV3: przekroczenie bufora wyjściowego literałów");
        }
        match self {
            LitSource::Flat { data, pos } => {
                if count > data.len() - *pos {
                    bail!("BlitzV3: przekroczenie literałów LIT0");
                }
                std::ptr::copy_nonoverlapping(data.as_ptr().add(*pos), dst.add(*out_pos), count);
                *pos += count;
                *out_pos += count;
            }
            LitSource::Ctx {
                shift,
                ptrs,
                ends,
                ..
            } => {
                let sh = *shift;
                let mut prev = if *out_pos > sub_start_out {
                    *dst.add(*out_pos - 1)
                } else {
                    0u8
                };
                let mut op = *out_pos;
                for _ in 0..count {
                    let ctx = (prev >> sh) as usize;
                    let p = *ptrs.get_unchecked(ctx);
                    if p >= *ends.get_unchecked(ctx) {
                        bail!("BlitzV3: przekroczenie wiadra literałów ctx={}", ctx);
                    }
                    let b = *p;
                    *ptrs.get_unchecked_mut(ctx) = p.add(1);
                    *dst.add(op) = b;
                    op += 1;
                    prev = b;
                }
                *out_pos = op;
            }
        }
        Ok(())
    }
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
            bail!("BlitzV3: nieprawidłowy rozmiar podbloku");
        }

        if mode == SUB_RAW {
            if cur.len() < sub_len {
                bail!("BlitzV3: ucięty podblok RAW");
            }
            unsafe {
                std::ptr::copy_nonoverlapping(cur.as_ptr(), dst.add(out_pos), sub_len);
            }
            out_pos += sub_len;
            cur = &cur[sub_len..];
            continue;
        }

        let seq_count = read_u32_slice(&mut cur)? as usize;
        let trailing_len = read_u32_slice(&mut cur)? as usize;
        if seq_count > sub_len / MIN_MATCH_REP || trailing_len > sub_len {
            bail!("BlitzV3: nieprawidłowe metadane podbloku (ochrona OOM)");
        }

        let mut lit_src = match mode {
            SUB_COMP_LIT0 => {
                let total_lits = read_u32_slice(&mut cur)? as usize;
                if total_lits > sub_len {
                    bail!("BlitzV3: total_lits przekracza rozmiar podbloku (ochrona OOM)");
                }
                let data = rans8::decode_stream(&mut cur, total_lits)?;
                LitSource::Flat { data, pos: 0 }
            }
            SUB_COMP_LIT4 => {
                let mask = read_u8_slice(&mut cur)?;
                let mut buckets: Box<[Vec<u8>; 64]> = Box::new(std::array::from_fn(|_| Vec::new()));
                let mut lit_sum = 0usize;
                for c in 0..4 {
                    if (mask & (1u8 << c)) != 0 {
                        let len = read_u32_slice(&mut cur)? as usize;
                        lit_sum = lit_sum.checked_add(len).ok_or_else(|| {
                            anyhow::anyhow!("BlitzV3: przepełnienie rozmiaru LIT4")
                        })?;
                        if lit_sum > sub_len {
                            bail!("BlitzV3: suma LIT4 przekracza rozmiar podbloku (ochrona OOM)");
                        }
                        buckets[c] = rans8::decode_stream(&mut cur, len)?;
                    }
                }
                let mut ptrs = [std::ptr::null::<u8>(); 64];
                let mut ends = [std::ptr::null::<u8>(); 64];
                for c in 0..4 {
                    ptrs[c] = buckets[c].as_ptr();
                    ends[c] = unsafe { buckets[c].as_ptr().add(buckets[c].len()) };
                }
                LitSource::Ctx {
                    shift: 6,
                    _buckets: buckets,
                    ptrs,
                    ends,
                }
            }
            SUB_COMP_LIT16 => {
                let mask = read_u16_slice(&mut cur)?;
                let mut buckets: Box<[Vec<u8>; 64]> = Box::new(std::array::from_fn(|_| Vec::new()));
                let mut lit_sum = 0usize;
                for c in 0..16 {
                    if (mask & (1u16 << c)) != 0 {
                        let len = read_u32_slice(&mut cur)? as usize;
                        lit_sum = lit_sum.checked_add(len).ok_or_else(|| {
                            anyhow::anyhow!("BlitzV3: przepełnienie rozmiaru LIT16")
                        })?;
                        if lit_sum > sub_len {
                            bail!("BlitzV3: suma LIT16 przekracza rozmiar podbloku (ochrona OOM)");
                        }
                        buckets[c] = rans8::decode_stream(&mut cur, len)?;
                    }
                }
                let mut ptrs = [std::ptr::null::<u8>(); 64];
                let mut ends = [std::ptr::null::<u8>(); 64];
                for c in 0..16 {
                    ptrs[c] = buckets[c].as_ptr();
                    ends[c] = unsafe { buckets[c].as_ptr().add(buckets[c].len()) };
                }
                LitSource::Ctx {
                    shift: 4,
                    _buckets: buckets,
                    ptrs,
                    ends,
                }
            }
            SUB_COMP_LIT64 => {
                let mask = read_u64_slice(&mut cur)?;
                let mut buckets: Box<[Vec<u8>; 64]> = Box::new(std::array::from_fn(|_| Vec::new()));
                let mut lit_sum = 0usize;
                for c in 0..64 {
                    if (mask & (1u64 << c)) != 0 {
                        let len = read_u32_slice(&mut cur)? as usize;
                        lit_sum = lit_sum.checked_add(len).ok_or_else(|| {
                            anyhow::anyhow!("BlitzV3: przepełnienie rozmiaru LIT64")
                        })?;
                        if lit_sum > sub_len {
                            bail!("BlitzV3: suma LIT64 przekracza rozmiar podbloku (ochrona OOM)");
                        }
                        buckets[c] = rans8::decode_stream(&mut cur, len)?;
                    }
                }
                let mut ptrs = [std::ptr::null::<u8>(); 64];
                let mut ends = [std::ptr::null::<u8>(); 64];
                for c in 0..64 {
                    ptrs[c] = buckets[c].as_ptr();
                    ends[c] = unsafe { buckets[c].as_ptr().add(buckets[c].len()) };
                }
                LitSource::Ctx {
                    shift: 2,
                    _buckets: buckets,
                    ptrs,
                    ends,
                }
            }
            _ => bail!("BlitzV3: nieznany tryb podbloku {}", mode),
        };

        let ll_codes = rans8::decode_stream(&mut cur, seq_count)?;
        let ml_codes = rans8::decode_stream(&mut cur, seq_count)?;
        let of_codes = rans8::decode_stream(&mut cur, seq_count)?;

        let align_count = read_u32_slice(&mut cur)? as usize;
        if align_count > seq_count {
            bail!("BlitzV3: align_count przekracza seq_count (ochrona OOM)");
        }
        let align_codes = rans8::decode_stream(&mut cur, align_count)?;

        let extra_len = read_u32_slice(&mut cur)? as usize;
        if cur.len() < extra_len {
            bail!("BlitzV3: ucięty strumień extra_bits");
        }
        let extra_bytes = &cur[..extra_len];
        cur = &cur[extra_len..];

        let mut br = BitReader::new(extra_bytes);
        let mut align_pos = 0usize;
        let sub_start_out = out_pos;
        let sub_target_end = out_pos + sub_len;

        for i in 0..seq_count {
            let llc = ll_codes[i] as usize;
            if llc >= 48 {
                bail!("BlitzV3: nieprawidłowy kod lit_len {}", llc);
            }
            let lit_len = LEN_BASE[llc] + br.read(LEN_BITS[llc])? as usize;
            unsafe {
                lit_src.write_lits(lit_len, dst, &mut out_pos, sub_start_out, sub_target_end)?;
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
                3..=17 => {
                    let off = (oc - 2) as usize;
                    rep = [off, rep[0], rep[1]];
                    off
                }
                18..=57 => {
                    if align_pos >= align_codes.len() {
                        bail!("BlitzV3: brakujący kod align");
                    }
                    let lo = (align_codes[align_pos] & 3) as usize;
                    align_pos += 1;
                    let idx = (oc - 18) as usize;
                    let hi = OFF_HI_BASE[idx] + br.read(OFF_HI_BITS[idx])? as usize;
                    let off = (hi << 2) | lo;
                    rep = [off, rep[0], rep[1]];
                    off
                }
                _ => bail!("BlitzV3: nieprawidłowy kod offsetu {}", oc),
            };

            let mlc = ml_codes[i] as usize;
            if mlc >= 48 {
                bail!("BlitzV3: nieprawidłowy kod match_len {}", mlc);
            }
            let match_len = MIN_MATCH_REP + LEN_BASE[mlc] + br.read(LEN_BITS[mlc])? as usize;

            if offset == 0 || offset > out_pos || match_len > sub_target_end - out_pos {
                bail!("BlitzV3: nieprawidłowy match (off={}, ml={})", offset, match_len);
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

        if trailing_len != sub_target_end - out_pos {
            bail!("BlitzV3: błąd długości końcowych literałów");
        }
        unsafe {
            lit_src.write_lits(trailing_len, dst, &mut out_pos, sub_start_out, sub_target_end)?;
        }
    }

    if out_pos != expected_size {
        bail!(
            "BlitzV3: błąd rozmiaru końcowego ({} != {})",
            out_pos,
            expected_size
        );
    }
    if !cur.is_empty() {
        bail!("BlitzV3: nieoczekiwane nadmiarowe dane w strumieniu");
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
    fn roundtrip_v3_all_levels_and_dp_optimal() {
        let mut mixed = Vec::new();
        mixed.extend_from_slice(
            &b"<item id=\"4096\"><title>BlitzV3 DP Optimal Parser + AVX2 rANS8!</title></item>\n"
                .repeat(4000),
        );
        mixed.extend((0..160_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8));
        mixed.extend_from_slice(&vec![0x55; 140_000]);
        // Wzorzec > 256 B z różnicą na bajcie 260 (test niezmiennika BT4 len0/len1 <= 256!)
        for k in 0u8..40 {
            let mut pat = vec![0x42u8; 320];
            pat[260] = k.wrapping_mul(17);
            pat[261] = k ^ 0xA5;
            mixed.extend_from_slice(&pat);
        }

        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![7],
            b"krotki test DP Optimal".to_vec(),
            vec![b'Q'; 300_000],
            mixed,
        ];

        for level in [2u8, 3u8, 4u8] {
            for data in &cases {
                let comp = compress(data, level);
                let dec = decompress(&comp, data.len()).expect("dekompresja BlitzV3");
                assert_eq!(data, &dec, "Błąd V3 dla level={} len={}", level, data.len());
            }
        }
    }

    #[test]
    fn rejects_oom_bomb_subblock_counts() {
        // 1. LIT0 z total_lits = u32::MAX i MODE_RLE
        let mut c1 = Vec::new();
        c1.push(SUB_COMP_LIT0);
        c1.extend_from_slice(&64u32.to_le_bytes()); // sub_len
        c1.extend_from_slice(&0u32.to_le_bytes()); // seq_count
        c1.extend_from_slice(&64u32.to_le_bytes()); // trailing_len
        c1.extend_from_slice(&u32::MAX.to_le_bytes()); // total_lits OOM bomb
        c1.extend_from_slice(&[1, 0]); // MODE_RLE = 0
        assert!(decompress(&c1, 64).is_err());

        // 2. seq_count = u32::MAX przy sub_len = 64
        let mut c2 = Vec::new();
        c2.push(SUB_COMP_LIT0);
        c2.extend_from_slice(&64u32.to_le_bytes());
        c2.extend_from_slice(&u32::MAX.to_le_bytes());
        c2.extend_from_slice(&0u32.to_le_bytes());
        c2.extend_from_slice(&0u32.to_le_bytes());
        assert!(decompress(&c2, 64).is_err());

        // 3. LIT16 z sumą wiader przekraczającą sub_len
        let mut c3 = Vec::new();
        c3.push(SUB_COMP_LIT16);
        c3.extend_from_slice(&64u32.to_le_bytes());
        c3.extend_from_slice(&0u32.to_le_bytes());
        c3.extend_from_slice(&64u32.to_le_bytes());
        c3.extend_from_slice(&0x0003u16.to_le_bytes()); // 2 wiadra
        c3.extend_from_slice(&40u32.to_le_bytes());
        c3.extend_from_slice(&[1, 0x41]); // MODE_RLE = 'A'
        c3.extend_from_slice(&40u32.to_le_bytes()); // suma = 80 > 64!
        c3.extend_from_slice(&[1, 0x42]);
        assert!(decompress(&c3, 64).is_err());

        // 4. LIT64 z sumą wiader przekraczającą sub_len
        let mut c4 = Vec::new();
        c4.push(SUB_COMP_LIT64);
        c4.extend_from_slice(&64u32.to_le_bytes());
        c4.extend_from_slice(&0u32.to_le_bytes());
        c4.extend_from_slice(&64u32.to_le_bytes());
        c4.extend_from_slice(&0x0000_0000_0000_0003u64.to_le_bytes());
        c4.extend_from_slice(&40u32.to_le_bytes());
        c4.extend_from_slice(&[1, 0x41]);
        c4.extend_from_slice(&40u32.to_le_bytes());
        c4.extend_from_slice(&[1, 0x42]);
        assert!(decompress(&c4, 64).is_err());

        // 5. sub_len = 0
        let zero_sub = [SUB_RAW, 0, 0, 0, 0];
        assert!(decompress(&zero_sub, 16).is_err());
    }

    #[test]
    fn l4_bt4_preserves_invariant_across_subblock_boundaries() {
        // Celowo przekracza granicę SUB_BLOCK_DEEP (256 KiB) z prefiksami dopasowanymi na 44 B
        // i rozbieżnymi na bajcie 44 (w środku ogona podbloku 0) oraz długimi dopasowaniami > 256 B.
        let mut data = Vec::with_capacity(SUB_BLOCK_DEEP * 2 + 4096);
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..(SUB_BLOCK_DEEP - 128) {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            data.push((s >> 33) as u8);
        }
        // Wstaw prefiks 44x 'X' + różne ogony wcześniej i tuż przed granicą 256 KiB
        let prefix = [b'X'; 44];
        data[1000..1044].copy_from_slice(&prefix);
        data[1044..1060].copy_from_slice(b"AAAAAAAAAAAAAAAA");
        data[2000..2044].copy_from_slice(&prefix);
        data[2044..2060].copy_from_slice(b"AAAAAZZZZZZZZZZZ");
        data[3000..3044].copy_from_slice(&prefix);
        data[3044..3060].copy_from_slice(b"BBBBBBZZZZZZZZZZ");
        // Tuż przed match_limit podbloku 0 (sub_end - 52):
        let edge = SUB_BLOCK_DEEP - 52;
        data.resize(edge, 0x77);
        data.extend_from_slice(&prefix);
        data.extend_from_slice(b"BBBBBZZZZZZZZZZZ");
        // W podbloku 1 kolejne warianty z tym samym prefiksem:
        data.extend_from_slice(&prefix);
        data.extend_from_slice(b"BBBBBYZZZZZZZZZZ");
        data.extend_from_slice(&prefix);
        data.extend_from_slice(b"BBBBBBZZZZZZZZZZ");
        // I długie 300-bajtowe bloki różniące się na bajcie 260 i 270
        let mut long_a = vec![b'Q'; 300];
        let mut long_b = vec![b'Q'; 300];
        let mut long_c = vec![b'Q'; 300];
        long_a[260] = b'A';
        long_b[260] = b'B';
        long_c[260] = b'B';
        long_c[270] = b'C';
        for _ in 0..8 {
            data.extend_from_slice(&long_a);
            data.extend_from_slice(&long_b);
            data.extend_from_slice(&long_c);
        }

        let comp = compress(&data, 4);
        let dec = decompress(&comp, data.len()).expect("L4 BT4 cross-subblock decompress");
        assert_eq!(data, dec);
    }
}