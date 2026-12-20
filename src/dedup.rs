pub const MIN_CHUNK: usize = 8 * 1024;   // 8 KiB
pub const NORM_CHUNK: usize = 32 * 1024; // 32 KiB
pub const MAX_CHUNK: usize = 128 * 1024; // 128 KiB

// Zweryfikowane maski FastCDC (dokładnie 16 i 14 bitów w oknie 32-48 bajtów)
const MASK_S: u64 = 0x0000_D935_1353_0000;
const MASK_L: u64 = 0x0000_D935_0351_0000;

const fn build_gear_table() -> [u64; 256] {
    let mut tbl = [0u64; 256];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut i = 0usize;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        tbl[i] = z ^ (z >> 31);
        i += 1;
    }
    tbl
}

static GEAR: [u64; 256] = build_gear_table();

/// Zwraca długość następnego kawałka FastCDC (4x rozwinięta pętla Gear Hash!).
#[inline]
pub fn next_chunk_len(data: &[u8]) -> usize {
    let n = data.len();
    if n <= MIN_CHUNK {
        return n;
    }

    let end_max = n.min(MAX_CHUNK);
    let end_norm = n.min(NORM_CHUNK);
    let ptr = data.as_ptr();
    let gear = GEAR.as_ptr();
    let mut fp = 0u64;
    let mut i = MIN_CHUNK;

    unsafe {
        // Faza 1: MIN..NORM z ostrą maską (16 bitów), rozwinięta 4x
        while i + 4 <= end_norm {
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i) as usize));
            if (fp & MASK_S) == 0 { return i + 1; }
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i + 1) as usize));
            if (fp & MASK_S) == 0 { return i + 2; }
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i + 2) as usize));
            if (fp & MASK_S) == 0 { return i + 3; }
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i + 3) as usize));
            if (fp & MASK_S) == 0 { return i + 4; }
            i += 4;
        }
        while i < end_norm {
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i) as usize));
            if (fp & MASK_S) == 0 { return i + 1; }
            i += 1;
        }

        // Faza 2: NORM..MAX z luźniejszą maską (14 bitów), rozwinięta 4x
        while i + 4 <= end_max {
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i) as usize));
            if (fp & MASK_L) == 0 { return i + 1; }
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i + 1) as usize));
            if (fp & MASK_L) == 0 { return i + 2; }
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i + 2) as usize));
            if (fp & MASK_L) == 0 { return i + 3; }
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i + 3) as usize));
            if (fp & MASK_L) == 0 { return i + 4; }
            i += 4;
        }
        while i < end_max {
            fp = (fp << 1).wrapping_add(*gear.add(*ptr.add(i) as usize));
            if (fp & MASK_L) == 0 { return i + 1; }
            i += 1;
        }
    }

    end_max
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use xxhash_rust::xxh3::xxh3_128;

    #[test]
    fn fastcdc_catches_shifted_duplicates() {
        // Prawdziwy pseudolosowy strumień SplitMix64 (2 MiB)
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        let mut blob = Vec::with_capacity(2 * 1024 * 1024);
        for _ in 0..(2 * 1024 * 1024) {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            blob.push((z >> 32) as u8);
        }

        let mut seen = HashSet::new();
        let mut pos = 0usize;
        while pos < blob.len() {
            let len = next_chunk_len(&blob[pos..]);
            seen.insert(xxh3_128(&blob[pos..pos + len]));
            pos += len;
        }

        let mut shifted = vec![0xABu8; 317];
        shifted.extend_from_slice(&blob);

        let mut matched = 0usize;
        let mut p = 0usize;
        while p < shifted.len() {
            let len = next_chunk_len(&shifted[p..]);
            if seen.contains(&xxh3_128(&shifted[p..p + len])) {
                matched += len;
            }
            p += len;
        }

        let ratio = (matched as f64) / (blob.len() as f64);
        assert!(
            ratio > 0.90,
            "FastCDC powinien złapać >90% przesuniętych duplikatów, złapał {:.1}%",
            ratio * 100.0
        );
    }
}