pub mod blitz_v2;
pub mod blitz_v3;
pub mod fast_lz;
pub mod rans4;
pub mod rans8;

use anyhow::{bail, Result};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecId {
    Store = 0,
    FastLz = 1,
    BlitzV2 = 2,
    BlitzV3 = 3,
}

impl CodecId {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Store),
            1 => Ok(Self::FastLz),
            2 => Ok(Self::BlitzV2),
            3 => Ok(Self::BlitzV3),
            _ => bail!("Nieznany codec_id: {}", v),
        }
    }
}

pub fn compress_block(input: &[u8], force_store: bool, level: u8) -> (CodecId, Vec<u8>) {
    if force_store || input.len() < 64 {
        return (CodecId::Store, input.to_vec());
    }

    let (codec_id, compressed) = if level <= 1 {
        (CodecId::FastLz, fast_lz::compress(input))
    } else {
        (CodecId::BlitzV3, blitz_v3::compress(input, level))
    };

    let max_useful = input.len() - (input.len() / 50);
    if compressed.len() < max_useful {
        (codec_id, compressed)
    } else {
        (CodecId::Store, input.to_vec())
    }
}

pub fn decompress_block(codec: CodecId, input: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    match codec {
        CodecId::Store => {
            if input.len() != expected_size {
                bail!(
                    "Błąd STORE: oczekiwano {} B, otrzymano {} B",
                    expected_size,
                    input.len()
                );
            }
            Ok(input.to_vec())
        }
        CodecId::FastLz => fast_lz::decompress(input, expected_size),
        CodecId::BlitzV2 => blitz_v2::decompress(input, expected_size),
        CodecId::BlitzV3 => blitz_v3::decompress(input, expected_size),
    }
}