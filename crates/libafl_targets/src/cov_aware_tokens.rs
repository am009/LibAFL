//! Coverage-aware tokens runtime support.
//!
//! Parses the ELF section containing per-BB token mappings.
//! The bitmap scanning is done directly by the stage in `libafl`.

use alloc::vec::Vec;

use libafl::Error;

unsafe extern "C" {
    /// Start of libafl_cov_token section
    pub static __cov_token_start: *const u8;
    /// End of libafl_cov_token section
    pub static __cov_token_stop: *const u8;
    /// Pointer to the coverage-aware tokens bitmap
    pub static mut __libafl_cov_token_map_ptr: *mut u8;
}

/// Check if coverage-aware tokens section exists
pub fn has_cov_aware_tokens() -> bool {
    unsafe {
        !__cov_token_start.is_null()
            && !__cov_token_stop.is_null()
            && __cov_token_stop.offset_from(__cov_token_start) > 0
    }
}

/// Parsed token map: index = token_bb_id, value = list of tokens for that BB
#[derive(Debug)]
pub struct CovTokenMap {
    /// Total number of BBs with tokens (= bitmap size needed)
    pub total_bbs: usize,
    /// Per-BB token lists; index = token_bb_id
    pub bb_tokens: Vec<Vec<Vec<u8>>>,
}

/// Parse the coverage-aware tokens ELF section.
///
/// Binary format:
/// ```text
/// [total_token_bbs: u32]
/// For each token BB (by token_bb_id order):
///   [num_tokens: u16]
///   For each token:
///     [token_len: u8]
///     [token_data: token_len bytes]
/// ```
///
/// # Safety
/// This function reads from raw pointers defined in C.
pub fn parse_cov_token_section() -> Result<CovTokenMap, Error> {
    if !has_cov_aware_tokens() {
        return Ok(CovTokenMap {
            total_bbs: 0,
            bb_tokens: Vec::new(),
        });
    }

    unsafe {
        let start = __cov_token_start;
        let stop = __cov_token_stop;
        let section_size: usize = stop.offset_from(start).try_into().map_err(|_| {
            Error::illegal_argument("Coverage-aware tokens section: stop < start")
        })?;

        if section_size < 4 {
            return Err(Error::illegal_argument(
                "Coverage-aware tokens section too small for header",
            ));
        }

        let slice = core::slice::from_raw_parts(start, section_size);
        let mut pos: usize = 0;

        // Read total_token_bbs (u32 LE)
        let total_bbs = u32::from_le_bytes([
            slice[pos],
            slice[pos + 1],
            slice[pos + 2],
            slice[pos + 3],
        ]) as usize;
        pos += 4;

        let mut bb_tokens = Vec::with_capacity(total_bbs);

        for _bb_id in 0..total_bbs {
            if pos + 2 > section_size {
                return Err(Error::illegal_argument(
                    "Coverage-aware tokens section: truncated num_tokens",
                ));
            }

            // Read num_tokens (u16 LE)
            let num_tokens = u16::from_le_bytes([slice[pos], slice[pos + 1]]) as usize;
            pos += 2;

            let mut tokens = Vec::with_capacity(num_tokens);
            for _t in 0..num_tokens {
                if pos >= section_size {
                    return Err(Error::illegal_argument(
                        "Coverage-aware tokens section: truncated token_len",
                    ));
                }

                let token_len = slice[pos] as usize;
                pos += 1;

                if pos + token_len > section_size {
                    return Err(Error::illegal_argument(
                        "Coverage-aware tokens section: truncated token_data",
                    ));
                }

                tokens.push(slice[pos..pos + token_len].to_vec());
                pos += token_len;
            }

            bb_tokens.push(tokens);
        }

        log::info!(
            "CoverageAwareTokens: parsed {} BBs with tokens from section",
            total_bbs
        );

        Ok(CovTokenMap {
            total_bbs,
            bb_tokens,
        })
    }
}
