//! Coverage-aware tokens stage.
//!
//! Scans the coverage-aware token bitmap after each testcase execution
//! and adds tokens from newly-reached basic blocks to the fuzzer state.

use alloc::vec::Vec;

use hashbrown::HashSet;
use libafl_bolts::Error;

use crate::{
    HasMetadata,
    mutators::token_mutations::CoverageAwareTokens,
    stages::{Restartable, Stage},
};

/// A stage that scans a coverage-aware token bitmap and adds newly
/// discovered tokens to the [`CoverageAwareTokens`] metadata in state.
///
/// The stage is constructed with the token map (parsed from ELF section)
/// and a function pointer to scan the bitmap. This avoids a direct
/// dependency on `libafl_targets`.
#[derive(Debug)]
pub struct CoverageAwareTokensStage {
    /// token_bb_id -> tokens mapping (from compile-time ELF section)
    token_map: Vec<Vec<Vec<u8>>>,
    /// Total number of token BBs (= bitmap size)
    total_bbs: usize,
    /// Already processed token_bb_ids
    seen_bbs: HashSet<usize>,
    /// Pointer to the bitmap
    bitmap_ptr: *mut u8,
}

// SAFETY: The bitmap is only accessed during perform() which is single-threaded
unsafe impl Send for CoverageAwareTokensStage {}

impl CoverageAwareTokensStage {
    /// Create a new stage with the given token map and bitmap pointer.
    ///
    /// `token_map`: index = token_bb_id, value = list of tokens for that BB.
    /// `total_bbs`: total number of BBs with tokens (= bitmap size).
    /// `bitmap_ptr`: pointer to the coverage bitmap for token BBs.
    pub fn new(
        token_map: Vec<Vec<Vec<u8>>>,
        total_bbs: usize,
        bitmap_ptr: *mut u8,
    ) -> Self {
        Self {
            token_map,
            total_bbs,
            seen_bbs: HashSet::new(),
            bitmap_ptr,
        }
    }
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for CoverageAwareTokensStage
where
    S: HasMetadata,
{
    fn perform(
        &mut self,
        _fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        _manager: &mut EM,
    ) -> Result<(), Error> {
        if self.total_bbs == 0 || self.bitmap_ptr.is_null() {
            return Ok(());
        }

        // Scan the bitmap for newly reached BBs
        let bitmap =
            unsafe { core::slice::from_raw_parts_mut(self.bitmap_ptr, self.total_bbs) };

        let mut added_count = 0usize;
        for (i, entry) in bitmap.iter_mut().enumerate() {
            if *entry != 0 {
                *entry = 0;
                if self.seen_bbs.insert(i) {
                    if let Some(tokens) = self.token_map.get(i) {
                        let cov_tokens = state
                            .metadata_map_mut()
                            .get_mut::<CoverageAwareTokens>()
                            .expect("CoverageAwareTokens metadata not initialized");
                        for token in tokens {
                            if cov_tokens.add_token(token) {
                                added_count += 1;
                            }
                        }
                    }
                }
            }
        }

        if added_count > 0 {
            let total = state
                .metadata_map()
                .get::<CoverageAwareTokens>()
                .map_or(0, |t| t.len());
            log::info!(
                "CoverageAwareTokens: added {} new tokens (total: {})",
                added_count,
                total
            );
        }

        Ok(())
    }
}

impl<S> Restartable<S> for CoverageAwareTokensStage {
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        // This stage always runs (not restartable in the traditional sense)
        Ok(true)
    }

    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        Ok(())
    }
}
