//! Dynamic strategy configuration for fuzzing.
//!
//! Provides epsilon-greedy dynamic toggling of non-mutator strategy flags.
//! When enabled via `LIBAFL_DYNCONF=1`, spends ~90% of each cycle exploiting the current
//! best config and ~10% exploring a random flag flip, adopting changes that improve
//! corpus growth rate.

use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use serde::{Deserialize, Serialize};

use crate::corpus::Corpus;
use crate::stages::{Restartable, Stage};
#[cfg(feature = "introspection")]
use crate::monitors::fuzzerlog_conf;

// ---------------------------------------------------------------------------
// Output fd for log messages
// ---------------------------------------------------------------------------

/// File descriptor for DynConf log output. Default -1 (use stderr).
/// Set via `dynconf_set_output_fd()` to redirect logs to a saved fd
/// (e.g. before stdout/stderr are muted in fuzzbench).
static DYNCONF_OUTPUT_FD: AtomicI32 = AtomicI32::new(-1);

/// Set the output fd for DynConf log messages.
/// Call this after `dup_and_mute_outputs()` with the saved stdout fd.
pub fn dynconf_set_output_fd(fd: i32) {
    DYNCONF_OUTPUT_FD.store(fd, Ordering::Relaxed);
}

/// Write a log line to the configured output fd, or stderr if not set.
#[macro_export]
macro_rules! dynconf_log {
    ($($arg:tt)*) => {{
        use core::sync::atomic::Ordering;
        let fd = $crate::dynconf::DYNCONF_OUTPUT_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            use std::io::Write;
            let msg = format!($($arg)*);
            // Safety: fd is a valid open file descriptor set by the caller.
            let mut f: std::fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fd) };
            let _ = writeln!(f, "{}", msg);
            // Don't close the fd on drop
            std::mem::forget(f);
        } else {
            eprintln!($($arg)*);
        }
    }};
}

// ---------------------------------------------------------------------------
// Global AtomicBool flags (replace OnceLock)
// ---------------------------------------------------------------------------

/// When true, only new edges are considered novel; hitcount changes are ignored.
pub static DYNCONF_IGNORE_HITCOUNT_NOVELTY: AtomicBool = AtomicBool::new(false);
/// When true, seeds are not penalized for length.
pub static DYNCONF_IGNORE_LEN_PENALTY: AtomicBool = AtomicBool::new(false);
/// When true, seeds are not penalized for execution time.
pub static DYNCONF_IGNORE_TIME_PENALTY: AtomicBool = AtomicBool::new(false);
/// When true, seeds are not boosted for covering unique edges.
pub static DYNCONF_IGNORE_COVERAGE_WEIGHT: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// Accessor functions (hot path, inlined)
// ---------------------------------------------------------------------------

/// Check whether hitcount novelty should be ignored.
#[inline(always)]
pub fn should_ignore_hitcount_novelty() -> bool {
    DYNCONF_IGNORE_HITCOUNT_NOVELTY.load(Ordering::Relaxed)
}

/// Check whether length penalty should be ignored.
#[inline(always)]
pub fn should_ignore_len_penalty() -> bool {
    DYNCONF_IGNORE_LEN_PENALTY.load(Ordering::Relaxed)
}

/// Check whether time penalty should be ignored.
#[inline(always)]
pub fn should_ignore_time_penalty() -> bool {
    DYNCONF_IGNORE_TIME_PENALTY.load(Ordering::Relaxed)
}

/// Check whether coverage weight should be ignored.
#[inline(always)]
pub fn should_ignore_coverage_weight() -> bool {
    DYNCONF_IGNORE_COVERAGE_WEIGHT.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// DynConfFlag enum
// ---------------------------------------------------------------------------

/// The 4 dynamically-configurable flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DynConfFlag {
    /// Ignore hitcount novelty
    IgnoreHitcountNovelty = 0,
    /// Ignore length penalty
    IgnoreLenPenalty = 1,
    /// Ignore time penalty
    IgnoreTimePenalty = 2,
    /// Ignore coverage weight
    IgnoreCoverageWeight = 3,
}

impl DynConfFlag {
    /// Number of flags
    pub const COUNT: usize = 4;

    /// Get the current value of this flag.
    #[inline]
    pub fn get(self) -> bool {
        match self {
            Self::IgnoreHitcountNovelty => DYNCONF_IGNORE_HITCOUNT_NOVELTY.load(Ordering::Relaxed),
            Self::IgnoreLenPenalty => DYNCONF_IGNORE_LEN_PENALTY.load(Ordering::Relaxed),
            Self::IgnoreTimePenalty => DYNCONF_IGNORE_TIME_PENALTY.load(Ordering::Relaxed),
            Self::IgnoreCoverageWeight => DYNCONF_IGNORE_COVERAGE_WEIGHT.load(Ordering::Relaxed),
        }
    }

    /// Set the value of this flag.
    #[inline]
    pub fn set(self, val: bool) {
        match self {
            Self::IgnoreHitcountNovelty => {
                DYNCONF_IGNORE_HITCOUNT_NOVELTY.store(val, Ordering::Relaxed);
            }
            Self::IgnoreLenPenalty => {
                DYNCONF_IGNORE_LEN_PENALTY.store(val, Ordering::Relaxed);
            }
            Self::IgnoreTimePenalty => {
                DYNCONF_IGNORE_TIME_PENALTY.store(val, Ordering::Relaxed);
            }
            Self::IgnoreCoverageWeight => {
                DYNCONF_IGNORE_COVERAGE_WEIGHT.store(val, Ordering::Relaxed);
            }
        }
    }

    /// Get the flag variant from an index (0..3).
    pub fn from_index(i: usize) -> Self {
        match i {
            0 => Self::IgnoreHitcountNovelty,
            1 => Self::IgnoreLenPenalty,
            2 => Self::IgnoreTimePenalty,
            3 => Self::IgnoreCoverageWeight,
            _ => unreachable!("DynConfFlag index out of range"),
        }
    }

    /// Human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            Self::IgnoreHitcountNovelty => "IGNORE_HITCOUNT_NOVELTY",
            Self::IgnoreLenPenalty => "IGNORE_LEN_PENALTY",
            Self::IgnoreTimePenalty => "IGNORE_TIME_PENALTY",
            Self::IgnoreCoverageWeight => "IGNORE_COVERAGE_WEIGHT",
        }
    }
}

// ---------------------------------------------------------------------------
// Initialization from env
// ---------------------------------------------------------------------------

/// Read environment variables and set the global AtomicBool flags.
/// Should be called once at startup.
pub fn dynconf_init_from_env() {
    let hitcount = std::env::var("LIBAFL_IGNORE_HITCOUNT_NOVELTY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if hitcount {
        dynconf_log!("[LibAFL] LIBAFL_IGNORE_HITCOUNT_NOVELTY is set: only new edges will be considered novel, hitcount changes will be ignored.");
    }
    DYNCONF_IGNORE_HITCOUNT_NOVELTY.store(hitcount, Ordering::Relaxed);

    let len_pen = std::env::var("LIBAFL_IGNORE_LEN_PENALTY").is_ok();
    if len_pen {
        dynconf_log!("[LibAFL] LIBAFL_IGNORE_LEN_PENALTY set: disabling length penalty in seed scheduling");
    } else {
        #[cfg(feature = "introspection")]
        unsafe {
            fuzzerlog_conf("prefer_shorter_seeds\x00".as_ptr() as *const i8);
        }
    }
    DYNCONF_IGNORE_LEN_PENALTY.store(len_pen, Ordering::Relaxed);

    let time_pen = std::env::var("LIBAFL_IGNORE_TIME_PENALTY").is_ok();
    if time_pen {
        dynconf_log!("[LibAFL] LIBAFL_IGNORE_TIME_PENALTY set: disabling time penalty in seed scheduling");
    } else {
        #[cfg(feature = "introspection")]
        unsafe {
            fuzzerlog_conf("prefer_faster_seeds\x00".as_ptr() as *const i8);
        }
    }
    DYNCONF_IGNORE_TIME_PENALTY.store(time_pen, Ordering::Relaxed);

    let cov_weight = std::env::var("LIBAFL_IGNORE_COVERAGE_WEIGHT").is_ok();
    if cov_weight {
        dynconf_log!("[LibAFL] LIBAFL_IGNORE_COVERAGE_WEIGHT set: disabling coverage weight in seed scheduling");
    } else {
        #[cfg(feature = "introspection")]
        unsafe {
            fuzzerlog_conf("prefer_higher_coverage_seeds\x00".as_ptr() as *const i8);
        }
    }
    DYNCONF_IGNORE_COVERAGE_WEIGHT.store(cov_weight, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// DynConfPhase
// ---------------------------------------------------------------------------

/// Current phase in the explore/exploit cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DynConfPhase {
    /// Exploiting current best config
    Exploit,
    /// Exploring a random flag change
    Explore,
}

// ---------------------------------------------------------------------------
// DynConfMetadata
// ---------------------------------------------------------------------------

/// Metadata stored in fuzzer state for DynConf.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynConfMetadata {
    /// Whether dynamic configuration is enabled
    pub enabled: bool,
    /// Current phase
    pub phase: DynConfPhase,
    /// Current config snapshot: [hitcount, len, time, coverage]
    pub current_config: [bool; 4],
    /// Which flag is being explored (if in Explore phase)
    pub exploring_flag: Option<DynConfFlag>,
    /// The value of the flag before exploration started
    pub pre_explore_value: bool,
    /// Executions at the start of current window
    pub window_start_execs: u64,
    /// Corpus size at the start of current window
    pub window_start_corpus: usize,
    /// Baseline performance rate from last exploit window
    pub baseline_rate: f64,
    /// Total execs per cycle (configurable via LIBAFL_DYNCONF_CYCLE)
    pub cycle_total: u64,
    /// Exploit window size (cycle_total * 9 / 10)
    pub exploit_window: u64,
    /// Explore window size (cycle_total / 10)
    pub explore_window: u64,
    /// Next flag index to explore (round-robin, 0..3)
    pub next_flag_index: usize,
    /// Total number of explore phases completed
    pub total_explores: u64,
    /// Total number of adopted changes
    pub total_adoptions: u64,
}

libafl_bolts::impl_serdeany!(DynConfMetadata);

impl DynConfMetadata {
    /// Create new metadata with default settings.
    pub fn new(cycle_total: u64) -> Self {
        let explore_window = cycle_total / 10;
        let exploit_window = cycle_total - explore_window;
        Self {
            enabled: false,
            phase: DynConfPhase::Exploit,
            current_config: [false; 4],
            exploring_flag: None,
            pre_explore_value: false,
            window_start_execs: 0,
            window_start_corpus: 0,
            baseline_rate: 0.0,
            cycle_total,
            exploit_window,
            explore_window,
            next_flag_index: 0,
            total_explores: 0,
            total_adoptions: 0,
        }
    }

    /// Snapshot current global flags into current_config.
    pub fn snapshot_config(&mut self) {
        for i in 0..DynConfFlag::COUNT {
            self.current_config[i] = DynConfFlag::from_index(i).get();
        }
    }
}

// ---------------------------------------------------------------------------
// dynconf_maybe_enable
// ---------------------------------------------------------------------------

/// Initialize DynConf metadata in state. Call after state creation.
/// Enables dynamic configuration if `LIBAFL_DYNCONF=1` is set.
pub fn dynconf_maybe_enable<S: crate::HasMetadata>(state: &mut S) {
    if state.metadata_map().get::<DynConfMetadata>().is_some() {
        return;
    }

    let cycle_total = std::env::var("LIBAFL_DYNCONF_CYCLE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(500_000);

    let mut meta = DynConfMetadata::new(cycle_total);

    if std::env::var("LIBAFL_DYNCONF")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        meta.enabled = true;
        meta.snapshot_config();
        dynconf_log!(
            "[DynConf] Enabled with cycle={} (exploit={}, explore={})",
            meta.cycle_total, meta.exploit_window, meta.explore_window
        );
        dynconf_log!(
            "[DynConf] Initial config: hitcount={}, len={}, time={}, coverage={}",
            meta.current_config[0],
            meta.current_config[1],
            meta.current_config[2],
            meta.current_config[3]
        );
    }

    state.add_metadata(meta);
}

// ---------------------------------------------------------------------------
// DynConfStage
// ---------------------------------------------------------------------------

/// A stage that performs epsilon-greedy dynamic configuration of strategy flags.
///
/// On each `fuzz_one()` cycle, this stage checks whether the current
/// exploit or explore window has elapsed and transitions accordingly.
#[derive(Debug, Copy, Clone, Default)]
pub struct DynConfStage {}

impl DynConfStage {
    /// Create a new [`DynConfStage`].
    #[must_use]
    pub fn new() -> Self {
        Self {}
    }
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for DynConfStage
where
    S: crate::HasMetadata + crate::state::HasExecutions + crate::state::HasCorpus<crate::inputs::BytesInput>,
{
    fn perform(
        &mut self,
        _fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        _manager: &mut EM,
    ) -> Result<(), libafl_bolts::Error> {
        // Fast path: read enabled flag without mutable borrow
        let enabled = state
            .metadata_map()
            .get::<DynConfMetadata>()
            .map_or(false, |m| m.enabled);
        if !enabled {
            return Ok(());
        }

        let current_execs = *state.executions();
        let corpus_count = state.corpus().count();

        // Read current metadata state
        let meta = state.metadata_map().get::<DynConfMetadata>().unwrap();
        let phase = meta.phase;
        let window_start_execs = meta.window_start_execs;
        let elapsed = current_execs.saturating_sub(window_start_execs);

        match phase {
            DynConfPhase::Exploit => {
                let exploit_window = meta.exploit_window;
                if elapsed < exploit_window {
                    return Ok(());
                }

                // End of exploit window: record baseline and start exploring
                let window_start_corpus = meta.window_start_corpus;
                let corpus_delta = corpus_count.saturating_sub(window_start_corpus);
                let baseline_rate = if elapsed > 0 {
                    corpus_delta as f64 / elapsed as f64
                } else {
                    0.0
                };

                // Pick the next flag to explore (round-robin)
                let flag_idx = meta.next_flag_index;
                let flag = DynConfFlag::from_index(flag_idx);
                let old_value = flag.get();
                let new_value = !old_value;
                flag.set(new_value);

                dynconf_log!(
                    "[DynConf] EXPLOIT->EXPLORE: baseline_rate={:.2e}, flipping {} from {} to {} (execs={})",
                    baseline_rate, flag.name(), old_value, new_value, current_execs
                );

                let meta = state.metadata_map_mut().get_mut::<DynConfMetadata>().unwrap();
                meta.phase = DynConfPhase::Explore;
                meta.baseline_rate = baseline_rate;
                meta.exploring_flag = Some(flag);
                meta.pre_explore_value = old_value;
                meta.next_flag_index = (flag_idx + 1) % DynConfFlag::COUNT;
                meta.window_start_execs = current_execs;
                meta.window_start_corpus = corpus_count;
            }
            DynConfPhase::Explore => {
                let explore_window = meta.explore_window;
                if elapsed < explore_window {
                    return Ok(());
                }

                // End of explore window: compare and decide
                let window_start_corpus = meta.window_start_corpus;
                let baseline_rate = meta.baseline_rate;
                let exploring_flag = meta.exploring_flag.unwrap();
                let pre_explore_value = meta.pre_explore_value;

                let corpus_delta = corpus_count.saturating_sub(window_start_corpus);
                let explore_rate = if elapsed > 0 {
                    corpus_delta as f64 / elapsed as f64
                } else {
                    0.0
                };

                let adopt = explore_rate > baseline_rate;

                if adopt {
                    // Keep the new value
                    dynconf_log!(
                        "[DynConf] ADOPT: {} = {} (explore_rate={:.2e} > baseline={:.2e}, execs={})",
                        exploring_flag.name(),
                        exploring_flag.get(),
                        explore_rate,
                        baseline_rate,
                        current_execs
                    );
                    let meta = state.metadata_map_mut().get_mut::<DynConfMetadata>().unwrap();
                    meta.total_adoptions += 1;
                    meta.current_config[exploring_flag as usize] = exploring_flag.get();
                } else {
                    // Revert
                    exploring_flag.set(pre_explore_value);
                    dynconf_log!(
                        "[DynConf] REVERT: {} back to {} (explore_rate={:.2e} <= baseline={:.2e}, execs={})",
                        exploring_flag.name(),
                        pre_explore_value,
                        explore_rate,
                        baseline_rate,
                        current_execs
                    );
                }

                let meta = state.metadata_map_mut().get_mut::<DynConfMetadata>().unwrap();
                meta.phase = DynConfPhase::Exploit;
                meta.exploring_flag = None;
                meta.total_explores += 1;
                meta.window_start_execs = current_execs;
                meta.window_start_corpus = corpus_count;
            }
        }

        Ok(())
    }
}

impl<S> Restartable<S> for DynConfStage {
    fn clear_progress(&mut self, _state: &mut S) -> Result<(), libafl_bolts::Error> {
        Ok(())
    }

    fn should_restart(&mut self, _state: &mut S) -> Result<bool, libafl_bolts::Error> {
        Ok(false)
    }
}
