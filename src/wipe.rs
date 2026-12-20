//! Secure erasure of documents and files.
//!
//! A document is wiped in memory: the range is replaced with the pattern's
//! final pass as one undo step, so undo still works afterwards. A file is
//! wiped on disk: every pass is written over the whole file, flushed and
//! synced, the final pass is verified by reading it back, and the file is then
//! truncated to zero. Only regular files are accepted, and a symbolic link is
//! refused rather than followed.
//!
//! # Plans and methods
//!
//! [`WipePlan`] is a bounded pass list. [`WipeMethod`] names the WinHex-style
//! methods - one zero pass, one random pass, DoD 5220.22-M, a documented
//! Gutmann subset - and a caller can supply its own list. A plan never holds
//! more than [`MAX_WIPE_PASSES`] passes and never holds none: an empty list
//! becomes one zero pass, so a wipe can never silently skip the overwrite.
//!
//! [`WipeDriver`] performs a plan on a file or a memory buffer within a byte
//! limit, reports progress after every chunk and verifies the final pass.

use crate::document::Document;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;

/// Bytes per write when wiping a file.
const WIPE_CHUNK: usize = 64 * 1024;

/// Seed of the pseudo-random pass of the DoD pattern. Fixed so the pass is
/// reproducible.
const DOD_RANDOM_SEED: u64 = 0x5EED_5220_22DD;

/// Seed of the one-pass random method.
const RANDOM_SEED: u64 = 0x4845_5843_5241_4654;

/// Seed of the random passes around the Gutmann subset.
const GUTMANN_RANDOM_SEED: u64 = 0x4755_544D_414E_4E31;

/// SplitMix64 increment.
const SPLITMIX_GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// Most passes one wipe plan may hold.
pub const MAX_WIPE_PASSES: usize = 64;

/// Passes of the [`WipeMethod::Gutmann`] subset: a random pass, the 24
/// deterministic passes of the Gutmann core and a closing random pass.
pub const GUTMANN_SUBSET_PASSES: usize = 26;

/// Byte limit of [`WipeDriver::default`].
pub const DEFAULT_MAX_WIPE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Largest byte limit a [`WipeDriver`] accepts, however it is configured.
pub const MAX_WIPE_BYTES: u64 = 1 << 40;

/// The bytes a wipe writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WipePattern {
    /// All bits clear.
    Zero,
    /// All bits set.
    Ones,
    /// Pseudo-random bytes from a reproducible stream seeded with the value.
    Random(u64),
    /// The three-pass DoD 5220.22-M pattern: `0x00`, `0xFF`, pseudo-random.
    #[allow(non_camel_case_types)]
    Dod5220_22M,
}

impl WipePattern {
    /// Number of passes over the data.
    pub fn passes(self) -> usize {
        match self {
            WipePattern::Dod5220_22M => 3,
            _ => 1,
        }
    }

    /// Bytes pass `pass` (0-based) writes for `len` bytes of data. Passes past
    /// the pattern's count repeat it.
    pub fn pass_bytes(self, pass: usize, len: usize) -> Vec<u8> {
        self.pass_kind(pass).bytes(len)
    }

    /// The bounded pass list equivalent of this pattern.
    pub fn plan(self) -> WipePlan {
        WipePlan::from_pattern(self)
    }

    fn pass_kind(self, pass: usize) -> WipePass {
        match self {
            WipePattern::Zero => WipePass::Zero,
            WipePattern::Ones => WipePass::Ones,
            WipePattern::Random(seed) => WipePass::Random(seed),
            WipePattern::Dod5220_22M => match pass % 3 {
                0 => WipePass::Zero,
                1 => WipePass::Ones,
                _ => WipePass::Random(DOD_RANDOM_SEED),
            },
        }
    }
}

/// One pass of a wipe plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WipePass {
    /// Zero bytes.
    Zero,
    /// All bits set.
    Ones,
    /// One byte value repeated.
    Constant(u8),
    /// A byte pattern repeated over the data; empty writes zeros.
    Pattern(Vec<u8>),
    /// Pseudo-random bytes from a reproducible stream seeded with the value.
    Random(u64),
}

impl WipePass {
    /// A short name for a pass list in a UI.
    pub fn label(&self) -> &'static str {
        match self {
            WipePass::Zero => "Zero",
            WipePass::Ones => "Ones",
            WipePass::Constant(_) => "Constant",
            WipePass::Pattern(_) => "Pattern",
            WipePass::Random(_) => "Random",
        }
    }

    /// The bytes this pass writes for `len` bytes, starting at the pass's
    /// beginning.
    pub fn bytes(&self, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        fill_at(&mut bytes, self, 0);
        bytes
    }
}

/// A named wipe method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WipeMethod {
    /// One pass of zero bytes.
    Zero,
    /// One pass of pseudo-random bytes.
    Random,
    /// DoD 5220.22-M: `0x00`, `0xFF`, pseudo-random.
    #[allow(non_camel_case_types)]
    Dod5220_22M,
    /// A subset of Gutmann's method: the deterministic core bracketed by a
    /// random pass at each end.
    Gutmann,
    /// A caller-supplied pass list, capped at [`MAX_WIPE_PASSES`].
    Custom(Vec<WipePass>),
}

impl WipeMethod {
    /// The name used in settings and menus.
    pub fn name(&self) -> &'static str {
        match self {
            WipeMethod::Zero => "zero",
            WipeMethod::Random => "random",
            WipeMethod::Dod5220_22M => "dod5220.22-m",
            WipeMethod::Gutmann => "gutmann",
            WipeMethod::Custom(_) => "custom",
        }
    }

    /// The built-in method called `name`. A custom pass list has no name, so
    /// `custom` is not recognized.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "zero" | "zeros" => Some(WipeMethod::Zero),
            "random" => Some(WipeMethod::Random),
            "dod5220.22-m" | "dod-5220.22-m" | "dod" => Some(WipeMethod::Dod5220_22M),
            "gutmann" => Some(WipeMethod::Gutmann),
            _ => None,
        }
    }

    /// The bounded pass list this method performs.
    pub fn plan(&self) -> WipePlan {
        match self {
            WipeMethod::Zero => WipePlan::from_passes([WipePass::Zero]),
            WipeMethod::Random => WipePlan::from_passes([WipePass::Random(RANDOM_SEED)]),
            WipeMethod::Dod5220_22M => WipePlan::from_pattern(WipePattern::Dod5220_22M),
            WipeMethod::Gutmann => WipePlan::from_passes(gutmann_passes()),
            WipeMethod::Custom(passes) => WipePlan::from_passes(passes.iter().cloned()),
        }
    }
}

/// The Gutmann core: 0x55, 0xAA, the three 0x92/0x49/0x24 rotations, the 16
/// ascending constants 0x00..=0xFF in 0x11 steps, the rotations again, with a
/// random pass before and after. That is a real subset of the 35-pass method,
/// which repeats four random passes at each end.
fn gutmann_passes() -> Vec<WipePass> {
    const ROTATIONS: [[u8; 3]; 3] = [[0x92, 0x49, 0x24], [0x49, 0x24, 0x92], [0x24, 0x92, 0x49]];
    let mut passes = Vec::with_capacity(GUTMANN_SUBSET_PASSES);
    passes.push(WipePass::Random(GUTMANN_RANDOM_SEED));
    passes.push(WipePass::Constant(0x55));
    passes.push(WipePass::Constant(0xAA));
    for rotation in ROTATIONS {
        passes.push(WipePass::Pattern(rotation.to_vec()));
    }
    for step in 0..16u8 {
        passes.push(WipePass::Constant(step.wrapping_mul(0x11)));
    }
    for rotation in ROTATIONS {
        passes.push(WipePass::Pattern(rotation.to_vec()));
    }
    passes.push(WipePass::Random(GUTMANN_RANDOM_SEED ^ 0xFFFF_FFFF));
    debug_assert_eq!(passes.len(), GUTMANN_SUBSET_PASSES);
    passes
}

/// A bounded list of passes to write over the data.
///
/// Construction caps the list at [`MAX_WIPE_PASSES`] and replaces an empty
/// list with one zero pass, so every plan has at least one pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WipePlan {
    passes: Vec<WipePass>,
}

impl WipePlan {
    /// Most passes a plan holds.
    pub const MAX_PASSES: usize = MAX_WIPE_PASSES;

    /// Build a plan from `passes`, capped and made non-empty.
    pub fn from_passes<I>(passes: I) -> Self
    where
        I: IntoIterator<Item = WipePass>,
    {
        let mut passes: Vec<WipePass> = passes.into_iter().take(MAX_WIPE_PASSES).collect();
        if passes.is_empty() {
            passes.push(WipePass::Zero);
        }
        Self { passes }
    }

    /// The plan equivalent to an existing pattern.
    pub fn from_pattern(pattern: WipePattern) -> Self {
        let passes: Vec<WipePass> = match pattern {
            WipePattern::Zero => vec![WipePass::Zero],
            WipePattern::Ones => vec![WipePass::Ones],
            WipePattern::Random(seed) => vec![WipePass::Random(seed)],
            WipePattern::Dod5220_22M => vec![
                WipePass::Zero,
                WipePass::Ones,
                WipePass::Random(DOD_RANDOM_SEED),
            ],
        };
        Self::from_passes(passes)
    }

    /// The plan of a named method.
    pub fn from_method(method: &WipeMethod) -> Self {
        method.plan()
    }

    /// The passes in order; never empty.
    pub fn passes(&self) -> &[WipePass] {
        &self.passes
    }

    /// Number of passes, at least one and at most [`MAX_WIPE_PASSES`].
    pub fn len(&self) -> usize {
        self.passes.len()
    }

    /// Always false: a plan is never empty. Kept because a pass list has a
    /// length.
    pub fn is_empty(&self) -> bool {
        self.passes.is_empty()
    }

    /// Bytes of pass `pass`, or an empty vector when the index is out of
    /// range.
    pub fn pass_bytes(&self, pass: usize, len: usize) -> Vec<u8> {
        match self.passes.get(pass) {
            Some(selected) => selected.bytes(len),
            None => Vec::new(),
        }
    }

    /// Content left by the last pass.
    pub fn final_bytes(&self, len: usize) -> Vec<u8> {
        match self.passes.last() {
            Some(last) => last.bytes(len),
            None => Vec::new(),
        }
    }

    /// Whether `data` is what the last pass would write for its length.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::wipe::{WipePass, WipePlan};
    ///
    /// let plan = WipePlan::from_passes([WipePass::Ones]);
    /// assert!(plan.verify(&[0xFF, 0xFF]));
    /// assert!(!plan.verify(&[0x00, 0xFF]));
    /// ```
    pub fn verify(&self, data: &[u8]) -> bool {
        self.final_bytes(data.len()) == data
    }
}

/// Outcome of a wipe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WipeReport {
    /// Passes written over the data.
    pub passes: usize,
    /// Length of the data that was wiped, in bytes.
    pub bytes: u64,
    /// Whether the final pass read back as written.
    pub verified: bool,
}

/// Progress of one wipe, passed to a progress callback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WipeProgress {
    /// 1-based index of the pass in progress.
    pub pass: usize,
    /// Total passes in the plan.
    pub passes: usize,
    /// Bytes written over all passes so far.
    pub done: u64,
    /// Bytes to write over all passes, saturating on overflow.
    pub total: u64,
}

/// Limits and options for a wipe run.
///
/// `max_bytes` is clamped to [`MAX_WIPE_BYTES`] whenever it is used, so a
/// misconfigured driver still cannot wipe an unbounded target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WipeDriver {
    /// Largest target accepted, in bytes.
    pub max_bytes: u64,
    /// Read the final pass back and compare it.
    pub verify: bool,
    /// Truncate a file after a verified wipe.
    pub truncate: bool,
}

impl Default for WipeDriver {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_WIPE_BYTES,
            verify: true,
            truncate: true,
        }
    }
}

impl WipeDriver {
    /// The byte limit actually applied.
    pub fn limit(&self) -> u64 {
        self.max_bytes.min(MAX_WIPE_BYTES)
    }

    /// Wipe a file with `plan`, without progress reporting.
    pub fn wipe_file(&self, path: &Path, plan: &WipePlan) -> io::Result<WipeReport> {
        self.wipe_file_with_progress(path, plan, &mut |_| true)
    }

    /// Wipe a regular file with `plan`.
    ///
    /// Every pass is written over the whole file, then the file is synced and
    /// the final pass verified. It is truncated only when the wipe was
    /// verified, or when verification is turned off. The callback runs after
    /// every chunk; returning `false` stops the wipe with
    /// [`io::ErrorKind::Interrupted`] and leaves the file untruncated.
    pub fn wipe_file_with_progress(
        &self,
        path: &Path,
        plan: &WipePlan,
        progress: &mut dyn FnMut(&WipeProgress) -> bool,
    ) -> io::Result<WipeReport> {
        // symlink_metadata describes the link itself, so a symlink is refused
        // instead of being followed to its target.
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err(not_regular(path));
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        let len = file.metadata()?.len();
        let limit = self.limit();
        if len > limit {
            return Err(too_large(path, len, limit));
        }
        let passes = plan.len();
        let total = len.saturating_mul(passes as u64);
        let mut done = 0u64;
        let mut buffer = vec![0u8; WIPE_CHUNK];
        for (index, pass) in plan.passes().iter().enumerate() {
            file.seek(SeekFrom::Start(0))?;
            let mut offset = 0u64;
            while offset < len {
                let count = (len - offset).min(WIPE_CHUNK as u64) as usize;
                fill_at(&mut buffer[..count], pass, offset as usize);
                file.write_all(&buffer[..count])?;
                offset += count as u64;
                done = done.saturating_add(count as u64);
                let update = WipeProgress {
                    pass: index + 1,
                    passes,
                    done,
                    total,
                };
                if !progress(&update) {
                    file.flush()?;
                    return Err(cancelled());
                }
            }
            file.flush()?;
        }
        file.sync_all()?;
        let verified = if self.verify {
            verify_final_pass(&mut file, plan, len)?
        } else {
            false
        };
        if (!self.verify || verified) && self.truncate {
            file.set_len(0)?;
            file.sync_all()?;
        }
        Ok(WipeReport {
            passes,
            bytes: len,
            verified,
        })
    }

    /// Wipe a memory buffer with `plan`, without progress reporting.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::wipe::{WipeDriver, WipeMethod};
    ///
    /// let mut data = vec![0xAAu8; 8];
    /// let report = WipeDriver::default()
    ///     .wipe_memory(&mut data, &WipeMethod::Zero.plan())
    ///     .unwrap();
    /// assert!(report.verified);
    /// assert_eq!(data, [0u8; 8]);
    /// ```
    pub fn wipe_memory(&self, data: &mut [u8], plan: &WipePlan) -> io::Result<WipeReport> {
        self.wipe_memory_with_progress(data, plan, &mut |_| true)
    }

    /// Wipe a memory buffer with `plan`, leaving the final pass in it.
    ///
    /// The buffer must fit the driver's limit. The callback runs after every
    /// pass; returning `false` stops with [`io::ErrorKind::Interrupted`].
    pub fn wipe_memory_with_progress(
        &self,
        data: &mut [u8],
        plan: &WipePlan,
        progress: &mut dyn FnMut(&WipeProgress) -> bool,
    ) -> io::Result<WipeReport> {
        let len = data.len() as u64;
        let limit = self.limit();
        if len > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{len} bytes is above the {limit}-byte wipe limit"),
            ));
        }
        let passes = plan.len();
        let total = len.saturating_mul(passes as u64);
        let mut done = 0u64;
        for (index, pass) in plan.passes().iter().enumerate() {
            fill_at(data, pass, 0);
            done = done.saturating_add(len);
            let update = WipeProgress {
                pass: index + 1,
                passes,
                done,
                total,
            };
            if !progress(&update) {
                return Err(cancelled());
            }
        }
        let verified = self.verify && plan.verify(data);
        Ok(WipeReport {
            passes,
            bytes: len,
            verified,
        })
    }
}

/// Wipe `range` of `document` with `pattern`, as one undo step. Returns
/// whether the bytes changed; a read-only document or an empty range is
/// refused.
///
/// Only the final pass is materialized, since earlier passes are not
/// observable in memory.
pub fn wipe_document(document: &mut Document, range: Range<usize>, pattern: WipePattern) -> bool {
    wipe_document_with_plan(document, range, &pattern.plan())
}

/// Wipe `range` of `document` with the final pass of `plan`, as one undo step.
/// Returns whether the bytes changed; a read-only document or an empty range
/// is refused.
pub fn wipe_document_with_plan(
    document: &mut Document,
    range: Range<usize>,
    plan: &WipePlan,
) -> bool {
    if document.is_read_only() {
        return false;
    }
    let len = document.len();
    let start = range.start.min(len);
    let end = range.end.min(len).max(start);
    if start == end {
        return false;
    }
    let data = plan.final_bytes(end - start);
    document.replace(start..end, &data)
}

/// Overwrite `path` with every pass of `pattern`, sync it, verify the final
/// pass, then truncate it to zero.
///
/// The path must name a regular file: directories, devices, FIFOs and
/// symbolic links (even to a regular file) are refused before anything is
/// written.
pub fn wipe_file(path: &Path, pattern: WipePattern) -> io::Result<WipeReport> {
    // The legacy entry point stays effectively unlimited: only the hard cap
    // applies, so an existing caller keeps working on large files.
    WipeDriver {
        max_bytes: MAX_WIPE_BYTES,
        ..WipeDriver::default()
    }
    .wipe_file(path, &pattern.plan())
}

/// Overwrite `path` with every pass of `plan` using a default [`WipeDriver`].
pub fn wipe_file_with_plan(path: &Path, plan: &WipePlan) -> io::Result<WipeReport> {
    WipeDriver::default().wipe_file(path, plan)
}

/// Read `path` back and check it holds the final pass of `plan`, without
/// writing. Meaningful for a wipe that was not truncated; a zero-length file
/// verifies trivially.
pub fn verify_wiped_file(path: &Path, plan: &WipePlan) -> io::Result<bool> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(not_regular(path));
    }
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    verify_final_pass(&mut file, plan, len)
}

fn not_regular(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not a regular file", path.display()),
    )
}

fn too_large(path: &Path, len: u64, limit: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "{} is {len} bytes, above the {limit}-byte wipe limit",
            path.display()
        ),
    )
}

fn cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "wipe cancelled by the progress callback",
    )
}

fn verify_final_pass(file: &mut std::fs::File, plan: &WipePlan, len: u64) -> io::Result<bool> {
    let Some(last) = plan.passes().last() else {
        return Ok(true);
    };
    file.seek(SeekFrom::Start(0))?;
    let mut expected = vec![0u8; WIPE_CHUNK];
    let mut actual = vec![0u8; WIPE_CHUNK];
    let mut offset = 0u64;
    while offset < len {
        let count = (len - offset).min(WIPE_CHUNK as u64) as usize;
        fill_at(&mut expected[..count], last, offset as usize);
        file.read_exact(&mut actual[..count])?;
        if expected[..count] != actual[..count] {
            return Ok(false);
        }
        offset += count as u64;
    }
    Ok(true)
}

/// Fill `bytes` with one pass at `offset` bytes into it.
///
/// The offset makes a chunked write identical to one big fill, for repeating
/// patterns and for the pseudo-random stream alike.
fn fill_at(bytes: &mut [u8], pass: &WipePass, offset: usize) {
    match pass {
        WipePass::Zero => bytes.fill(0x00),
        WipePass::Ones => bytes.fill(0xFF),
        WipePass::Constant(byte) => bytes.fill(*byte),
        WipePass::Pattern(pattern) => {
            if pattern.is_empty() {
                bytes.fill(0x00);
                return;
            }
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = pattern[offset.wrapping_add(index) % pattern.len()];
            }
        }
        WipePass::Random(seed) => fill_random(bytes, *seed, offset as u64),
    }
}

/// Fill `bytes` with the pseudo-random stream of `seed` at byte `offset`.
///
/// The stream is defined per 8-byte block from its absolute position, so a
/// chunked write continues exactly where the previous chunk stopped.
fn fill_random(bytes: &mut [u8], seed: u64, offset: u64) {
    let mut block = offset / 8;
    let mut block_bytes = random_block(seed, block).to_le_bytes();
    let mut block_pos = (offset % 8) as usize;
    for byte in bytes {
        *byte = block_bytes[block_pos];
        block_pos += 1;
        if block_pos == 8 {
            block_pos = 0;
            block = block.wrapping_add(1);
            block_bytes = random_block(seed, block).to_le_bytes();
        }
    }
}

/// SplitMix64 output for block `block` of `seed`'s stream: small, fast and
/// good enough for overwrite patterns, which only need to be
/// irrecoverable-looking, not cryptographic.
fn random_block(seed: u64, block: u64) -> u64 {
    let mut z = seed.wrapping_add(block.wrapping_add(1).wrapping_mul(SPLITMIX_GOLDEN));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
