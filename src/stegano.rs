//! Best-effort steganography detection.
//!
//! Every check in this module is a heuristic. A finding points at data worth a
//! closer look; it is not proof that anything was hidden. Natural files trip
//! some checks (camera padding after a JPEG EOI, marker-like bytes inside
//! compressed data), and a careful embedder evades all of them, so false
//! positives and false negatives are both expected. [`Confidence`] describes
//! how strong the evidence is, never a conclusion.
//!
//! The scans are bounded ([`MAX_SCAN_BYTES`], [`LSB_SCAN_BYTES`],
//! [`MAX_FINDINGS`]) and every offset read from the input is bounds-checked,
//! so a hostile file is analysed rather than trusted.

use std::ops::Range;

/// Largest input the scans look at: 64 MiB. Offsets stay absolute, but data
/// beyond this limit is not examined.
pub const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;
/// Largest sample the LSB analysis and bit-plane helpers look at: 4 MiB.
pub const LSB_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// Most findings [`analyze`] returns.
pub const MAX_FINDINGS: usize = 256;
/// Longest decoded hidden message kept, in bytes.
pub const MAX_DECODED_TEXT: usize = 4096;

/// Window size of the high-entropy region scan.
const ENTROPY_WINDOW: usize = 4096;
/// A window at or above this entropy (bits per byte) counts as high.
const MIN_HIGH_ENTROPY: f64 = 7.5;
/// Shortest high-entropy region reported.
const MIN_HIGH_ENTROPY_LEN: usize = 4096;
/// Most high-entropy regions reported per scanned range.
const MAX_ENTROPY_REGIONS: usize = 16;
/// Bytes sampled for the entropy of a trailing region.
const ENTROPY_SAMPLE: usize = 1024 * 1024;
/// JPEG comment segments longer than this are reported.
const JPEG_MAX_COMMENT: usize = 512;
/// PNG text chunks longer than this are reported.
const PNG_MAX_TEXT: usize = 1024;
/// Most chunks inspected after a PNG IEND.
const MAX_CHUNKS_AFTER_IEND: usize = 8;
/// Most polyglot findings reported.
const MAX_POLYGLOT_HITS: usize = 8;
/// Bytes scanned from each end for polyglot magics.
const POLYGLOT_SCAN_BYTES: usize = 8 * 1024 * 1024;
/// Fewest bytes LSB analysis needs to say anything.
const LSB_MIN_SAMPLES: usize = 1024;
/// Chi-square survival at which LSB pairs are reported as anomalous.
const P_LSB_MEDIUM: f64 = 0.90;
/// Chi-square survival at which the LSB anomaly is reported with high confidence.
const P_LSB_HIGH: f64 = 0.99;
/// Most text lines the whitespace encoder inspects.
const MAX_TEXT_LINES: usize = 1_000_000;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1A\n";

/// How strongly a finding is supported by the observed data.
///
/// Even [`Confidence::High`] means "strong heuristic evidence", not proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Indirect or weak evidence, easily explained by a normal file.
    Low,
    /// A structure or statistic that is worth investigating.
    Medium,
    /// A strong indicator, such as a complete archive after a declared end.
    High,
}

impl Confidence {
    /// Short lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// What kind of hiding place a [`Finding`] describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingKind {
    /// Bytes after the declared end of a known container.
    TrailingData,
    /// A complete archive appended after the declared end.
    AppendedArchive,
    /// A second end marker, or a chunk after the end marker.
    MultipleEndMarkers,
    /// Metadata that is oversized or carries non-text data.
    SuspiciousMetadata,
    /// A header-declared size that disagrees with the file.
    SizeMismatch,
    /// LSB statistics consistent with sequential LSB embedding.
    LsbAnomaly,
    /// Zero-width or Unicode tag characters carrying hidden bits.
    ZeroWidthText,
    /// Trailing whitespace encoding bits line by line.
    WhitespaceText,
    /// One file that is a valid container of two formats.
    Polyglot,
    /// A high-entropy region inside otherwise structured data.
    HighEntropyRegion,
    /// An archive signature embedded inside another file.
    EmbeddedArchive,
}

impl FindingKind {
    /// Every kind, in enum order.
    pub const ALL: [FindingKind; 11] = [
        FindingKind::TrailingData,
        FindingKind::AppendedArchive,
        FindingKind::MultipleEndMarkers,
        FindingKind::SuspiciousMetadata,
        FindingKind::SizeMismatch,
        FindingKind::LsbAnomaly,
        FindingKind::ZeroWidthText,
        FindingKind::WhitespaceText,
        FindingKind::Polyglot,
        FindingKind::HighEntropyRegion,
        FindingKind::EmbeddedArchive,
    ];

    /// Short lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            FindingKind::TrailingData => "trailing data",
            FindingKind::AppendedArchive => "appended archive",
            FindingKind::MultipleEndMarkers => "multiple end markers",
            FindingKind::SuspiciousMetadata => "suspicious metadata",
            FindingKind::SizeMismatch => "size mismatch",
            FindingKind::LsbAnomaly => "LSB anomaly",
            FindingKind::ZeroWidthText => "zero-width text",
            FindingKind::WhitespaceText => "whitespace text",
            FindingKind::Polyglot => "polyglot",
            FindingKind::HighEntropyRegion => "high-entropy region",
            FindingKind::EmbeddedArchive => "embedded archive",
        }
    }
}

/// One heuristic observation: what was seen, where, and how strong it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    /// Offset from the start of the analysed input.
    pub offset: usize,
    /// Length of the region the finding covers, in bytes.
    pub length: usize,
    pub confidence: Confidence,
    /// One-line human-readable summary.
    pub description: String,
    /// Named values supporting the finding, in the order they were found.
    pub details: Vec<(String, String)>,
}

impl Finding {
    fn new(
        kind: FindingKind,
        offset: usize,
        length: usize,
        confidence: Confidence,
        description: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            offset,
            length,
            confidence,
            description: description.into(),
            details: Vec::new(),
        }
    }

    fn with_details<K, V>(mut self, details: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.details = details
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect();
        self
    }

    /// Value of the first detail named `name`.
    pub fn detail(&self, name: &str) -> Option<&str> {
        self.details
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Shannon entropy of `bytes` in bits per byte, from 0 (constant input) to 8
/// (uniformly distributed bytes). Empty input has entropy 0.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    let length = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

/// Statistics from the LSB analysis of a sample.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LsbStats {
    /// Bytes examined (at most [`LSB_SCAN_BYTES`]).
    pub samples: usize,
    /// Westfeld-Pfitzmann chi-square over value pairs `(2k, 2k+1)`.
    pub chi_square: f64,
    /// Degrees of freedom: contributing pairs minus one.
    pub degrees_of_freedom: usize,
    /// Survival probability of the chi-square statistic. Near 1 the pairs are
    /// equalized, which sequential LSB embedding produces; natural images
    /// usually give a value near 0.
    pub p_value: f64,
    /// Excess of regular over singular groups in the RS-style test, averaged
    /// over a mask and its inverse. Near 0 means the LSB plane looks random.
    pub rs_ratio: f64,
}

/// Run the chi-square pair attack and an RS-style test over the first
/// [`LSB_SCAN_BYTES`] bytes.
///
/// The pair attack assumes a naturally skewed histogram: uniformly random data
/// (already compressed or encrypted) has equalized pairs too and scores high,
/// so a high `p_value` on such data is a false positive, not evidence.
pub fn lsb_analysis(data: &[u8]) -> LsbStats {
    let sample = &data[..data.len().min(LSB_SCAN_BYTES)];
    let mut counts = [0usize; 256];
    for &byte in sample {
        counts[byte as usize] += 1;
    }
    let mut chi_square = 0.0;
    let mut pairs = 0usize;
    for pair in 0..128 {
        let even = counts[pair * 2];
        let odd = counts[pair * 2 + 1];
        let total = even + odd;
        if total > 0 {
            let difference = even as f64 - odd as f64;
            chi_square += difference * difference / total as f64;
            pairs += 1;
        }
    }
    let degrees_of_freedom = pairs.saturating_sub(1);
    LsbStats {
        samples: sample.len(),
        chi_square,
        degrees_of_freedom,
        p_value: chi_square_survival(chi_square, degrees_of_freedom),
        rs_ratio: rs_ratio(sample),
    }
}

/// One bit per input byte, from bit plane `bit` (0 is the least significant
/// bit). Returns an empty vector for `bit > 7`, and examines at most
/// [`LSB_SCAN_BYTES`].
pub fn extract_lsb(data: &[u8], bit: u8) -> Vec<u8> {
    if bit > 7 {
        return Vec::new();
    }
    data.iter()
        .take(LSB_SCAN_BYTES)
        .map(|&byte| (byte >> bit) & 1)
        .collect()
}

/// Shannon entropy of bit plane `bit` in bits per bit, from 0 (every bit the
/// same) to 1 (evenly mixed). Returns 0 for `bit > 7` and empty input, and
/// examines at most [`LSB_SCAN_BYTES`].
pub fn bit_plane_entropy(data: &[u8], bit: u8) -> f64 {
    if bit > 7 {
        return 0.0;
    }
    let sample = &data[..data.len().min(LSB_SCAN_BYTES)];
    if sample.is_empty() {
        return 0.0;
    }
    let ones = sample
        .iter()
        .filter(|&&byte| (byte >> bit) & 1 == 1)
        .count();
    binary_entropy(ones, sample.len() - ones)
}

/// Shannon entropy of the least-significant-bit plane in bits per bit: near 1
/// when the LSBs look random, which both natural images and LSB embedding
/// produce, so it is a supporting statistic rather than a verdict.
pub fn lsb_entropy(data: &[u8]) -> f64 {
    bit_plane_entropy(data, 0)
}

fn binary_entropy(ones: usize, zeros: usize) -> f64 {
    let total = (ones + zeros) as f64;
    if total == 0.0 {
        return 0.0;
    }
    let mut value = 0.0;
    for count in [ones, zeros] {
        if count > 0 {
            let probability = count as f64 / total;
            value -= probability * probability.log2();
        }
    }
    value
}

/// LSB statistics of one image or audio payload.
#[derive(Clone, Debug, PartialEq)]
pub struct PayloadLsb {
    /// What the payload is, such as `"BMP pixel data"` or `"WAV audio data"`.
    pub kind: &'static str,
    /// Offset of the payload from the start of the analysed input.
    pub offset: usize,
    /// Length of the payload in bytes.
    pub length: usize,
    /// Bytes examined, at most [`LSB_SCAN_BYTES`].
    pub samples: usize,
    /// Whether the payload is uncompressed, so its LSB statistics are
    /// meaningful rather than an artefact of compression.
    pub raw: bool,
    /// Entropy of the LSB plane in bits per bit.
    pub lsb_entropy: f64,
    /// Entropy of every bit plane, plane 0 (LSB) first, in bits per bit.
    pub plane_entropy: [f64; 8],
    /// Westfeld-Pfitzmann chi-square survival over value pairs.
    pub p_value: f64,
    /// Excess of regular over singular groups in the RS-style test.
    pub rs_ratio: f64,
}

/// The LSB statistics of every image and audio payload in `data`, in the
/// order the payloads appear. Payloads shorter than [`LSB_SCAN_BYTES`] are
/// sampled whole, longer ones at their start.
pub fn payload_lsb(data: &[u8]) -> Vec<PayloadLsb> {
    payload_ranges(data)
        .into_iter()
        .filter_map(|payload| {
            let slice = data.get(payload.range.clone())?;
            if slice.len() < LSB_MIN_SAMPLES {
                return None;
            }
            let sample = &slice[..slice.len().min(LSB_SCAN_BYTES)];
            let stats = lsb_analysis(sample);
            let plane_entropy: [f64; 8] =
                std::array::from_fn(|bit| bit_plane_entropy(sample, bit as u8));
            Some(PayloadLsb {
                kind: payload.kind,
                offset: payload.range.start,
                length: slice.len(),
                samples: sample.len(),
                raw: payload.raw,
                lsb_entropy: plane_entropy[0],
                plane_entropy,
                p_value: stats.p_value,
                rs_ratio: stats.rs_ratio,
            })
        })
        .collect()
}

/// All eight bit planes of `data`, plane 0 being the least significant bit.
/// Each plane holds one 0/1 byte per input byte, and at most [`LSB_SCAN_BYTES`]
/// input bytes are examined.
pub fn lsb_bit_planes(data: &[u8]) -> [Vec<u8>; 8] {
    let sample = &data[..data.len().min(LSB_SCAN_BYTES)];
    let mut planes: [Vec<u8>; 8] = std::array::from_fn(|_| Vec::with_capacity(sample.len()));
    for &byte in sample {
        for (bit, plane) in planes.iter_mut().enumerate() {
            plane.push((byte >> bit) & 1);
        }
    }
    planes
}

/// Run every heuristic over `bytes` and return the findings sorted by offset
/// (then kind), at most [`MAX_FINDINGS`] of them.
///
/// The result is a set of hints, not a verdict: see the module documentation.
pub fn analyze(bytes: &[u8]) -> Vec<Finding> {
    let data = &bytes[..bytes.len().min(MAX_SCAN_BYTES)];
    let mut analyzer = Analyzer {
        data,
        findings: Vec::new(),
    };
    analyzer.run();
    analyzer
        .findings
        .sort_by_key(|finding| (finding.offset, finding.kind));
    analyzer.findings.truncate(MAX_FINDINGS);
    analyzer.findings
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

struct Analyzer<'a> {
    data: &'a [u8],
    findings: Vec<Finding>,
}

impl Analyzer<'_> {
    fn run(&mut self) {
        let info = inspect_container(self.data);
        let format = info.as_ref().map(|info| info.format);
        let mut entropy_ranges: Vec<Range<usize>> = Vec::new();
        if let Some(info) = info {
            self.check_trailing(&info);
            entropy_ranges = info.metadata_ranges;
            self.findings.extend(info.findings);
        }
        if format == Some(Format::Gzip) {
            self.check_gzip_isize();
        }
        if entropy_ranges.is_empty() && format.is_none() && is_text_like(self.data) {
            entropy_ranges.push(0..self.data.len());
        }
        self.check_high_entropy(&entropy_ranges);
        self.check_hidden_text();
        self.check_whitespace_text();
        self.check_polyglot();
        if !self.check_payload_lsb() {
            self.check_lsb();
        }
    }

    fn check_trailing(&mut self, info: &ContainerInfo) {
        let end = info.end.min(self.data.len());
        if end >= self.data.len() {
            return;
        }
        let region = &self.data[end..];
        if region.len() <= 16 && region.iter().all(|&byte| byte == 0) {
            return;
        }
        let sample = &region[..region.len().min(ENTROPY_SAMPLE)];
        let value = entropy(sample);
        let mut details = vec![
            ("format", info.format.name().to_string()),
            ("entropy", format!("{value:.3}")),
        ];
        if region.len() > sample.len() {
            details.push(("entropy_sample", sample.len().to_string()));
        }
        let confidence = if archive_signature(region).is_some() {
            Confidence::High
        } else if region.len() >= 256 {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        self.findings.push(
            Finding::new(
                FindingKind::TrailingData,
                end,
                region.len(),
                confidence,
                format!(
                    "{} bytes after the end of the {} data",
                    region.len(),
                    info.format.name()
                ),
            )
            .with_details(details),
        );

        if let Some(signature) = archive_signature(region) {
            self.findings.push(
                Finding::new(
                    FindingKind::EmbeddedArchive,
                    end,
                    region.len(),
                    Confidence::High,
                    format!(
                        "{signature} data after the end of the {} data",
                        info.format.name()
                    ),
                )
                .with_details([("signature", signature.to_string())]),
            );
            if is_complete_archive(region) {
                self.findings.push(
                    Finding::new(
                        FindingKind::AppendedArchive,
                        end,
                        region.len(),
                        Confidence::Medium,
                        format!(
                            "complete {signature} appended after the {} data",
                            info.format.name()
                        ),
                    )
                    .with_details([("signature", signature.to_string())]),
                );
            }
        } else if let Some(offset) = find_plausible_archive(region) {
            self.findings.push(Finding::new(
                FindingKind::EmbeddedArchive,
                end + offset,
                region.len() - offset,
                Confidence::Medium,
                format!(
                    "archive signature inside the {} trailer",
                    info.format.name()
                ),
            ));
        }
    }

    fn check_gzip_isize(&mut self) {
        let data = self.data;
        if data.len() < 18 {
            return;
        }
        // ISIZE covers only the last member, so concatenated members make the
        // comparison meaningless.
        if find_magic(data, &[0x1F, 0x8B, 0x08], 3, data.len().saturating_sub(18)).is_some() {
            return;
        }
        let Some(isize) = le_u32(data, data.len() - 4) else {
            return;
        };
        let isize = isize as usize;
        // Deflate can expand incompressible input by a few bytes per 16 KiB
        // block; anything beyond that is not explained by the stream itself.
        let slack = 1024 + (isize / 16384 + 1) * 5;
        if data.len() > isize.saturating_add(slack) {
            self.findings.push(
                Finding::new(
                    FindingKind::SizeMismatch,
                    data.len() - 4,
                    4,
                    Confidence::Low,
                    "gzip ISIZE is much smaller than the file",
                )
                .with_details([
                    ("isize", isize.to_string()),
                    ("file_size", data.len().to_string()),
                ]),
            );
        }
    }

    fn check_high_entropy(&mut self, ranges: &[Range<usize>]) {
        for range in ranges {
            let Some(slice) = self.data.get(range.clone()) else {
                continue;
            };
            for (offset, length, value) in high_entropy_regions(slice) {
                self.findings.push(
                    Finding::new(
                        FindingKind::HighEntropyRegion,
                        range.start + offset,
                        length,
                        Confidence::Medium,
                        "high-entropy region inside otherwise structured data",
                    )
                    .with_details([("entropy", format!("{value:.3}"))]),
                );
                if self.findings.len() >= MAX_FINDINGS {
                    return;
                }
            }
        }
    }

    fn check_hidden_text(&mut self) {
        let mut zero_run: Vec<(usize, u32)> = Vec::new();
        let mut tag_run: Vec<(usize, u32)> = Vec::new();
        let mut pos = 0;
        while pos < self.data.len() {
            let Some((codepoint, length)) = decode_utf8_at(self.data, pos) else {
                flush_runs(&mut self.findings, &mut zero_run, &mut tag_run);
                pos += 1;
                continue;
            };
            if is_zero_width(codepoint) {
                if !(pos == 0 && codepoint == 0xFEFF) {
                    flush_tag(&mut self.findings, &mut tag_run);
                    zero_run.push((pos, codepoint));
                }
            } else if is_tag_character(codepoint) {
                flush_zero(&mut self.findings, &mut zero_run);
                tag_run.push((pos, codepoint));
            } else {
                flush_runs(&mut self.findings, &mut zero_run, &mut tag_run);
            }
            pos += length;
        }
        flush_runs(&mut self.findings, &mut zero_run, &mut tag_run);
    }

    fn check_whitespace_text(&mut self) {
        if !is_text_like(self.data) {
            return;
        }
        // (start of the trailing whitespace, end of the line, spaces, tabs)
        let mut lines: Vec<(usize, usize, usize, usize)> = Vec::new();
        let mut pos = 0;
        while pos < self.data.len() && lines.len() < MAX_TEXT_LINES {
            let line_end = self.data[pos..]
                .iter()
                .position(|&byte| byte == b'\n')
                .map(|at| pos + at)
                .unwrap_or(self.data.len());
            let line = self.data[pos..line_end]
                .strip_suffix(b"\r")
                .unwrap_or(&self.data[pos..line_end]);
            let content_end = line
                .iter()
                .rposition(|&byte| byte != b' ' && byte != b'\t')
                .map(|at| at + 1)
                .unwrap_or(0);
            if content_end > 0 && content_end < line.len() {
                let whitespace = &line[content_end..];
                let spaces = whitespace.iter().filter(|&&byte| byte == b' ').count();
                let tabs = whitespace.iter().filter(|&&byte| byte == b'\t').count();
                if spaces + tabs == whitespace.len() {
                    lines.push((pos + content_end, pos + line.len(), spaces, tabs));
                }
            }
            pos = line_end + 1;
        }
        if lines.len() < 8 {
            return;
        }

        let candidates: [(&'static str, Vec<bool>); 2] = [
            (
                "tab presence",
                lines.iter().map(|&(_, _, _, tabs)| tabs > 0).collect(),
            ),
            (
                "length parity",
                lines
                    .iter()
                    .map(|&(_, _, spaces, tabs)| (spaces + tabs) % 2 == 1)
                    .collect(),
            ),
        ];
        let mut best: Option<(&'static str, String)> = None;
        for (source, bits) in candidates {
            if let Some(message) = decode_bits(&bits)
                && best
                    .as_ref()
                    .map(|(_, previous)| message.len() > previous.len())
                    .unwrap_or(true)
            {
                best = Some((source, message));
            }
        }
        let start = lines.first().map(|line| line.0).unwrap_or(0);
        let end = lines.last().map(|line| line.1).unwrap_or(start);
        if let Some((source, message)) = best {
            self.findings.push(
                Finding::new(
                    FindingKind::WhitespaceText,
                    start,
                    end.saturating_sub(start),
                    Confidence::High,
                    "trailing whitespace encodes a printable message",
                )
                .with_details([
                    ("lines", lines.len().to_string()),
                    ("source", source.to_string()),
                    ("message", message),
                ]),
            );
        } else if lines.len() >= 16 {
            let lengths: std::collections::HashSet<usize> = lines
                .iter()
                .map(|&(_, _, spaces, tabs)| spaces + tabs)
                .collect();
            if lengths.len() >= 2 {
                self.findings.push(
                    Finding::new(
                        FindingKind::WhitespaceText,
                        start,
                        end.saturating_sub(start),
                        Confidence::Medium,
                        "trailing whitespace varies in a way that can encode bits",
                    )
                    .with_details([("lines", lines.len().to_string())]),
                );
            }
        }
    }

    fn check_polyglot(&mut self) {
        let Some(first) = magic_at(self.data, 0) else {
            return;
        };
        let mut hits = 0;
        'outer: for range in polyglot_ranges(self.data) {
            for magic in MAGICS {
                if magic.name == first.name {
                    continue;
                }
                let mut from = range.start.max(1);
                while let Some(offset) = find_magic(self.data, magic.bytes, from, range.end) {
                    if plausible_magic(self.data, offset, magic) {
                        self.findings.push(
                            Finding::new(
                                FindingKind::Polyglot,
                                offset,
                                self.data.len().saturating_sub(offset),
                                Confidence::Medium,
                                format!(
                                    "{} at offset 0 and {} at offset {offset}",
                                    first.name, magic.name
                                ),
                            )
                            .with_details([
                                ("first", first.name.to_string()),
                                ("second", magic.name.to_string()),
                            ]),
                        );
                        hits += 1;
                        if hits >= MAX_POLYGLOT_HITS {
                            break 'outer;
                        }
                    }
                    from = offset + 1;
                }
            }
        }
    }

    fn check_payload_lsb(&mut self) -> bool {
        let mut reported = false;
        for payload in payload_lsb(self.data) {
            if !payload.raw || payload.samples < LSB_MIN_SAMPLES {
                continue;
            }
            let confidence = if payload.p_value >= P_LSB_HIGH {
                Confidence::High
            } else if payload.p_value >= P_LSB_MEDIUM {
                Confidence::Medium
            } else {
                continue;
            };
            self.findings.push(
                Finding::new(
                    FindingKind::LsbAnomaly,
                    payload.offset,
                    payload.length,
                    confidence,
                    format!(
                        "{} LSBs look equalized, as LSB embedding leaves them",
                        payload.kind
                    ),
                )
                .with_details([
                    ("payload", payload.kind.to_string()),
                    ("p_value", format!("{:.6}", payload.p_value)),
                    ("lsb_entropy", format!("{:.4}", payload.lsb_entropy)),
                    ("rs_ratio", format!("{:.4}", payload.rs_ratio)),
                    ("samples", payload.samples.to_string()),
                ]),
            );
            reported = true;
        }
        reported
    }

    fn check_lsb(&mut self) {
        if self.data.len() < LSB_MIN_SAMPLES || is_text_like(self.data) {
            return;
        }
        let stats = lsb_analysis(self.data);
        if stats.samples < LSB_MIN_SAMPLES {
            return;
        }
        let confidence = if stats.p_value >= P_LSB_HIGH {
            Confidence::High
        } else if stats.p_value >= P_LSB_MEDIUM {
            Confidence::Medium
        } else {
            return;
        };
        self.findings.push(
            Finding::new(
                FindingKind::LsbAnomaly,
                0,
                stats.samples,
                confidence,
                "LSB value pairs look equalized, as sequential LSB embedding leaves them",
            )
            .with_details([
                ("p_value", format!("{:.6}", stats.p_value)),
                ("chi_square", format!("{:.3}", stats.chi_square)),
                ("degrees_of_freedom", stats.degrees_of_freedom.to_string()),
                ("rs_ratio", format!("{:.4}", stats.rs_ratio)),
                ("samples", stats.samples.to_string()),
            ]),
        );
    }
}

// ---------------------------------------------------------------------------
// Container inspection
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Format {
    Png,
    Jpeg,
    Gif,
    Bmp,
    Riff,
    Zip,
    Pdf,
    Mp4,
    Elf,
    Pe,
    MachO,
    Gzip,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Format::Png => "PNG",
            Format::Jpeg => "JPEG",
            Format::Gif => "GIF",
            Format::Bmp => "BMP",
            Format::Riff => "RIFF",
            Format::Zip => "ZIP",
            Format::Pdf => "PDF",
            Format::Mp4 => "MP4",
            Format::Elf => "ELF",
            Format::Pe => "PE",
            Format::MachO => "Mach-O",
            Format::Gzip => "gzip",
        }
    }
}

/// What a container parser learned: where its data ends, which payload ranges
/// deserve an entropy scan, and findings noticed along the way.
struct ContainerInfo {
    format: Format,
    end: usize,
    metadata_ranges: Vec<Range<usize>>,
    findings: Vec<Finding>,
}

impl ContainerInfo {
    fn new(format: Format, end: usize) -> Self {
        Self {
            format,
            end,
            metadata_ranges: Vec::new(),
            findings: Vec::new(),
        }
    }
}

fn inspect_container(data: &[u8]) -> Option<ContainerInfo> {
    match detect_format(data)? {
        Format::Png => png_info(data),
        Format::Jpeg => jpeg_info(data),
        Format::Gif => gif_info(data),
        Format::Bmp => bmp_info(data),
        Format::Riff => riff_info(data),
        Format::Zip => zip_info(data),
        Format::Pdf => pdf_info(data),
        Format::Mp4 => mp4_info(data),
        Format::Elf => elf_info(data),
        Format::Pe => pe_info(data),
        Format::MachO => macho_info(data),
        Format::Gzip => gzip_info(data),
    }
}

fn detect_format(data: &[u8]) -> Option<Format> {
    if data.starts_with(PNG_SIGNATURE) {
        return Some(Format::Png);
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(Format::Jpeg);
    }
    if is_gif_header(data) {
        return Some(Format::Gif);
    }
    if data.len() >= 14
        && data.starts_with(b"BM")
        && le_u32(data, 2).is_some_and(|size| size == 0 || size >= 14)
    {
        return Some(Format::Bmp);
    }
    if data.len() >= 12
        && data.starts_with(b"RIFF")
        && (&data[8..12] == b"WAVE" || &data[8..12] == b"AVI ")
    {
        return Some(Format::Riff);
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return Some(Format::Zip);
    }
    if data.starts_with(b"%PDF-") {
        return Some(Format::Pdf);
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return Some(Format::Mp4);
    }
    if data.starts_with(b"\x7FELF") {
        return Some(Format::Elf);
    }
    if data.len() >= 0x40
        && data.starts_with(b"MZ")
        && let Some(offset) = le_u32(data, 0x3C)
    {
        let offset = offset as usize;
        if data
            .get(offset..offset.saturating_add(4))
            .is_some_and(|magic| magic == b"PE\0\0")
        {
            return Some(Format::Pe);
        }
    }
    if macho_kind(data).is_some() {
        return Some(Format::MachO);
    }
    if data.starts_with(&[0x1F, 0x8B, 0x08]) {
        return Some(Format::Gzip);
    }
    None
}

fn is_gif_header(data: &[u8]) -> bool {
    data.len() >= 6
        && data.starts_with(b"GIF8")
        && (b'7'..=b'9').contains(&data[4])
        && data[5] == b'a'
}

// ---------------------------------------------------------------------------
// PNG
// ---------------------------------------------------------------------------

fn png_info(data: &[u8]) -> Option<ContainerInfo> {
    if !data.starts_with(PNG_SIGNATURE) {
        return None;
    }
    let mut info = ContainerInfo::new(Format::Png, data.len());
    let mut pos = PNG_SIGNATURE.len();
    let mut iend = None;
    while pos + 12 <= data.len() {
        let Some(length) = be_u32(data, pos) else {
            break;
        };
        let length = length as usize;
        let Some(kind) = data.get(pos + 4..pos + 8) else {
            break;
        };
        let Ok(kind): Result<[u8; 4], _> = kind.try_into() else {
            break;
        };
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(length) else {
            break;
        };
        let Some(chunk_end) = data_end.checked_add(4) else {
            break;
        };
        if chunk_end > data.len() {
            break;
        }
        if &kind == b"IEND" {
            iend = Some(chunk_end);
            break;
        }
        match &kind {
            b"IDAT" => {}
            b"tEXt" | b"zTXt" | b"iTXt" => {
                let payload = data.get(data_start..data_end).unwrap_or(&[]);
                let mut reason: Option<&str> = None;
                if payload.len() > PNG_MAX_TEXT {
                    reason = Some("large text metadata");
                }
                match &kind {
                    b"tEXt" => {
                        if let Some(nul) = payload.iter().position(|&byte| byte == 0)
                            && !is_text_bytes(&payload[nul + 1..])
                        {
                            reason = Some("non-text tEXt payload");
                        }
                    }
                    b"iTXt" => {
                        if let Some(text) = itxt_text(payload)
                            && !is_text_bytes(text)
                        {
                            reason = Some("non-text iTXt payload");
                        }
                    }
                    _ => {}
                }
                if let Some(reason) = reason {
                    info.findings.push(
                        Finding::new(
                            FindingKind::SuspiciousMetadata,
                            pos,
                            chunk_end - pos,
                            Confidence::Medium,
                            format!("PNG {} chunk: {reason}", String::from_utf8_lossy(&kind)),
                        )
                        .with_details([
                            ("chunk", String::from_utf8_lossy(&kind).into_owned()),
                            ("payload_length", payload.len().to_string()),
                        ]),
                    );
                }
                if &kind != b"zTXt" {
                    info.metadata_ranges.push(data_start..data_end);
                }
                if let Some(signature) = archive_signature(payload) {
                    info.findings.push(
                        Finding::new(
                            FindingKind::EmbeddedArchive,
                            data_start,
                            payload.len(),
                            Confidence::High,
                            format!("{signature} data inside a PNG text chunk"),
                        )
                        .with_details([("signature", signature.to_string())]),
                    );
                }
            }
            _ => {}
        }
        pos = chunk_end;
    }
    let iend = iend?;
    info.end = iend;

    let mut after = iend;
    let mut count = 0;
    while count < MAX_CHUNKS_AFTER_IEND && after + 12 <= data.len() {
        let Some(length) = be_u32(data, after) else {
            break;
        };
        let length = length as usize;
        let Some(kind) = data.get(after + 4..after + 8) else {
            break;
        };
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            break;
        }
        let Some(end) = after
            .checked_add(12)
            .and_then(|end| end.checked_add(length))
        else {
            break;
        };
        if end > data.len() {
            break;
        }
        let description = if kind == b"IDAT" {
            "IDAT chunk after IEND".to_string()
        } else {
            format!("PNG chunk {} after IEND", String::from_utf8_lossy(kind))
        };
        info.findings.push(
            Finding::new(
                FindingKind::MultipleEndMarkers,
                after,
                end - after,
                Confidence::High,
                description,
            )
            .with_details([
                ("chunk", String::from_utf8_lossy(kind).into_owned()),
                ("payload_length", length.to_string()),
            ]),
        );
        after = end;
        count += 1;
    }
    Some(info)
}

/// The text of an iTXt chunk, when it is not compressed.
fn itxt_text(payload: &[u8]) -> Option<&[u8]> {
    let mut pos = payload.iter().position(|&byte| byte == 0)? + 1;
    let flag = *payload.get(pos)?;
    pos += 2; // compression flag and method
    pos += payload.get(pos..)?.iter().position(|&byte| byte == 0)? + 1; // language
    pos += payload.get(pos..)?.iter().position(|&byte| byte == 0)? + 1; // translated keyword
    if flag != 0 {
        return None;
    }
    payload.get(pos..)
}

fn png_has_iend(data: &[u8]) -> bool {
    png_info(data).is_some()
}

// ---------------------------------------------------------------------------
// JPEG
// ---------------------------------------------------------------------------

fn jpeg_info(data: &[u8]) -> Option<ContainerInfo> {
    if !data.starts_with(&[0xFF, 0xD8]) {
        return None;
    }
    let mut info = ContainerInfo::new(Format::Jpeg, data.len());
    let mut pos = 2;
    let mut end = None;
    let mut scans = 0;
    'outer: while pos + 1 < data.len() {
        if data[pos] != 0xFF {
            pos += 1;
            continue;
        }
        let marker_start = pos;
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        let Some(&marker) = data.get(pos) else {
            break;
        };
        pos += 1;
        match marker {
            // Standalone markers carry no length.
            0x00 | 0x01 | 0xD0..=0xD7 => continue,
            0xD9 => {
                end = Some(pos);
                break;
            }
            0xD8 => continue,
            0xDA => {
                let Some(length) = be_u16(data, pos) else {
                    break;
                };
                let length = length as usize;
                if length < 2 {
                    break;
                }
                let Some(scan_start) = pos.checked_add(length) else {
                    break;
                };
                if scan_start > data.len() {
                    break;
                }
                pos = scan_start;
                scans += 1;
                if scans > 1000 {
                    break;
                }
                while pos + 1 < data.len() {
                    if data[pos] != 0xFF {
                        pos += 1;
                        continue;
                    }
                    let next = data[pos + 1];
                    if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                        pos += 2;
                        continue;
                    }
                    if next == 0xD9 {
                        end = Some(pos + 2);
                        break 'outer;
                    }
                    continue 'outer;
                }
            }
            _ => {
                let Some(length) = be_u16(data, pos) else {
                    break;
                };
                let length = length as usize;
                if length < 2 {
                    break;
                }
                let Some(segment_end) = pos.checked_add(length) else {
                    break;
                };
                if segment_end > data.len() {
                    break;
                }
                if marker == 0xFE {
                    let payload_length = length - 2;
                    if payload_length > JPEG_MAX_COMMENT {
                        info.findings.push(
                            Finding::new(
                                FindingKind::SuspiciousMetadata,
                                marker_start,
                                segment_end - marker_start,
                                Confidence::Medium,
                                format!("JPEG comment segment of {payload_length} bytes"),
                            )
                            .with_details([
                                ("marker", "COM".to_string()),
                                ("payload_length", payload_length.to_string()),
                            ]),
                        );
                    }
                    info.metadata_ranges.push(pos + 2..segment_end);
                } else if (0xE0..=0xEF).contains(&marker) {
                    info.metadata_ranges.push(pos + 2..segment_end);
                }
                pos = segment_end;
            }
        }
    }
    let end = match end {
        Some(end) => end,
        None => data
            .windows(2)
            .rposition(|pair| pair[0] == 0xFF && pair[1] == 0xD9)
            .map(|at| at + 2)?,
    };
    info.end = end;
    if let Some(offset) = find_magic(data, &[0xFF, 0xD8, 0xFF], end, data.len()) {
        info.findings.push(Finding::new(
            FindingKind::MultipleEndMarkers,
            offset,
            3,
            Confidence::Medium,
            "second JPEG start-of-image marker after the end of the first image",
        ));
    }
    Some(info)
}

// ---------------------------------------------------------------------------
// GIF
// ---------------------------------------------------------------------------

fn gif_info(data: &[u8]) -> Option<ContainerInfo> {
    if !is_gif_header(data) {
        return None;
    }
    let mut info = ContainerInfo::new(Format::Gif, data.len());
    let end = gif_end(data)?;
    info.end = end;
    Some(info)
}

fn gif_end(data: &[u8]) -> Option<usize> {
    if data.len() < 13 {
        return None;
    }
    let packed = data[10];
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        let size = 3usize << ((packed & 0x07) + 1);
        pos = pos.checked_add(size)?;
    }
    for _ in 0..1_000_000 {
        let block = *data.get(pos)?;
        match block {
            0x3B => return Some(pos + 1),
            0x2C => {
                // Image descriptor: 9 bytes, an optional local colour table,
                // the LZW minimum code size and the data sub-blocks.
                let descriptor = data.get(pos..pos.checked_add(10)?)?;
                let packed = descriptor[9];
                pos = pos.checked_add(10)?;
                if packed & 0x80 != 0 {
                    let size = 3usize << ((packed & 0x07) + 1);
                    pos = pos.checked_add(size)?;
                }
                pos = pos.checked_add(1)?; // LZW minimum code size
                pos = skip_gif_sub_blocks(data, pos)?;
            }
            0x21 => {
                pos = pos.checked_add(2)?; // introducer and label
                // The plain text and application extensions have a fixed
                // header before their sub-blocks.
                match data.get(pos - 1)? {
                    0x01 => pos = pos.checked_add(12)?,
                    0xFF => pos = pos.checked_add(11)?,
                    _ => {}
                }
                pos = skip_gif_sub_blocks(data, pos)?;
            }
            _ => return None,
        }
    }
    None
}

fn skip_gif_sub_blocks(data: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..1_000_000 {
        let size = *data.get(pos)? as usize;
        pos += 1;
        if size == 0 {
            return Some(pos);
        }
        pos = pos.checked_add(size)?;
        if pos > data.len() {
            return None;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// BMP and RIFF
// ---------------------------------------------------------------------------

fn bmp_info(data: &[u8]) -> Option<ContainerInfo> {
    if data.len() < 14 || !data.starts_with(b"BM") {
        return None;
    }
    let declared = le_u32(data, 2)? as usize;
    let mut info = ContainerInfo::new(Format::Bmp, data.len());
    if declared >= 14 && declared <= data.len() {
        info.end = declared;
        if declared < data.len() {
            info.findings.push(
                Finding::new(
                    FindingKind::SizeMismatch,
                    2,
                    4,
                    Confidence::Medium,
                    format!(
                        "BMP header declares {declared} bytes but the file is {} bytes",
                        data.len()
                    ),
                )
                .with_details([
                    ("declared", declared.to_string()),
                    ("actual", data.len().to_string()),
                ]),
            );
        }
    }
    Some(info)
}

fn riff_info(data: &[u8]) -> Option<ContainerInfo> {
    if data.len() < 12 || !data.starts_with(b"RIFF") {
        return None;
    }
    let declared_rest = le_u32(data, 4)? as usize;
    if declared_rest == u32::MAX as usize {
        // Streaming writers leave the size open.
        return Some(ContainerInfo::new(Format::Riff, data.len()));
    }
    let declared = declared_rest.checked_add(8)?;
    let mut info = ContainerInfo::new(Format::Riff, declared.min(data.len()));
    if declared < data.len() {
        info.findings.push(
            Finding::new(
                FindingKind::SizeMismatch,
                4,
                4,
                Confidence::Medium,
                format!(
                    "RIFF header declares {declared} bytes but the file is {} bytes",
                    data.len()
                ),
            )
            .with_details([
                ("declared", declared.to_string()),
                ("actual", data.len().to_string()),
            ]),
        );
    }
    Some(info)
}

// ---------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct ZipEocd {
    offset: usize,
    comment_len: usize,
    entries: u16,
    cd_size: u32,
    cd_offset: u32,
}

fn find_zip_eocds(data: &[u8]) -> Vec<ZipEocd> {
    let mut found = Vec::new();
    if data.len() < 22 {
        return found;
    }
    let start = data.len().saturating_sub(22 + 65535);
    let mut pos = start;
    while pos + 22 <= data.len() {
        if data.get(pos..pos + 4) == Some(&b"PK\x05\x06"[..]) {
            let comment_len = le_u16(data, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len <= data.len() {
                found.push(ZipEocd {
                    offset: pos,
                    comment_len,
                    entries: le_u16(data, pos + 10).unwrap_or(0),
                    cd_size: le_u32(data, pos + 12).unwrap_or(0),
                    cd_offset: le_u32(data, pos + 16).unwrap_or(0),
                });
            }
        }
        pos += 1;
    }
    found
}

fn zip_info(data: &[u8]) -> Option<ContainerInfo> {
    let mut info = ContainerInfo::new(Format::Zip, data.len());
    let eocds = find_zip_eocds(data);
    let Some(last) = eocds.last() else {
        return Some(info);
    };
    info.end = (last.offset + 22 + last.comment_len).min(data.len());

    for extra in eocds.iter().rev().skip(1).take(4) {
        info.findings.push(Finding::new(
            FindingKind::MultipleEndMarkers,
            extra.offset,
            22 + extra.comment_len,
            Confidence::Medium,
            "additional ZIP end-of-central-directory record",
        ));
    }

    if last.entries != 0xFFFF
        && last.cd_offset != u32::MAX
        && last.cd_size != u32::MAX
        && let Some(cd_end) = (last.cd_offset as usize).checked_add(last.cd_size as usize)
    {
        let consistent = if cd_end == last.offset {
            true
        } else if cd_end < last.offset {
            // A self-extracting stub before the archive shifts everything.
            let shift = last.offset - cd_end;
            data.get(shift..).is_some_and(|rest| {
                rest.starts_with(b"PK\x03\x04") || rest.starts_with(b"PK\x05\x06")
            })
        } else {
            false
        };
        if !consistent {
            info.findings.push(
                Finding::new(
                    FindingKind::SizeMismatch,
                    last.offset + 16,
                    4,
                    Confidence::Medium,
                    "ZIP central directory does not end at the EOCD record",
                )
                .with_details([
                    ("central_directory_offset", last.cd_offset.to_string()),
                    ("central_directory_size", last.cd_size.to_string()),
                    ("eocd_offset", last.offset.to_string()),
                ]),
            );
        }
    }
    Some(info)
}

// ---------------------------------------------------------------------------
// PDF and MP4
// ---------------------------------------------------------------------------

fn pdf_info(data: &[u8]) -> Option<ContainerInfo> {
    if !data.starts_with(b"%PDF-") {
        return None;
    }
    let mut info = ContainerInfo::new(Format::Pdf, data.len());
    if let Some(at) = data.windows(5).rposition(|window| window == b"%%EOF") {
        let mut end = at + 5;
        while end < data.len() && (data[end] == b'\r' || data[end] == b'\n') {
            end += 1;
        }
        info.end = end;
    }
    Some(info)
}

fn mp4_info(data: &[u8]) -> Option<ContainerInfo> {
    let mut info = ContainerInfo::new(Format::Mp4, data.len());
    let mut pos = 0;
    let mut last = 0;
    for _ in 0..1_000_000 {
        if pos + 8 > data.len() {
            break;
        }
        let size32 = be_u32(data, pos)?;
        let kind = data.get(pos + 4..pos + 8)?;
        if !kind
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        {
            break;
        }
        let (size, header) = match size32 {
            0 => {
                last = data.len();
                break;
            }
            1 => (be_u64(data, pos + 8)?, 16usize),
            size => (u64::from(size), 8usize),
        };
        if size < header as u64 {
            break;
        }
        let Ok(size) = usize::try_from(size) else {
            break;
        };
        let Some(end) = pos.checked_add(size) else {
            break;
        };
        if end > data.len() {
            break;
        }
        last = end;
        pos = end;
    }
    if last == 0 {
        return None;
    }
    info.end = last;
    Some(info)
}

// ---------------------------------------------------------------------------
// ELF, PE and Mach-O
// ---------------------------------------------------------------------------

fn elf_info(data: &[u8]) -> Option<ContainerInfo> {
    if data.len() < 52 || !data.starts_with(b"\x7FELF") {
        return None;
    }
    let class = *data.get(4)?;
    let big = *data.get(5)? == 2;
    let (shoff, shentsize, shnum, phoff, phentsize, phnum) = match class {
        1 => (
            read_u32(data, 0x20, big)? as u64,
            read_u16(data, 0x2E, big)? as u64,
            read_u16(data, 0x30, big)? as u64,
            read_u32(data, 0x1C, big)? as u64,
            read_u16(data, 0x2A, big)? as u64,
            read_u16(data, 0x2C, big)? as u64,
        ),
        2 => (
            read_u64(data, 0x28, big)?,
            read_u16(data, 0x3A, big)? as u64,
            read_u16(data, 0x3C, big)? as u64,
            read_u64(data, 0x20, big)?,
            read_u16(data, 0x36, big)? as u64,
            read_u16(data, 0x38, big)? as u64,
        ),
        _ => return None,
    };
    let mut extent = 0usize;
    if shoff > 0 && shentsize > 0 {
        let table = shoff.checked_add(shnum.checked_mul(shentsize)?)?;
        extent = extent.max(usize::try_from(table).ok()?);
    }
    if phoff > 0 && phentsize > 0 {
        let table = phoff.checked_add(phnum.checked_mul(phentsize)?)?;
        extent = extent.max(usize::try_from(table).ok()?);
    }
    let mut info = ContainerInfo::new(Format::Elf, data.len());
    if extent > 0 {
        info.end = extent.min(data.len());
    }
    Some(info)
}

fn pe_info(data: &[u8]) -> Option<ContainerInfo> {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return None;
    }
    let pe_offset = le_u32(data, 0x3C)? as usize;
    if !data
        .get(pe_offset..pe_offset.checked_add(4)?)
        .is_some_and(|magic| magic == b"PE\0\0")
    {
        return None;
    }
    let sections = le_u16(data, pe_offset + 6)? as usize;
    let optional_size = le_u16(data, pe_offset + 20)? as usize;
    let optional = pe_offset + 24;
    let mut extent = pe_offset + 24 + optional_size;
    if optional_size >= 64 {
        let headers = le_u32(data, optional + 60).unwrap_or(0) as usize;
        extent = extent.max(headers);
    }
    let table = optional + optional_size;
    for index in 0..sections.min(1024) {
        let entry = table + index * 40;
        if entry.checked_add(40)? > data.len() {
            break;
        }
        let raw_size = le_u32(data, entry + 16)? as usize;
        let raw_offset = le_u32(data, entry + 20)? as usize;
        extent = extent.max(raw_offset.saturating_add(raw_size));
    }
    let mut info = ContainerInfo::new(Format::Pe, data.len());
    info.end = extent.min(data.len());
    Some(info)
}

#[derive(Clone, Copy)]
struct MachoKind {
    big_endian: bool,
    is_64: bool,
    fat: bool,
    fat_64: bool,
}

fn macho_kind(data: &[u8]) -> Option<MachoKind> {
    let magic = data.get(..4)?;
    Some(match magic {
        [0xFE, 0xED, 0xFA, 0xCE] => MachoKind {
            big_endian: true,
            is_64: false,
            fat: false,
            fat_64: false,
        },
        [0xCE, 0xFA, 0xED, 0xFE] => MachoKind {
            big_endian: false,
            is_64: false,
            fat: false,
            fat_64: false,
        },
        [0xFE, 0xED, 0xFA, 0xCF] => MachoKind {
            big_endian: true,
            is_64: true,
            fat: false,
            fat_64: false,
        },
        [0xCF, 0xFA, 0xED, 0xFE] => MachoKind {
            big_endian: false,
            is_64: true,
            fat: false,
            fat_64: false,
        },
        [0xCA, 0xFE, 0xBA, 0xBE] => MachoKind {
            big_endian: true,
            is_64: false,
            fat: true,
            fat_64: false,
        },
        [0xBE, 0xBA, 0xFE, 0xCA] => MachoKind {
            big_endian: false,
            is_64: false,
            fat: true,
            fat_64: false,
        },
        [0xCA, 0xFE, 0xBA, 0xBF] => MachoKind {
            big_endian: true,
            is_64: false,
            fat: true,
            fat_64: true,
        },
        [0xBF, 0xBA, 0xFE, 0xCA] => MachoKind {
            big_endian: false,
            is_64: false,
            fat: true,
            fat_64: true,
        },
        _ => return None,
    })
}

fn macho_info(data: &[u8]) -> Option<ContainerInfo> {
    let kind = macho_kind(data)?;
    let big = kind.big_endian;
    let mut extent: usize;
    if kind.fat {
        let count = read_u32(data, 4, big)? as usize;
        let arch_size = if kind.fat_64 { 32 } else { 20 };
        extent = 8 + count.min(64) * arch_size;
        for index in 0..count.min(64) {
            let base = 8 + index * arch_size;
            let (offset, size) = if kind.fat_64 {
                (
                    read_u64(data, base + 8, big)? as usize,
                    read_u64(data, base + 16, big)? as usize,
                )
            } else {
                (
                    read_u32(data, base + 8, big)? as usize,
                    read_u32(data, base + 12, big)? as usize,
                )
            };
            extent = extent.max(offset.saturating_add(size));
        }
    } else {
        let header: usize = if kind.is_64 { 32 } else { 28 };
        let commands = read_u32(data, 16, big)? as usize;
        let commands_size = read_u32(data, 20, big)? as usize;
        extent = header.saturating_add(commands_size);
        let mut pos = header;
        for _ in 0..commands.min(4096) {
            let command = read_u32(data, pos, big)?;
            let command_size = read_u32(data, pos + 4, big)? as usize;
            if command_size < 8 || pos.checked_add(command_size)? > data.len() {
                break;
            }
            match command {
                0x1 => {
                    // LC_SEGMENT
                    let file_offset = read_u32(data, pos + 32, big)? as usize;
                    let file_size = read_u32(data, pos + 36, big)? as usize;
                    extent = extent.max(file_offset.saturating_add(file_size));
                }
                0x19 => {
                    // LC_SEGMENT_64
                    let file_offset = read_u64(data, pos + 40, big)? as usize;
                    let file_size = read_u64(data, pos + 48, big)? as usize;
                    extent = extent.max(file_offset.saturating_add(file_size));
                }
                0x2 => {
                    // LC_SYMTAB
                    let symbol_offset = read_u32(data, pos + 8, big)? as usize;
                    let symbols = read_u32(data, pos + 12, big)? as usize;
                    let string_offset = read_u32(data, pos + 16, big)? as usize;
                    let string_size = read_u32(data, pos + 20, big)? as usize;
                    let entry = if kind.is_64 { 16 } else { 12 };
                    extent = extent
                        .max(symbol_offset.saturating_add(symbols.saturating_mul(entry)))
                        .max(string_offset.saturating_add(string_size));
                }
                0x1D => {
                    // LC_CODE_SIGNATURE
                    let offset = read_u32(data, pos + 8, big)? as usize;
                    let size = read_u32(data, pos + 12, big)? as usize;
                    extent = extent.max(offset.saturating_add(size));
                }
                _ => {}
            }
            pos += command_size;
        }
    }
    let mut info = ContainerInfo::new(Format::MachO, data.len());
    if extent > 0 {
        info.end = extent.min(data.len());
    }
    Some(info)
}

// ---------------------------------------------------------------------------
// gzip
// ---------------------------------------------------------------------------

fn gzip_info(data: &[u8]) -> Option<ContainerInfo> {
    if !data.starts_with(&[0x1F, 0x8B, 0x08]) {
        return None;
    }
    Some(ContainerInfo::new(Format::Gzip, data.len()))
}

// ---------------------------------------------------------------------------
// Hidden text
// ---------------------------------------------------------------------------

fn is_zero_width(codepoint: u32) -> bool {
    matches!(codepoint, 0x200B | 0x200C | 0x200D | 0x2060 | 0xFEFF)
}

fn is_tag_character(codepoint: u32) -> bool {
    (0xE0000..=0xE007F).contains(&codepoint)
}

fn flush_zero(findings: &mut Vec<Finding>, run: &mut Vec<(usize, u32)>) {
    if let Some(finding) = zero_width_finding(run) {
        findings.push(finding);
    }
    run.clear();
}

fn flush_tag(findings: &mut Vec<Finding>, run: &mut Vec<(usize, u32)>) {
    if let Some(finding) = tag_finding(run) {
        findings.push(finding);
    }
    run.clear();
}

fn flush_runs(
    findings: &mut Vec<Finding>,
    zero_run: &mut Vec<(usize, u32)>,
    tag_run: &mut Vec<(usize, u32)>,
) {
    flush_zero(findings, zero_run);
    flush_tag(findings, tag_run);
}

fn zero_width_finding(run: &[(usize, u32)]) -> Option<Finding> {
    if run.len() < 8 {
        return None;
    }
    let start = run.first()?.0;
    let end = run.last()?.0 + utf8_len(run.last()?.1);
    let mut bits = Vec::new();
    let mut zeros = 0;
    let mut ones = 0;
    for &(_, codepoint) in run {
        match codepoint {
            0x200B => {
                bits.push(false);
                zeros += 1;
            }
            0x200C => {
                bits.push(true);
                ones += 1;
            }
            _ => {}
        }
    }
    let decoded = decode_bits(&bits);
    let mut details = vec![
        ("characters", run.len().to_string()),
        ("zero_width_space", zeros.to_string()),
        ("zero_width_non_joiner", ones.to_string()),
    ];
    if let Some(message) = decoded.as_deref() {
        details.push(("message", message.to_string()));
    }
    Some(
        Finding::new(
            FindingKind::ZeroWidthText,
            start,
            end - start,
            if decoded.is_some() {
                Confidence::High
            } else {
                Confidence::Medium
            },
            if decoded.is_some() {
                "zero-width characters encode a printable message"
            } else {
                "zero-width characters carry hidden bits"
            },
        )
        .with_details(details),
    )
}

fn tag_finding(run: &[(usize, u32)]) -> Option<Finding> {
    if run.len() < 2 {
        return None;
    }
    let start = run.first()?.0;
    let end = run.last()?.0 + utf8_len(run.last()?.1);
    let values: Vec<u8> = run
        .iter()
        .map(|&(_, codepoint)| (codepoint - 0xE0000) as u8)
        .collect();
    let decoded = if values.iter().all(|&byte| is_printable_byte(byte)) {
        Some(values.iter().map(|&byte| byte as char).collect::<String>())
    } else {
        None
    };
    let mut details = vec![("characters", run.len().to_string())];
    if let Some(message) = decoded.as_deref() {
        details.push(("message", message.to_string()));
    }
    Some(
        Finding::new(
            FindingKind::ZeroWidthText,
            start,
            end - start,
            if decoded.is_some() {
                Confidence::High
            } else {
                Confidence::Medium
            },
            if decoded.is_some() {
                "Unicode tag characters encode text"
            } else {
                "Unicode tag characters hide non-text values"
            },
        )
        .with_details(details),
    )
}

/// Decode bits, most significant first, into a string when every byte is
/// printable.
fn decode_bits(bits: &[bool]) -> Option<String> {
    if bits.len() < 8 {
        return None;
    }
    let mut bytes = Vec::new();
    for chunk in bits.chunks(8) {
        if chunk.len() < 8 || bytes.len() >= MAX_DECODED_TEXT {
            break;
        }
        let mut byte = 0u8;
        for &bit in chunk {
            byte = byte << 1 | u8::from(bit);
        }
        bytes.push(byte);
    }
    if bytes.iter().all(|&byte| is_printable_byte(byte)) {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        None
    }
}

fn is_printable_byte(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r' | b'\t') || (0x20..0x7F).contains(&byte)
}

fn decode_utf8_at(data: &[u8], pos: usize) -> Option<(u32, usize)> {
    let first = *data.get(pos)?;
    if first < 0x80 {
        return Some((u32::from(first), 1));
    }
    let length = match first {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let slice = data.get(pos..pos.checked_add(length)?)?;
    let text = std::str::from_utf8(slice).ok()?;
    Some((text.chars().next()? as u32, length))
}

fn utf8_len(codepoint: u32) -> usize {
    match codepoint {
        0..=0x7F => 1,
        0x80..=0x7FF => 2,
        0x800..=0xFFFF => 3,
        _ => 4,
    }
}

// ---------------------------------------------------------------------------
// Polyglots
// ---------------------------------------------------------------------------

struct Magic {
    bytes: &'static [u8],
    name: &'static str,
}

const MAGICS: &[Magic] = &[
    Magic {
        bytes: b"\x89PNG\r\n\x1A\n",
        name: "PNG",
    },
    Magic {
        bytes: b"\xFF\xD8\xFF",
        name: "JPEG",
    },
    Magic {
        bytes: b"GIF8",
        name: "GIF",
    },
    Magic {
        bytes: b"PK\x03\x04",
        name: "ZIP",
    },
    Magic {
        bytes: b"%PDF-",
        name: "PDF",
    },
    Magic {
        bytes: b"\x1F\x8B\x08",
        name: "gzip",
    },
    Magic {
        bytes: b"7z\xBC\xAF\x27\x1C",
        name: "7-Zip",
    },
    Magic {
        bytes: b"Rar!\x1A\x07",
        name: "RAR",
    },
    Magic {
        bytes: b"\x7FELF",
        name: "ELF",
    },
];

fn magic_at(data: &[u8], offset: usize) -> Option<&'static Magic> {
    MAGICS.iter().find(|magic| {
        data.get(offset..)
            .is_some_and(|rest| rest.starts_with(magic.bytes))
            && plausible_magic(data, offset, magic)
    })
}

fn plausible_magic(data: &[u8], offset: usize, magic: &Magic) -> bool {
    match magic.name {
        "PNG" => true,
        "JPEG" => data
            .get(offset + 3)
            .is_some_and(|&byte| (0xC0..=0xFE).contains(&byte)),
        "GIF" => {
            data.get(offset + 4)
                .is_some_and(|byte| (b'7'..=b'9').contains(byte))
                && data.get(offset + 5) == Some(&b'a')
        }
        "ZIP" => zip_header_plausible(data, offset),
        "PDF" => {
            data.get(offset + 5).is_some_and(u8::is_ascii_digit)
                && data.get(offset + 6) == Some(&b'.')
        }
        "gzip" => true,
        "7-Zip" | "RAR" => true,
        "ELF" => data
            .get(offset + 4)
            .is_some_and(|class| *class == 1 || *class == 2),
        _ => false,
    }
}

fn zip_header_plausible(data: &[u8], offset: usize) -> bool {
    if data
        .get(offset..offset + 4)
        .is_some_and(|magic| magic == b"PK\x05\x06")
    {
        return le_u16(data, offset + 20)
            .map(|comment| offset + 22 + comment as usize <= data.len())
            .unwrap_or(false);
    }
    if !data
        .get(offset..offset + 4)
        .is_some_and(|magic| magic == b"PK\x03\x04")
    {
        return false;
    }
    let Some(version) = le_u16(data, offset + 4) else {
        return false;
    };
    if version > 63 {
        return false;
    }
    let Some(method) = le_u16(data, offset + 8) else {
        return false;
    };
    if method > 99 {
        return false;
    }
    let Some(name_length) = le_u16(data, offset + 26) else {
        return false;
    };
    let name_length = name_length as usize;
    if name_length > 512 {
        return false;
    }
    let Some(name) = data.get(offset + 30..offset + 30 + name_length) else {
        return false;
    };
    name.iter().all(|&byte| byte >= 0x20 && byte != 0x7F)
}

fn polyglot_ranges(data: &[u8]) -> Vec<Range<usize>> {
    if data.len() <= POLYGLOT_SCAN_BYTES * 2 {
        std::iter::once(0..data.len()).collect()
    } else {
        vec![
            0..POLYGLOT_SCAN_BYTES,
            data.len() - POLYGLOT_SCAN_BYTES..data.len(),
        ]
    }
}

// ---------------------------------------------------------------------------
// Archives and entropy regions
// ---------------------------------------------------------------------------

fn archive_signature(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(PNG_SIGNATURE) {
        Some("PNG")
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        Some("ZIP")
    } else if bytes.starts_with(b"%PDF-") {
        Some("PDF")
    } else if bytes.starts_with(&[0x1F, 0x8B, 0x08]) {
        Some("gzip")
    } else if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        Some("7-Zip")
    } else if bytes.starts_with(b"Rar!\x1A\x07") {
        Some("RAR")
    } else {
        None
    }
}

fn is_complete_archive(bytes: &[u8]) -> bool {
    match archive_signature(bytes) {
        Some("ZIP") => !find_zip_eocds(bytes).is_empty(),
        Some("PNG") => png_has_iend(bytes),
        Some("PDF") => find_magic(bytes, b"%%EOF", 0, bytes.len()).is_some(),
        _ => false,
    }
}

fn find_plausible_archive(bytes: &[u8]) -> Option<usize> {
    for magic in MAGICS {
        if !matches!(magic.name, "ZIP" | "PNG" | "PDF" | "gzip") {
            continue;
        }
        let mut from = 1;
        while let Some(offset) = find_magic(bytes, magic.bytes, from, bytes.len()) {
            if plausible_magic(bytes, offset, magic) {
                return Some(offset);
            }
            from = offset + 1;
        }
    }
    None
}

fn high_entropy_regions(data: &[u8]) -> Vec<(usize, usize, f64)> {
    let mut regions = Vec::new();
    if data.len() < ENTROPY_WINDOW {
        return regions;
    }
    let mut start: Option<usize> = None;
    let mut sum = 0.0;
    let mut windows = 0usize;
    let mut pos = 0;
    while pos + ENTROPY_WINDOW <= data.len() {
        let value = entropy(&data[pos..pos + ENTROPY_WINDOW]);
        if value >= MIN_HIGH_ENTROPY {
            if start.is_none() {
                start = Some(pos);
                sum = 0.0;
                windows = 0;
            }
            sum += value;
            windows += 1;
        } else if let Some(begin) = start.take()
            && pos - begin >= MIN_HIGH_ENTROPY_LEN
        {
            regions.push((begin, pos - begin, sum / windows as f64));
            if regions.len() >= MAX_ENTROPY_REGIONS {
                return regions;
            }
        }
        pos += ENTROPY_WINDOW;
    }
    if let Some(begin) = start
        && pos - begin >= MIN_HIGH_ENTROPY_LEN
        && regions.len() < MAX_ENTROPY_REGIONS
    {
        regions.push((begin, pos - begin, sum / windows as f64));
    }
    regions
}

// ---------------------------------------------------------------------------
// Image and audio payloads
// ---------------------------------------------------------------------------

/// Most payloads taken from one container.
const MAX_PAYLOADS: usize = 64;

/// One image or audio payload inside a container.
struct Payload {
    kind: &'static str,
    range: Range<usize>,
    /// Uncompressed payloads have meaningful LSB statistics.
    raw: bool,
}

/// The payloads of the containers at the start of `data`: pixel or sound data
/// for images and audio, the coded data of compressed formats.
fn payload_ranges(data: &[u8]) -> Vec<Payload> {
    let mut payloads = Vec::new();
    if data.starts_with(PNG_SIGNATURE) {
        png_payloads(data, &mut payloads);
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        jpeg_payloads(data, &mut payloads);
    } else if is_gif_header(data) {
        gif_payloads(data, &mut payloads);
    } else if data.starts_with(b"BM") {
        bmp_payloads(data, &mut payloads);
    }
    if data.starts_with(b"RIFF") && data.get(8..12).is_some_and(|kind| kind == b"WAVE") {
        wav_payloads(data, &mut payloads);
    } else if data.starts_with(b"FORM")
        && (data.get(8..12).is_some_and(|kind| kind == b"AIFF")
            || data.get(8..12).is_some_and(|kind| kind == b"AIFC"))
    {
        aiff_payloads(data, &mut payloads);
    } else if data.starts_with(b".snd") {
        au_payloads(data, &mut payloads);
    }
    payloads
}

fn push_payload(payloads: &mut Vec<Payload>, payload: Payload) {
    if payloads.len() < MAX_PAYLOADS && !payload.range.is_empty() {
        payloads.push(payload);
    }
}

fn png_payloads(data: &[u8], payloads: &mut Vec<Payload>) {
    let mut pos = PNG_SIGNATURE.len();
    while pos + 12 <= data.len() && payloads.len() < MAX_PAYLOADS {
        let Some(length) = be_u32(data, pos).map(|length| length as usize) else {
            break;
        };
        let Some(kind) = data.get(pos + 4..pos + 8) else {
            break;
        };
        let Some(end) = pos.checked_add(12).and_then(|end| end.checked_add(length)) else {
            break;
        };
        if end > data.len() {
            break;
        }
        if kind == b"IDAT" {
            push_payload(
                payloads,
                Payload {
                    kind: "PNG image data",
                    range: pos + 8..pos + 8 + length,
                    raw: false,
                },
            );
        } else if kind == b"IEND" {
            break;
        }
        pos = end;
    }
}

fn jpeg_payloads(data: &[u8], payloads: &mut Vec<Payload>) {
    let mut pos = 2usize;
    while pos + 1 < data.len() {
        if data[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        let Some(&marker) = data.get(pos) else {
            break;
        };
        pos += 1;
        match marker {
            0x00 | 0x01 | 0xD0..=0xD7 => continue,
            0xD9 => break,
            0xDA => {
                let Some(length) = be_u16(data, pos).map(|length| length as usize) else {
                    break;
                };
                if length < 2 {
                    break;
                }
                let Some(start) = pos.checked_add(length) else {
                    break;
                };
                if start > data.len() {
                    break;
                }
                let end = find_magic(data, &[0xFF, 0xD9], start, data.len()).unwrap_or(data.len());
                push_payload(
                    payloads,
                    Payload {
                        kind: "JPEG scan data",
                        range: start..end,
                        raw: false,
                    },
                );
                break;
            }
            _ => {
                let Some(length) = be_u16(data, pos).map(|length| length as usize) else {
                    break;
                };
                if length < 2 {
                    break;
                }
                let Some(segment_end) = pos.checked_add(length) else {
                    break;
                };
                if segment_end > data.len() {
                    break;
                }
                pos = segment_end;
            }
        }
    }
}

fn gif_payloads(data: &[u8], payloads: &mut Vec<Payload>) {
    if data.len() < 13 {
        return;
    }
    let packed = data[10];
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        let Some(size) = gif_color_table_size(packed) else {
            return;
        };
        let Some(next) = pos.checked_add(size) else {
            return;
        };
        pos = next;
    }
    while pos < data.len() && payloads.len() < MAX_PAYLOADS {
        match data[pos] {
            0x3B => break,
            0x21 => {
                let Some(next) = pos.checked_add(2) else {
                    break;
                };
                let Some(next) = skip_gif_sub_blocks(data, next) else {
                    break;
                };
                pos = next;
            }
            0x2C => {
                let Some(packed) = data.get(pos + 9).copied() else {
                    break;
                };
                let Some(mut start) = pos.checked_add(10) else {
                    break;
                };
                if packed & 0x80 != 0 {
                    let Some(size) = gif_color_table_size(packed) else {
                        break;
                    };
                    let Some(next) = start.checked_add(size) else {
                        break;
                    };
                    start = next;
                }
                let Some(start) = start.checked_add(1) else {
                    break;
                };
                let Some(end) = skip_gif_sub_blocks(data, start) else {
                    break;
                };
                push_payload(
                    payloads,
                    Payload {
                        kind: "GIF image data",
                        range: start..end,
                        raw: false,
                    },
                );
                pos = end;
            }
            _ => break,
        }
    }
}

fn gif_color_table_size(packed: u8) -> Option<usize> {
    let colors = 1usize.checked_shl(u32::from(packed & 0x07) + 1)?;
    colors.checked_mul(3)
}

fn bmp_payloads(data: &[u8], payloads: &mut Vec<Payload>) {
    if data.len() < 14 {
        return;
    }
    let Some(pixel_offset) = le_u32(data, 10).map(|offset| offset as usize) else {
        return;
    };
    let declared = le_u32(data, 2)
        .map(|size| size as usize)
        .unwrap_or(data.len());
    let end = if declared >= 14 && declared <= data.len() {
        declared
    } else {
        data.len()
    };
    if pixel_offset >= end {
        return;
    }
    push_payload(
        payloads,
        Payload {
            kind: "BMP pixel data",
            range: pixel_offset..end,
            raw: true,
        },
    );
}

fn wav_payloads(data: &[u8], payloads: &mut Vec<Payload>) {
    let mut pos = 12usize;
    for _ in 0..1024 {
        if pos + 8 > data.len() || payloads.len() >= MAX_PAYLOADS {
            break;
        }
        let Some(size) = le_u32(data, pos + 4).map(|size| size as usize) else {
            break;
        };
        let start = pos + 8;
        let Some(end) = start.checked_add(size) else {
            break;
        };
        if data.get(pos..pos + 4).is_some_and(|kind| kind == b"data") {
            let end = end.min(data.len());
            push_payload(
                payloads,
                Payload {
                    kind: "WAV audio data",
                    range: start.min(end)..end,
                    raw: true,
                },
            );
        }
        if end > data.len() {
            break;
        }
        pos = end + (size & 1);
    }
}

fn aiff_payloads(data: &[u8], payloads: &mut Vec<Payload>) {
    let mut pos = 12usize;
    for _ in 0..1024 {
        if pos + 8 > data.len() || payloads.len() >= MAX_PAYLOADS {
            break;
        }
        let Some(size) = be_u32(data, pos + 4).map(|size| size as usize) else {
            break;
        };
        let start = pos + 8;
        let Some(end) = start.checked_add(size) else {
            break;
        };
        if end > data.len() {
            break;
        }
        if data.get(pos..pos + 4).is_some_and(|kind| kind == b"SSND") && size > 8 {
            let offset = be_u32(data, start).unwrap_or(0) as usize;
            let sound = start.saturating_add(8).saturating_add(offset);
            if sound < end {
                push_payload(
                    payloads,
                    Payload {
                        kind: "AIFF audio data",
                        range: sound..end,
                        raw: true,
                    },
                );
            }
        }
        pos = end + (size & 1);
    }
}

fn au_payloads(data: &[u8], payloads: &mut Vec<Payload>) {
    if data.len() < 24 {
        return;
    }
    let Some(offset) = be_u32(data, 4).map(|offset| offset as usize) else {
        return;
    };
    let size = be_u32(data, 8).map(|size| size as usize).unwrap_or(0);
    if offset >= data.len() {
        return;
    }
    let end = if size == 0 || size >= data.len() {
        data.len()
    } else {
        offset.saturating_add(size).min(data.len())
    };
    push_payload(
        payloads,
        Payload {
            kind: "AU audio data",
            range: offset..end,
            raw: true,
        },
    );
}

// ---------------------------------------------------------------------------
// LSB statistics
// ---------------------------------------------------------------------------

/// Simplified RS analysis: groups of four bytes, a `[0,1,0,1]` mask and its
/// inverse, and the excess of regular over singular groups. A natural image
/// has a positive excess; a randomized LSB plane has about none.
fn rs_ratio(data: &[u8]) -> f64 {
    const MASK: [u8; 4] = [0, 1, 0, 1];
    let mut regular = 0i64;
    let mut singular = 0i64;
    let mut regular_inverse = 0i64;
    let mut singular_inverse = 0i64;
    let mut groups = 0i64;
    for group in data.chunks_exact(4) {
        let original = smoothness(group);
        let flipped = smoothness(&flip_group(group, &MASK, true));
        let flipped_inverse = smoothness(&flip_group(group, &MASK, false));
        if flipped > original {
            regular += 1;
        } else if flipped < original {
            singular += 1;
        }
        if flipped_inverse > original {
            regular_inverse += 1;
        } else if flipped_inverse < original {
            singular_inverse += 1;
        }
        groups += 1;
    }
    if groups == 0 {
        return 0.0;
    }
    let excess = (regular - singular) as f64;
    let excess_inverse = (regular_inverse - singular_inverse) as f64;
    (excess + excess_inverse) / (2.0 * groups as f64)
}

fn smoothness(group: &[u8]) -> i64 {
    group
        .windows(2)
        .map(|pair| (i64::from(pair[0]) - i64::from(pair[1])).abs())
        .sum()
}

fn flip_group(group: &[u8], mask: &[u8; 4], positive: bool) -> [u8; 4] {
    let mut out = [0u8; 4];
    for index in 0..4 {
        out[index] = if mask[index] == 1 {
            if positive {
                group[index] ^ 1
            } else if group[index].is_multiple_of(2) {
                group[index].wrapping_sub(1)
            } else {
                group[index].wrapping_add(1)
            }
        } else {
            group[index]
        };
    }
    out
}

/// Survival probability `P(X > chi)` of a chi-square variable with `df`
/// degrees of freedom.
fn chi_square_survival(chi: f64, df: usize) -> f64 {
    if df == 0 || chi <= 0.0 {
        return 1.0;
    }
    upper_incomplete_gamma(df as f64 / 2.0, chi / 2.0)
}

/// Regularized upper incomplete gamma `Q(a, x)`.
fn upper_incomplete_gamma(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        1.0 - lower_gamma_series(a, x)
    } else {
        gamma_continued_fraction(a, x)
    }
}

fn lower_gamma_series(a: f64, x: f64) -> f64 {
    let mut sum = 1.0 / a;
    let mut term = sum;
    let mut n = a;
    for _ in 0..1000 {
        n += 1.0;
        term *= x / n;
        sum += term;
        if term.abs() < sum.abs() * 1e-15 {
            break;
        }
    }
    sum * (-x + a * x.ln() - ln_gamma(a)).exp()
}

fn gamma_continued_fraction(a: f64, x: f64) -> f64 {
    const TINY: f64 = 1e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for index in 1..1000 {
        let index = index as f64;
        let an = -index * (index - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-15 {
            break;
        }
    }
    (-x + a * x.ln() - ln_gamma(a)).exp() * h
}

fn ln_gamma(x: f64) -> f64 {
    const G: f64 = 7.0;
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        std::f64::consts::PI.ln() - (std::f64::consts::PI * x).sin().ln() - ln_gamma(1.0 - x)
    } else {
        let x = x - 1.0;
        let mut sum = C[0];
        let t = x + G + 0.5;
        for (index, &coefficient) in C.iter().enumerate().skip(1) {
            sum += coefficient / (x + index as f64);
        }
        0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + sum.ln()
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn find_magic(data: &[u8], magic: &[u8], from: usize, end: usize) -> Option<usize> {
    if magic.is_empty() {
        return None;
    }
    let end = end.min(data.len());
    if from >= end {
        return None;
    }
    let haystack = data.get(from..end)?;
    haystack
        .windows(magic.len())
        .position(|window| window == magic)
        .map(|at| from + at)
}

fn is_text_bytes(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| {
        matches!(byte, b'\t' | b'\n' | b'\r') || (0x20..0x7F).contains(&byte) || byte >= 0x80
    })
}

fn is_text_like(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(1024 * 1024)];
    if sample.is_empty() {
        return false;
    }
    if std::str::from_utf8(sample).is_ok() {
        return true;
    }
    let printable = sample
        .iter()
        .filter(|&&byte| matches!(byte, b'\t' | b'\n' | b'\r') || (0x20..0x7F).contains(&byte))
        .count();
    printable as f64 / sample.len() as f64 >= 0.9
}

fn read_u16(data: &[u8], offset: usize, big: bool) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    let array = [bytes[0], bytes[1]];
    Some(if big {
        u16::from_be_bytes(array)
    } else {
        u16::from_le_bytes(array)
    })
}

fn read_u32(data: &[u8], offset: usize, big: bool) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    let array = [bytes[0], bytes[1], bytes[2], bytes[3]];
    Some(if big {
        u32::from_be_bytes(array)
    } else {
        u32::from_le_bytes(array)
    })
}

fn read_u64(data: &[u8], offset: usize, big: bool) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    let array: [u8; 8] = bytes.try_into().ok()?;
    Some(if big {
        u64::from_be_bytes(array)
    } else {
        u64::from_le_bytes(array)
    })
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    read_u16(data, offset, true)
}

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    read_u32(data, offset, true)
}

fn be_u64(data: &[u8], offset: usize) -> Option<u64> {
    read_u64(data, offset, true)
}

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    read_u16(data, offset, false)
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    read_u32(data, offset, false)
}
