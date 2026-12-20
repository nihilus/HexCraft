//! Virtual sector overlays, like X-Ways' sector superimposition.
//!
//! An overlay splices replacement bytes over a range of a base image without
//! touching the base: a repaired partition table, a patched boot sector or a
//! decrypted region. Targets are byte ranges (sector-aligned by convention),
//! and overlapping targets are rejected, so a virtual offset maps to at most
//! one source byte. Overlay indices are stable until an entry is removed.
//!
//! The base image is never modified: [`OverlaySet::apply`] materializes a new
//! buffer with every overlay spliced in, and [`OverlaySet::redirect`] answers
//! where a given virtual offset really comes from.

use std::fmt;
use std::io;
use std::ops::Range;
use std::path::Path;

/// One replacement applied over `target` of the base image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectorOverlay {
    /// Byte range of the base image this overlay replaces.
    pub target: Range<u64>,
    /// Replacement bytes; only the first `target.len()` bytes are used.
    pub source: Vec<u8>,
    /// Human-readable origin, such as the sector file name.
    pub label: String,
}

impl SectorOverlay {
    /// Build an overlay from a target range, its replacement bytes and a
    /// label. No validation happens here; [`OverlaySet::add`] performs it.
    pub fn new(target: Range<u64>, source: impl Into<Vec<u8>>, label: impl Into<String>) -> Self {
        Self {
            target,
            source: source.into(),
            label: label.into(),
        }
    }

    /// Read a sector file and place its bytes at `target`. The label is the
    /// file name.
    ///
    /// The file may be shorter or longer than the target; [`OverlaySet::apply`]
    /// decides how much of it is used. An I/O error is returned if the file
    /// cannot be read.
    pub fn from_file(path: impl AsRef<Path>, target: Range<u64>) -> io::Result<Self> {
        let path = path.as_ref();
        let source = std::fs::read(path)?;
        let label = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        Ok(Self::new(target, source, label))
    }

    /// Number of bytes the target covers, whether or not the source holds
    /// that many.
    pub fn len(&self) -> u64 {
        self.target.end.saturating_sub(self.target.start)
    }

    /// Whether the target covers no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Why an overlay was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayError {
    /// `target.start >= target.end`.
    EmptyTarget,
    /// The overlay has no replacement bytes.
    EmptySource,
    /// The target ends past the image size the set was given.
    OutsideImage { end: u64, image_size: u64 },
    /// The target intersects the overlay at `index`.
    Overlap { index: usize },
}

impl fmt::Display for OverlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OverlayError::EmptyTarget => write!(f, "the overlay target is empty"),
            OverlayError::EmptySource => write!(f, "the overlay source is empty"),
            OverlayError::OutsideImage { end, image_size } => write!(
                f,
                "the overlay ends at {end}, past the image size {image_size}"
            ),
            OverlayError::Overlap { index } => {
                write!(f, "the overlay overlaps overlay {index}")
            }
        }
    }
}

impl std::error::Error for OverlayError {}

/// A set of non-overlapping overlays, applied in insertion order.
///
/// The set can optionally carry the image size; when it does, targets past
/// that size are rejected instead of silently clamped. Overlays are
/// identified by their index, which stays valid until an entry is removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverlaySet {
    overlays: Vec<SectorOverlay>,
    image_size: Option<u64>,
}

impl OverlaySet {
    /// An empty set with no image size, so any non-empty target is accepted.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty set that rejects targets past `size` bytes.
    pub fn with_image_size(size: u64) -> Self {
        Self {
            overlays: Vec::new(),
            image_size: Some(size),
        }
    }

    /// Build a set holding one overlay read from `path`.
    ///
    /// The file's bytes are placed at `target`; see
    /// [`SectorOverlay::from_file`]. Returns an error if the file cannot be
    /// read or the overlay is invalid (empty target or source).
    pub fn from_file(path: impl AsRef<Path>, target: Range<u64>) -> io::Result<Self> {
        let overlay = SectorOverlay::from_file(path, target)?;
        let mut set = Self::new();
        set.add(overlay)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(set)
    }

    /// The image size targets are restricted to, if one was set.
    pub fn image_size(&self) -> Option<u64> {
        self.image_size
    }

    /// Restrict (or unrestrict) targets to an image size. A size smaller than
    /// an existing overlay's end is refused.
    ///
    /// Pass `None` to lift the restriction. On error the set is unchanged.
    pub fn set_image_size(&mut self, size: Option<u64>) -> Result<(), OverlayError> {
        if let Some(image_size) = size
            && let Some(overlay) = self.overlays.iter().find(|o| o.target.end > image_size)
        {
            return Err(OverlayError::OutsideImage {
                end: overlay.target.end,
                image_size,
            });
        }
        self.image_size = size;
        Ok(())
    }

    /// Add an overlay and return its index.
    ///
    /// The source must be non-empty, the target non-empty and within the
    /// image size when one is set, and the target must not overlap an
    /// existing overlay.
    pub fn add(&mut self, overlay: SectorOverlay) -> Result<usize, OverlayError> {
        if overlay.target.start >= overlay.target.end {
            return Err(OverlayError::EmptyTarget);
        }
        if overlay.source.is_empty() {
            return Err(OverlayError::EmptySource);
        }
        if let Some(image_size) = self.image_size
            && overlay.target.end > image_size
        {
            return Err(OverlayError::OutsideImage {
                end: overlay.target.end,
                image_size,
            });
        }
        if let Some(index) = self.overlays.iter().position(|o| {
            o.target.start < overlay.target.end && overlay.target.start < o.target.end
        }) {
            return Err(OverlayError::Overlap { index });
        }
        self.overlays.push(overlay);
        Ok(self.overlays.len() - 1)
    }

    /// Remove the overlay at `index`, returning it. Later indices shift down.
    ///
    /// Returns `None` when `index` is out of range.
    pub fn remove(&mut self, index: usize) -> Option<SectorOverlay> {
        if index < self.overlays.len() {
            Some(self.overlays.remove(index))
        } else {
            None
        }
    }

    /// The overlays in application order.
    pub fn overlays(&self) -> &[SectorOverlay] {
        &self.overlays
    }

    /// Number of overlays in the set.
    pub fn len(&self) -> usize {
        self.overlays.len()
    }

    /// Whether the set holds no overlays.
    pub fn is_empty(&self) -> bool {
        self.overlays.is_empty()
    }

    /// The base image with every overlay spliced in, as a new buffer. Targets
    /// are clamped to the base length, and a short source leaves the rest of
    /// its target as the base had it.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::superimpose::{OverlaySet, SectorOverlay};
    ///
    /// let mut set = OverlaySet::with_image_size(8);
    /// set.add(SectorOverlay::new(2..4, [0xAA, 0xBB], "patch")).unwrap();
    /// assert_eq!(set.apply(&[0; 8]), [0, 0, 0xAA, 0xBB, 0, 0, 0, 0]);
    /// ```
    pub fn apply(&self, base: &[u8]) -> Vec<u8> {
        let mut image = base.to_vec();
        let len = image.len() as u64;
        for overlay in &self.overlays {
            let start = overlay.target.start.min(len);
            let end = overlay.target.end.min(len);
            if start >= end {
                continue;
            }
            let count = (end - start) as usize;
            let available = overlay.source.len().min(count);
            let start = start as usize;
            image[start..start + available].copy_from_slice(&overlay.source[..available]);
        }
        image
    }

    /// Map a virtual offset to `(overlay index, source offset)`, or `None`
    /// when no overlay covers it or the source is shorter than the target.
    ///
    /// Lets a reader fetch a byte from the overlay's source instead of the
    /// base image, without materializing the composed image.
    pub fn redirect(&self, offset: u64) -> Option<(usize, usize)> {
        for (index, overlay) in self.overlays.iter().enumerate() {
            if offset >= overlay.target.start && offset < overlay.target.end {
                let Ok(source_offset) = usize::try_from(offset - overlay.target.start) else {
                    continue;
                };
                return (source_offset < overlay.source.len()).then_some((index, source_offset));
            }
        }
        None
    }

    /// Merge another set's overlays into a copy of this one. Overlaps between
    /// the two sets are an error and leave the originals unchanged. The
    /// composed image size is the larger of the two when both have one.
    pub fn compose(&self, other: &OverlaySet) -> Result<OverlaySet, OverlayError> {
        let image_size = match (self.image_size, other.image_size) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        // A one-sided size must not invalidate overlays that were already
        // accepted by the unconstrained side.
        let image_size = match image_size {
            Some(size)
                if self.overlays.iter().any(|o| o.target.end > size)
                    || other.overlays.iter().any(|o| o.target.end > size) =>
            {
                None
            }
            other_size => other_size,
        };
        let mut composed = OverlaySet {
            overlays: self.overlays.clone(),
            image_size,
        };
        for overlay in &other.overlays {
            composed.add(overlay.clone())?;
        }
        Ok(composed)
    }
}
