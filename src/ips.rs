//! IPS and IPS32 patches: records of an offset, a length and the new bytes.

use std::fmt;

/// The longest run one record carries.
const RECORD_BYTES_MAX: usize = 0xFFFF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchFormat {
    /// 24-bit offsets, with the Lunar IPS extension for a shorter result.
    Ips,
    /// 32-bit offsets.
    Ips32,
}

/// What the two variants differ in.
struct Layout {
    header: &'static [u8],
    end: &'static [u8],
    offset_len: usize,
}

impl PatchFormat {
    fn layout(self) -> Layout {
        match self {
            PatchFormat::Ips => Layout {
                header: b"PATCH",
                end: b"EOF",
                offset_len: 3,
            },
            PatchFormat::Ips32 => Layout {
                header: b"IPS32",
                end: b"EEOF",
                offset_len: 4,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpsError {
    /// A difference lies past the last offset the format can name.
    OffsetTooLarge { offset: u64 },
    /// The modified file is shorter and the format has no way to say so.
    CannotTruncate,
}

impl fmt::Display for IpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpsError::OffsetTooLarge { offset } => write!(
                f,
                "a change at 0x{offset:X} is past what the patch format can address"
            ),
            IpsError::CannotTruncate => write!(
                f,
                "the modified file is shorter and this patch format cannot shorten a file"
            ),
        }
    }
}

impl std::error::Error for IpsError {}

/// The patch that turns `original` into `modified`.
///
/// # Errors
///
/// [`IpsError`] when the format cannot express the change.
pub fn create_patch(
    original: &[u8],
    modified: &[u8],
    format: PatchFormat,
) -> Result<Vec<u8>, IpsError> {
    let Layout {
        header,
        end,
        offset_len,
    } = format.layout();
    let offset_max = (1u64 << (8 * offset_len)) - 1;
    // A record at this offset would read as the end of the patch.
    let end_as_offset = end.iter().fold(0u64, |v, &byte| v << 8 | u64::from(byte));
    let differs = |at: usize| original.get(at) != Some(&modified[at]);
    let mut patch = header.to_vec();
    let mut at = 0;
    while at < modified.len() {
        if !differs(at) {
            at += 1;
            continue;
        }
        let mut run_end = at + 1;
        while run_end < modified.len() && differs(run_end) {
            run_end += 1;
        }
        while at < run_end {
            // Starting a byte early rewrites one that is unchanged or was
            // just written.
            let start = if at as u64 == end_as_offset {
                at - 1
            } else {
                at
            };
            let stop = run_end.min(start + RECORD_BYTES_MAX);
            if start as u64 > offset_max {
                return Err(IpsError::OffsetTooLarge {
                    offset: start as u64,
                });
            }
            patch.extend_from_slice(&(start as u64).to_be_bytes()[8 - offset_len..]);
            patch.extend_from_slice(&((stop - start) as u16).to_be_bytes());
            patch.extend_from_slice(&modified[start..stop]);
            at = stop;
        }
    }
    patch.extend_from_slice(end);
    if modified.len() < original.len() {
        let length = modified.len() as u64;
        if format != PatchFormat::Ips || length > offset_max {
            return Err(IpsError::CannotTruncate);
        }
        patch.extend_from_slice(&length.to_be_bytes()[8 - offset_len..]);
    }
    Ok(patch)
}
