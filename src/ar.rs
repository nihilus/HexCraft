//! `ar` archives, the container of static libraries (`.a`, `.lib`), in their
//! GNU, BSD and Darwin forms. Member data is located, not copied.

use std::fmt;
use std::ops::Range;

pub const MAGIC: &[u8; 8] = b"!<arch>\n";
const HEADER_BYTES: usize = 60;
/// Members kept from one archive.
const MAX_MEMBERS: usize = 100_000;
const MAX_NAME_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArError {
    NotArchive,
    /// A member header or its data does not fit the file.
    Corrupt(&'static str),
}

impl fmt::Display for ArError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArError::NotArchive => f.write_str("not an ar archive"),
            ArError::Corrupt(what) => write!(f, "damaged archive: {what}"),
        }
    }
}

impl std::error::Error for ArError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    /// Where the member's contents are in the archive.
    pub data: Range<usize>,
}

/// The members of an archive, without its symbol and name tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Archive {
    pub members: Vec<Member>,
}

impl Archive {
    pub fn parse(bytes: &[u8]) -> Result<Self, ArError> {
        if !bytes.starts_with(MAGIC) {
            return Err(ArError::NotArchive);
        }
        let mut members = Vec::new();
        // GNU ar keeps long names in a member of their own.
        let mut long_names: &[u8] = &[];
        let mut at = MAGIC.len();
        while at < bytes.len() && members.len() < MAX_MEMBERS {
            let header = bytes
                .get(at..at + HEADER_BYTES)
                .ok_or(ArError::Corrupt("member header"))?;
            if &header[58..] != b"`\n" {
                return Err(ArError::Corrupt("member header"));
            }
            let size = decimal(&header[48..58]).ok_or(ArError::Corrupt("member size"))?;
            let start = at + HEADER_BYTES;
            let end = start
                .checked_add(size)
                .filter(|&end| end <= bytes.len())
                .ok_or(ArError::Corrupt("member past the end"))?;
            // Members start at even offsets.
            at = end + (end & 1);

            let field = String::from_utf8_lossy(&header[..16]);
            let field = field.trim_end();
            let mut data = start..end;
            let name = if let Some(length) = field.strip_prefix("#1/") {
                // BSD: the name is the first bytes of the data.
                let length = length
                    .parse::<usize>()
                    .ok()
                    .filter(|&length| length <= size)
                    .ok_or(ArError::Corrupt("member name"))?;
                data.start += length;
                text_to_nul(&bytes[start..start + length])
            } else if field == "//" {
                long_names = &bytes[data];
                continue;
            } else if field == "/" || field == "/SYM64/" || field.starts_with("/<") {
                // Symbol tables; Microsoft names the newer ones `/<…>/`.
                continue;
            } else if let Some(offset) = field.strip_prefix('/') {
                let rest = offset
                    .parse()
                    .ok()
                    .and_then(|offset: usize| long_names.get(offset..))
                    .ok_or(ArError::Corrupt("member name"))?;
                // GNU ends a name with `/` and a newline, Microsoft with a NUL.
                let end = rest
                    .iter()
                    .take(MAX_NAME_BYTES)
                    .position(|&b| b == b'\n' || b == 0)
                    .unwrap_or(rest.len().min(MAX_NAME_BYTES));
                String::from_utf8_lossy(&rest[..end])
                    .trim_end_matches('/')
                    .to_string()
            } else {
                field.strip_suffix('/').unwrap_or(field).to_string()
            };
            if name.starts_with("__.SYMDEF") {
                continue;
            }
            // Darwin pads members with newlines up to a multiple of eight;
            // an object file says where it ends, so they do no harm.
            members.push(Member { name, data });
        }
        Ok(Self { members })
    }
}

fn decimal(field: &[u8]) -> Option<usize> {
    std::str::from_utf8(field).ok()?.trim().parse().ok()
}

fn text_to_nul(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
