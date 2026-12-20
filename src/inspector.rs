//! The data inspector: interpret the bytes at the cursor as numbers, times,
//! identifiers and text.
//!
//! [`inspect`] produces the flat, labelled [`InspectorRow`] list, while
//! [`interpretations`] produces typed [`Interpretation`] entries that the UI
//! can group by [`InterpretationKind`]. Both read at most the first 16 bytes,
//! try both byte orders where a value is endian-dependent, and simply leave
//! out the rows that need more bytes than are available, so a selection of any
//! length is safe.

/// One labelled interpretation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorRow {
    /// Name of the interpretation, such as `uint16 LE`.
    pub label: &'static str,
    /// The interpreted value, already formatted for display.
    pub value: String,
}

impl InspectorRow {
    fn new(label: &'static str, value: impl Into<String>) -> Self {
        Self {
            label,
            value: value.into(),
        }
    }
}

/// What an [`Interpretation`] shows, for grouping it in the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterpretationKind {
    /// Unsigned integers.
    Unsigned,
    /// Signed integers.
    Signed,
    /// 32- and 64-bit IEEE 754 floats.
    Float,
    /// A raw bit string.
    Bits,
    /// A big-endian bit field with its bit range.
    BitField,
    /// Timestamps in one of the many date formats.
    Date,
    /// Identifiers such as IPv4/IPv6 addresses and GUIDs.
    Identifier,
    /// Text previews in a given encoding.
    Text,
}

/// One entry of the WinHex-style interpretation list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interpretation {
    /// The group this entry belongs to.
    pub kind: InterpretationKind,
    /// Name of the interpretation, such as `uint32 LE`.
    pub label: &'static str,
    /// The interpreted value, already formatted for display.
    pub value: String,
}

impl Interpretation {
    fn new(kind: InterpretationKind, label: &'static str, value: impl Into<String>) -> Self {
        Self {
            kind,
            label,
            value: value.into(),
        }
    }
}

/// Interpret up to 16 bytes. Rows that need more bytes than are available are
/// left out.
///
/// # Example
///
/// ```
/// use hexcraft::inspector::inspect;
///
/// let rows = inspect(&[0x41, 0x42]);
/// assert!(rows.iter().any(|row| row.label == "uint16 LE" && row.value == "16961"));
/// assert!(rows.iter().any(|row| row.label == "uint16 BE" && row.value == "16706"));
/// ```
pub fn inspect(bytes: &[u8]) -> Vec<InspectorRow> {
    let mut rows = Vec::new();
    let Some(&b0) = bytes.first() else {
        return rows;
    };

    rows.push(InspectorRow::new("uint8", b0.to_string()));
    rows.push(InspectorRow::new("int8", (b0 as i8).to_string()));
    rows.push(InspectorRow::new("binary", format!("{b0:08b}")));
    rows.push(InspectorRow::new("char", format!("{:?}", b0 as char)));

    if bytes.len() >= 2 {
        let le = u16::from_le_bytes([bytes[0], bytes[1]]);
        let be = u16::from_be_bytes([bytes[0], bytes[1]]);
        rows.push(InspectorRow::new("uint16 LE", le.to_string()));
        rows.push(InspectorRow::new("uint16 BE", be.to_string()));
        rows.push(InspectorRow::new("int16 LE", (le as i16).to_string()));
        rows.push(InspectorRow::new("int16 BE", (be as i16).to_string()));
    }

    push_narrow_integers(
        &mut rows,
        bytes,
        3,
        ["uint24 LE", "uint24 BE", "int24 LE", "int24 BE"],
    );
    push_narrow_integers(
        &mut rows,
        bytes,
        6,
        ["uint48 LE", "uint48 BE", "int48 LE", "int48 BE"],
    );
    push_leb128(&mut rows, bytes);

    if bytes.len() >= 4 {
        let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let le = u32::from_le_bytes(arr);
        let be = u32::from_be_bytes(arr);
        rows.push(InspectorRow::new("uint32 LE", le.to_string()));
        rows.push(InspectorRow::new("uint32 BE", be.to_string()));
        rows.push(InspectorRow::new("int32 LE", (le as i32).to_string()));
        rows.push(InspectorRow::new("int32 BE", (be as i32).to_string()));
        rows.push(InspectorRow::new(
            "float32 LE",
            format_float32(f32::from_bits(le)),
        ));
        rows.push(InspectorRow::new(
            "float32 BE",
            format_float32(f32::from_bits(be)),
        ));
        rows.push(InspectorRow::new(
            "IPv4",
            format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
        ));
        rows.push(InspectorRow::new(
            "Unix time 32 LE",
            format_unix_time(i64::from(le)),
        ));
        rows.push(InspectorRow::new(
            "Unix time 32 BE",
            format_unix_time(i64::from(be)),
        ));
        rows.push(InspectorRow::new(
            "DOS date/time",
            format_dos_datetime(&bytes[..4]),
        ));
        rows.push(InspectorRow::new(
            "HFS+ time BE",
            format_unix_time(i64::from(be) - MAC_EPOCH_SECONDS),
        ));
    }

    if bytes.len() >= 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[..8]);
        let le = u64::from_le_bytes(arr);
        let be = u64::from_be_bytes(arr);
        rows.push(InspectorRow::new("uint64 LE", le.to_string()));
        rows.push(InspectorRow::new("uint64 BE", be.to_string()));
        rows.push(InspectorRow::new("int64 LE", (le as i64).to_string()));
        rows.push(InspectorRow::new("int64 BE", (be as i64).to_string()));
        rows.push(InspectorRow::new(
            "float64 LE",
            format_float(f64::from_bits(le)),
        ));
        rows.push(InspectorRow::new(
            "float64 BE",
            format_float(f64::from_bits(be)),
        ));
        rows.push(InspectorRow::new(
            "Unix time 64 LE",
            format_unix_time(le as i64),
        ));
        rows.push(InspectorRow::new("Windows FILETIME", format_filetime(le)));
        rows.push(InspectorRow::new(
            "Windows FILETIME BE",
            format_filetime(be),
        ));
        rows.push(InspectorRow::new(
            "OLE date",
            format_ole_date(f64::from_bits(le)),
        ));
        for (label, value) in [("Java time LE", le), ("Java time BE", be)] {
            rows.push(InspectorRow::new(
                label,
                format_unix_time((value as i64).div_euclid(1000)),
            ));
        }
        rows.push(InspectorRow::new(
            "APFS time LE",
            format_unix_time((le / 1_000_000_000) as i64),
        ));
        for (label, value) in [("Mac absolute time LE", le), ("Mac absolute time BE", be)] {
            rows.push(InspectorRow::new(
                label,
                format_mac_absolute(f64::from_bits(value)),
            ));
        }
        rows.push(InspectorRow::new("ANSI SQL time", format_sql_time(&arr)));
    }

    if bytes.len() >= 16 {
        rows.push(InspectorRow::new("GUID", format_guid(&bytes[..16])));
        rows.push(InspectorRow::new("IPv6", format_ipv6(&bytes[..16])));
    }

    // Every supported code page, both UTF-16 and UTF-32 byte orders included.
    for encoding in crate::encoding::TextEncoding::ALL {
        rows.push(InspectorRow::new(
            encoding.label(),
            text_preview(bytes, encoding),
        ));
    }

    rows
}

/// Seconds from 1904, the HFS epoch, to 1970.
const MAC_EPOCH_SECONDS: i64 = 2_082_844_800;
/// Seconds from 1970 to 2001, the Mac absolute time epoch.
const MAC_ABSOLUTE_EPOCH_SECONDS: f64 = 978_307_200.0;
/// Days from 1858-11-17, the ANSI SQL epoch, to 1970.
const SQL_EPOCH_DAYS: i64 = 40_587;

/// Unsigned and signed integers of `width` bytes in both byte orders, labelled
/// in the order uint LE, uint BE, int LE, int BE.
fn push_narrow_integers(
    rows: &mut Vec<InspectorRow>,
    bytes: &[u8],
    width: usize,
    labels: [&'static str; 4],
) {
    let Some(bytes) = bytes.get(..width) else {
        return;
    };
    let join = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
    let le = bytes.iter().rev().fold(0, join);
    let be = bytes.iter().fold(0, join);
    let shift = 64 - 8 * width;
    let signed = |value: u64| ((value << shift) as i64) >> shift;
    let values = [
        le.to_string(),
        be.to_string(),
        signed(le).to_string(),
        signed(be).to_string(),
    ];
    for (label, value) in labels.into_iter().zip(values) {
        rows.push(InspectorRow::new(label, value));
    }
}

/// Variable-length integers (LEB128), when one ends within the buffer.
fn push_leb128(rows: &mut Vec<InspectorRow>, bytes: &[u8]) {
    let Some(last) = bytes.iter().take(9).position(|&byte| byte & 0x80 == 0) else {
        return;
    };
    let length = last + 1;
    let value = bytes[..length]
        .iter()
        .rev()
        .fold(0u64, |value, &byte| value << 7 | u64::from(byte & 0x7F));
    let shift = 64 - 7 * length;
    let signed = ((value << shift) as i64) >> shift;
    rows.push(InspectorRow::new(
        "ULEB128",
        format!("{value} ({length} bytes)"),
    ));
    rows.push(InspectorRow::new(
        "SLEB128",
        format!("{signed} ({length} bytes)"),
    ));
}

fn format_mac_absolute(seconds: f64) -> String {
    if !seconds.is_finite() {
        return "invalid".to_string();
    }
    format_unix_time((seconds + MAC_ABSOLUTE_EPOCH_SECONDS).floor() as i64)
}

/// Days since 1858-11-17, then 100-microsecond units since midnight.
fn format_sql_time(bytes: &[u8; 8]) -> String {
    let days = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let units = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let seconds = (i64::from(days) - SQL_EPOCH_DAYS) * 86_400 + i64::from(units / 10_000);
    format_unix_time(seconds)
}

/// Interpret a selection in every WinHex-style data type: unsigned and
/// signed 8/16/32/64-bit integers in both byte orders, floats, doubles, GUID,
/// DOS and FAT date/time, OLE date, Unix time, FILETIME, a bit field and a bit
/// view, and ASCII, UTF-8 and UTF-16 LE text.
///
/// Rows that need more bytes than are available are left out, so any input
/// length is safe.
pub fn interpretations(bytes: &[u8]) -> Vec<Interpretation> {
    let mut rows = Vec::new();
    let Some(&first) = bytes.first() else {
        return rows;
    };

    rows.push(Interpretation::new(
        InterpretationKind::Unsigned,
        "uint8",
        first.to_string(),
    ));
    rows.push(Interpretation::new(
        InterpretationKind::Signed,
        "int8",
        (first as i8).to_string(),
    ));

    if bytes.len() >= 2 {
        let pair = [bytes[0], bytes[1]];
        let le = u16::from_le_bytes(pair);
        let be = u16::from_be_bytes(pair);
        rows.push(Interpretation::new(
            InterpretationKind::Unsigned,
            "uint16 LE",
            le.to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Unsigned,
            "uint16 BE",
            be.to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Signed,
            "int16 LE",
            (le as i16).to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Signed,
            "int16 BE",
            (be as i16).to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "FAT time",
            format_fat_time(le),
        ));
    }

    if bytes.len() >= 4 {
        let quad = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let le = u32::from_le_bytes(quad);
        let be = u32::from_be_bytes(quad);
        rows.push(Interpretation::new(
            InterpretationKind::Unsigned,
            "uint32 LE",
            le.to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Unsigned,
            "uint32 BE",
            be.to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Signed,
            "int32 LE",
            (le as i32).to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Signed,
            "int32 BE",
            (be as i32).to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Float,
            "float32 LE",
            format_float32(f32::from_bits(le)),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Float,
            "float32 BE",
            format_float32(f32::from_bits(be)),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Identifier,
            "IPv4",
            format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "DOS date/time",
            format_dos_datetime(&bytes[..4]),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "FAT date",
            format_fat_date(u16::from_le_bytes([bytes[2], bytes[3]])),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "Unix time 32 LE",
            format_unix_time(i64::from(le)),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "Unix time 32 BE",
            format_unix_time(i64::from(be)),
        ));
    }

    if bytes.len() >= 8 {
        let mut octet = [0u8; 8];
        octet.copy_from_slice(&bytes[..8]);
        let le = u64::from_le_bytes(octet);
        let be = u64::from_be_bytes(octet);
        rows.push(Interpretation::new(
            InterpretationKind::Unsigned,
            "uint64 LE",
            le.to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Unsigned,
            "uint64 BE",
            be.to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Signed,
            "int64 LE",
            (le as i64).to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Signed,
            "int64 BE",
            (be as i64).to_string(),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Float,
            "float64 LE",
            format_float(f64::from_bits(le)),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Float,
            "float64 BE",
            format_float(f64::from_bits(be)),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "OLE date",
            format_ole_date(f64::from_bits(le)),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "Unix time 64 LE",
            format_unix_time(le as i64),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "Unix time 64 BE",
            format_unix_time(be as i64),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "FILETIME",
            format_filetime(le),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Date,
            "FILETIME BE",
            format_filetime(be),
        ));
    }

    if bytes.len() >= 16 {
        rows.push(Interpretation::new(
            InterpretationKind::Identifier,
            "GUID",
            format_guid(&bytes[..16]),
        ));
        rows.push(Interpretation::new(
            InterpretationKind::Identifier,
            "IPv6",
            format_ipv6(&bytes[..16]),
        ));
    }

    rows.push(Interpretation::new(
        InterpretationKind::BitField,
        "bit field",
        format_bit_field(bytes),
    ));
    rows.push(Interpretation::new(
        InterpretationKind::Bits,
        "bits",
        format_bits(bytes),
    ));
    rows.push(Interpretation::new(
        InterpretationKind::Text,
        "ASCII",
        ascii_preview(bytes),
    ));
    rows.push(Interpretation::new(
        InterpretationKind::Text,
        "UTF-8",
        text_preview(bytes, crate::encoding::TextEncoding::Utf8),
    ));
    rows.push(Interpretation::new(
        InterpretationKind::Text,
        "UTF-16 LE",
        text_preview(bytes, crate::encoding::TextEncoding::Utf16Le),
    ));

    rows
}

/// Interpret `len` bytes at `start`, clamped to `data`, so a selection that
/// runs past the end yields the rows of what is there (possibly none).
///
/// # Example
///
/// ```
/// use hexcraft::inspector::interpret_at;
///
/// let rows = interpret_at(&[0x2A, 0x00, 0x00, 0x00], 0, 4);
/// assert!(rows.iter().any(|row| row.label == "uint32 LE" && row.value == "42"));
/// ```
pub fn interpret_at(data: &[u8], start: usize, len: usize) -> Vec<Interpretation> {
    let start = start.min(data.len());
    let end = start.saturating_add(len).min(data.len());
    interpretations(&data[start..end])
}

fn text_preview(bytes: &[u8], encoding: crate::encoding::TextEncoding) -> String {
    let text = encoding.decode(bytes);
    let cleaned: String = text
        .chars()
        .take(32)
        .map(|c| if c.is_control() { '.' } else { c })
        .collect();
    format!("{cleaned:?}")
}

/// Whether a finite float is short enough written out; outside this range it has
/// more digits than can be read and is shown in scientific notation.
fn reads_in_full(value: f64) -> bool {
    value == 0.0 || (1e-5..1e16).contains(&value.abs())
}

fn format_float32(value: f32) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value.is_sign_negative() {
            "-inf"
        } else {
            "inf"
        }
        .to_string()
    } else if reads_in_full(value.into()) {
        format!("{value}")
    } else {
        format!("{value:e}")
    }
}

fn format_float(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_string()
    } else if value.is_infinite() {
        if value.is_sign_negative() {
            "-inf"
        } else {
            "inf"
        }
        .to_string()
    } else if reads_in_full(value) {
        format!("{value}")
    } else {
        format!("{value:e}")
    }
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (year + i64::from(month <= 2), month, day)
}

/// A Unix timestamp as `YYYY-MM-DD HH:MM:SS UTC`.
///
/// Years outside 0..=9999 are reported as `out of range` with the raw seconds
/// instead of a date.
///
/// # Example
///
/// ```
/// use hexcraft::inspector::format_unix_time;
///
/// assert_eq!(format_unix_time(0), "1970-01-01 00:00:00 UTC");
/// ```
pub fn format_unix_time(seconds: i64) -> String {
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    if !(0..=9999).contains(&year) {
        return format!("out of range ({seconds} s)");
    }
    let rem = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn format_filetime(filetime: u64) -> String {
    // 100 ns intervals since 1601-01-01.
    let seconds = filetime as i128 / 10_000_000 - 11_644_473_600;
    let seconds = seconds.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    format_unix_time(seconds)
}

/// An OLE automation date: days since 1899-12-30, with the fraction as the
/// time of day.
fn format_ole_date(days: f64) -> String {
    if !days.is_finite() {
        return "invalid OLE date".to_string();
    }
    let seconds = (days - 25_569.0) * 86_400.0;
    if !seconds.is_finite() {
        return "out of range".to_string();
    }
    let mut whole = seconds.floor();
    let mut millis = ((seconds - whole) * 1000.0).round() as u32;
    if millis >= 1000 {
        millis -= 1000;
        whole += 1.0;
    }
    let text = format_unix_time(whole as i64);
    if text.starts_with("out of range") || millis == 0 {
        return text;
    }
    if let Some(stem) = text.strip_suffix(" UTC") {
        return format!("{stem}.{millis:03} UTC");
    }
    text
}

/// The bits of the first at most 16 bytes, most significant bit first, in
/// groups of four, with `...` when the selection is longer.
fn format_bits(bytes: &[u8]) -> String {
    let shown = bytes.len().min(16);
    let mut out = String::new();
    for (index, byte) in bytes[..shown].iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{:04b} {:04b}", byte >> 4, byte & 0x0F));
    }
    if shown < bytes.len() {
        out.push_str(" ...");
    }
    out
}

/// The first at most four bytes as one big-endian bit field, with the bit
/// range it covers.
fn format_bit_field(bytes: &[u8]) -> String {
    let used = bytes.len().min(4);
    if used == 0 {
        return String::new();
    }
    let width = used * 8;
    let mut value = 0u32;
    for (index, &byte) in bytes[..used].iter().enumerate() {
        value |= u32::from(byte) << (24 - 8 * index);
    }
    let value = value >> (32 - width);
    let bits = format!("{:0width$b}", value, width = width);
    let mut grouped = String::new();
    for (index, c) in bits.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            grouped.push(' ');
        }
        grouped.push(c);
    }
    format!("{}..0: {grouped}", width - 1)
}

/// The first at most 64 bytes as printable ASCII, `.` for everything else.
fn ascii_preview(bytes: &[u8]) -> String {
    let text: String = bytes
        .iter()
        .take(64)
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            }
        })
        .collect();
    format!("{text:?}")
}

fn format_dos_datetime(bytes: &[u8]) -> String {
    if bytes.len() < 4 {
        return String::new();
    }
    let time = u16::from_le_bytes([bytes[0], bytes[1]]);
    let date = u16::from_le_bytes([bytes[2], bytes[3]]);
    let year = 1980 + i64::from(date >> 9);
    let month = u32::from((date >> 5) & 0x0F);
    let day = u32::from(date & 0x1F);
    let hour = time >> 11;
    let minute = (time >> 5) & 0x3F;
    let second = (time & 0x1F) * 2;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return "invalid DOS date".to_string();
    }
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// The FAT time word (`hour << 11 | minute << 5 | second / 2`).
fn format_fat_time(time: u16) -> String {
    let hour = time >> 11;
    let minute = (time >> 5) & 0x3F;
    let second = (time & 0x1F) * 2;
    if hour > 23 || minute > 59 || second > 59 {
        return "invalid FAT time".to_string();
    }
    format!("{hour:02}:{minute:02}:{second:02}")
}

/// The FAT date word (`(year - 1980) << 9 | month << 5 | day`).
fn format_fat_date(date: u16) -> String {
    let year = 1980 + i64::from(date >> 9);
    let month = u32::from((date >> 5) & 0x0F);
    let day = u32::from(date & 0x1F);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return "invalid FAT date".to_string();
    }
    format!("{year:04}-{month:02}-{day:02}")
}

fn format_guid(bytes: &[u8]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    let mut tail = String::new();
    for (i, b) in bytes[8..16].iter().enumerate() {
        if i == 2 {
            tail.push('-');
        }
        tail.push_str(&format!("{b:02X}"));
    }
    format!("{d1:08X}-{d2:04X}-{d3:04X}-{tail}")
}

fn format_ipv6(bytes: &[u8]) -> String {
    let groups: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();
    if let Some(pos) = groups.iter().position(|&g| g == 0) {
        // Compress the longest run of zeros, like inet_ntop.
        let mut best = (pos, 1usize);
        let mut i = pos;
        while i < groups.len() {
            if groups[i] == 0 {
                let start = i;
                while i < groups.len() && groups[i] == 0 {
                    i += 1;
                }
                if i - start > best.1 {
                    best = (start, i - start);
                }
            } else {
                i += 1;
            }
        }
        if best.1 > 1 {
            let head: Vec<String> = groups[..best.0].iter().map(|g| format!("{g:x}")).collect();
            let tail: Vec<String> = groups[best.0 + best.1..]
                .iter()
                .map(|g| format!("{g:x}"))
                .collect();
            return format!("{}::{}", head.join(":"), tail.join(":"));
        }
    }
    groups
        .iter()
        .map(|g| format!("{g:x}"))
        .collect::<Vec<_>>()
        .join(":")
}
