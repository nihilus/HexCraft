//! Property list parsing tests: XML and binary samples, path lookup,
//! serialization roundtrips and hostile input.

use hexcraft::plist::{Plist, PlistError, PlistFormat, Value};

const XML_SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- a comment the reader must ignore -->
<plist version="1.0">
<dict>
    <key>string</key>
    <string>Hello &amp; &lt;world&gt; &quot;quoted&quot; &apos;single&apos; &#65;&#x42;</string>
    <key>integer</key>
    <integer>42</integer>
    <key>negative</key>
    <integer>-17</integer>
    <key>hex</key>
    <integer>0x1F</integer>
    <key>hex_negative</key>
    <integer>-0x10</integer>
    <key>real</key>
    <real>3.5</real>
    <key>true</key>
    <true/>
    <key>false</key>
    <false/>
    <key>data</key>
    <data>AAEC
    AwQ=</data>
    <key>date</key>
    <date>2021-01-01T00:00:00Z</date>
    <key>date_offset</key>
    <date>2021-01-01T01:00:00+01:00</date>
    <key>array</key>
    <array>
        <string>a</string>
        <integer>1</integer>
    </array>
</dict>
</plist>
"#;

const DATE_2021: i64 = 1_609_459_200;

#[test]
fn parses_xml_plist_with_all_value_types() {
    let plist = Plist::parse(XML_SAMPLE.as_bytes()).unwrap();
    assert_eq!(plist.format(), PlistFormat::Xml);
    assert_eq!(
        plist.get("string").unwrap().as_str(),
        Some("Hello & <world> \"quoted\" 'single' AB")
    );
    assert_eq!(plist.get("integer").unwrap().as_i64(), Some(42));
    assert_eq!(plist.get("negative").unwrap().as_i64(), Some(-17));
    assert_eq!(plist.get("hex").unwrap().as_i64(), Some(31));
    assert_eq!(plist.get("hex_negative").unwrap().as_i64(), Some(-16));
    assert_eq!(plist.get("real").unwrap(), &Value::Real(3.5));
    assert_eq!(plist.get("true").unwrap(), &Value::Bool(true));
    assert_eq!(plist.get("false").unwrap(), &Value::Bool(false));
    assert_eq!(
        plist.get("data").unwrap().as_data(),
        Some(&[0, 1, 2, 3, 4][..])
    );
    assert_eq!(plist.get("date").unwrap(), &Value::Date(DATE_2021));
    assert_eq!(plist.get("date_offset").unwrap(), &Value::Date(DATE_2021));
    assert_eq!(
        plist.get("array").unwrap(),
        &Value::Array(vec![Value::String("a".into()), Value::Integer(1),])
    );
}

#[test]
fn xml_accepts_empty_and_whitespace_only_elements() {
    let xml = r#"<plist version="1.0"><dict>
        <key>s</key><string/>
        <key>d</key><data/>
        <key>a</key><array/>
        <key>m</key><dict/>
        <key>spaced</key><string>  keep me  </string>
    </dict></plist>"#;
    let plist = Plist::parse(xml.as_bytes()).unwrap();
    assert_eq!(plist.get("s").unwrap().as_str(), Some(""));
    assert_eq!(plist.get("d").unwrap().as_data(), Some(&[][..]));
    assert_eq!(plist.get("a").unwrap(), &Value::Array(Vec::new()));
    assert_eq!(plist.get("m").unwrap(), &Value::Dict(Default::default()));
    assert_eq!(plist.get("spaced").unwrap().as_str(), Some("  keep me  "));
}

#[test]
fn get_walks_dots_slashes_and_array_indexes() {
    let plist = Plist::parse(XML_SAMPLE.as_bytes()).unwrap();
    assert_eq!(plist.get("array.0").unwrap().as_str(), Some("a"));
    assert_eq!(plist.get("array/1").unwrap().as_i64(), Some(1));
    assert_eq!(plist.get("").unwrap(), plist.value());
    assert_eq!(plist.get("array/").unwrap(), plist.get("array").unwrap());
    assert!(plist.get("missing").is_none());
    assert!(plist.get("string.nope").is_none());
    assert!(plist.get("array.9").is_none());
    assert!(plist.get("array.nope").is_none());
}

#[test]
fn keys_are_reported_in_order() {
    let plist = Plist::parse(XML_SAMPLE.as_bytes()).unwrap();
    assert_eq!(
        plist.keys(),
        vec![
            "array",
            "data",
            "date",
            "date_offset",
            "false",
            "hex",
            "hex_negative",
            "integer",
            "negative",
            "real",
            "string",
            "true",
        ]
    );
    assert_eq!(plist.get("array").unwrap().keys(), Vec::<&str>::new());
}

#[test]
fn to_xml_roundtrips_through_parse() {
    let original = Plist::parse(XML_SAMPLE.as_bytes()).unwrap();
    let xml = original.to_xml();
    assert!(xml.starts_with("<?xml"));
    assert!(xml.contains("<plist version=\"1.0\">"));
    let reparsed = Plist::parse(xml.as_bytes()).unwrap();
    assert_eq!(reparsed.format(), PlistFormat::Xml);
    assert_eq!(reparsed.value(), original.value());
}

// ---------------------------------------------------------------------------
// Binary plists, built by hand
// ---------------------------------------------------------------------------

fn binary_plist(objects: &[Vec<u8>], top: usize) -> Vec<u8> {
    let mut out = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in objects {
        offsets.push(out.len() as u64);
        out.extend_from_slice(object);
    }
    let table_offset = out.len() as u64;
    let offset_size = if table_offset < 0x100 {
        1
    } else if table_offset < 0x1_0000 {
        2
    } else {
        4
    };
    for offset in offsets {
        out.extend_from_slice(&offset.to_be_bytes()[8 - offset_size..]);
    }
    out.extend_from_slice(&[0; 6]);
    out.push(offset_size as u8);
    out.push(1); // one-byte object references
    out.extend_from_slice(&(objects.len() as u64).to_be_bytes());
    out.extend_from_slice(&(top as u64).to_be_bytes());
    out.extend_from_slice(&table_offset.to_be_bytes());
    out
}

fn int_object(value: i64, width: usize) -> Vec<u8> {
    let mut out = vec![0x10 | width.trailing_zeros() as u8];
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
    out
}

fn int128_object(value: i128) -> Vec<u8> {
    let mut out = vec![0x14];
    out.extend_from_slice(&value.to_be_bytes());
    out
}

fn ascii_object(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert!(bytes.len() < 15);
    let mut out = vec![0x50 | bytes.len() as u8];
    out.extend_from_slice(bytes);
    out
}

fn utf16_object(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().collect();
    assert!(units.len() < 15);
    let mut out = vec![0x60 | units.len() as u8];
    for unit in units {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

fn data_object(data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 15);
    let mut out = vec![0x40 | data.len() as u8];
    out.extend_from_slice(data);
    out
}

fn date_object(unix: i64) -> Vec<u8> {
    let apple = (unix - 978_307_200) as f64;
    let mut out = vec![0x33];
    out.extend_from_slice(&apple.to_bits().to_be_bytes());
    out
}

fn uid_object(value: u64) -> Vec<u8> {
    assert!(value <= 0xFF);
    vec![0x80, value as u8]
}

fn uid_object_width(value: u64, width: usize) -> Vec<u8> {
    assert!((1..=8).contains(&width));
    let mut out = vec![0x80 | (width as u8 - 1)];
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
    out
}

fn array_object(refs: &[u8]) -> Vec<u8> {
    assert!(refs.len() < 15);
    let mut out = vec![0xA0 | refs.len() as u8];
    out.extend_from_slice(refs);
    out
}

fn dict_object(key_refs: &[u8], value_refs: &[u8]) -> Vec<u8> {
    assert_eq!(key_refs.len(), value_refs.len());
    assert!(key_refs.len() < 15);
    let mut out = vec![0xD0 | key_refs.len() as u8];
    out.extend_from_slice(key_refs);
    out.extend_from_slice(value_refs);
    out
}

/// A dictionary with a UTF-16 string (surrogate pair included), an array of
/// integers, data, a date, a UID and a boolean.
fn binary_sample() -> Vec<u8> {
    let objects = vec![
        // 0: the root dictionary
        dict_object(&[9, 10, 11, 12, 13, 14], &[1, 2, 5, 6, 7, 8]),
        // 1: UTF-16BE string, length in code units
        utf16_object("Grüße 🚀"),
        // 2: array [3, 4]
        array_object(&[3, 4]),
        // 3: one-byte integer
        int_object(42, 1),
        // 4: eight-byte negative integer
        int_object(-5, 8),
        // 5: data
        data_object(&[0xDE, 0xAD, 0xBE, 0xEF]),
        // 6: date
        date_object(DATE_2021),
        // 7: UID
        uid_object(42),
        // 8: true
        vec![0x09],
        // 9..14: the dictionary keys
        ascii_object("name"),
        ascii_object("nums"),
        ascii_object("blob"),
        ascii_object("when"),
        ascii_object("id"),
        ascii_object("flag"),
    ];
    binary_plist(&objects, 0)
}

#[test]
fn parses_binary_plist() {
    let plist = Plist::parse(&binary_sample()).unwrap();
    assert_eq!(plist.format(), PlistFormat::Binary);
    assert_eq!(plist.get("name").unwrap().as_str(), Some("Grüße 🚀"));
    assert_eq!(plist.get("nums.0").unwrap().as_i64(), Some(42));
    assert_eq!(plist.get("nums.1").unwrap().as_i64(), Some(-5));
    assert_eq!(
        plist.get("blob").unwrap().as_data(),
        Some(&[0xDE, 0xAD, 0xBE, 0xEF][..])
    );
    assert_eq!(plist.get("when").unwrap(), &Value::Date(DATE_2021));
    assert_eq!(plist.get("id").unwrap(), &Value::Uid(42));
    assert_eq!(plist.get("flag").unwrap(), &Value::Bool(true));
}

#[test]
fn binary_values_survive_an_xml_roundtrip() {
    let plist = Plist::parse(&binary_sample()).unwrap();
    let reparsed = Plist::parse(plist.to_xml().as_bytes()).unwrap();
    assert_eq!(reparsed.get("name").unwrap().as_str(), Some("Grüße 🚀"));
    assert_eq!(
        reparsed.get("blob").unwrap().as_data(),
        Some(&[0xDE, 0xAD, 0xBE, 0xEF][..])
    );
    assert_eq!(reparsed.get("when").unwrap(), &Value::Date(DATE_2021));
    assert_eq!(reparsed.get("nums.1").unwrap().as_i64(), Some(-5));
}

#[test]
fn binary_extended_lengths_and_two_byte_refs() {
    // A string of 20 bytes uses the 0xF length encoding, and a two-byte
    // reference size exercises wider references.
    let long = "0123456789abcdefghij";
    let mut objects = vec![Vec::new(); 3];
    // Two refs of two bytes each: object 1 (the string) and object 2.
    objects[0] = vec![0xA2, 0x00, 0x01, 0x00, 0x02];
    let mut string = vec![0x5F, 0x10, long.len() as u8];
    string.extend_from_slice(long.as_bytes());
    objects[1] = string;
    objects[2] = int_object(7, 2);
    let mut data = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in &objects {
        offsets.push(data.len() as u64);
        data.extend_from_slice(object);
    }
    let table_offset = data.len() as u64;
    for offset in offsets {
        data.extend_from_slice(&(offset as u16).to_be_bytes());
    }
    data.extend_from_slice(&[0; 6]);
    data.push(2); // two-byte offsets
    data.push(2); // two-byte references
    data.extend_from_slice(&(objects.len() as u64).to_be_bytes());
    data.extend_from_slice(&0u64.to_be_bytes());
    data.extend_from_slice(&table_offset.to_be_bytes());
    let plist = Plist::parse(&data).unwrap();
    assert_eq!(plist.get("0").unwrap().as_str(), Some(long));
    assert_eq!(plist.get("1").unwrap().as_i64(), Some(7));
}

#[test]
fn rejects_truncated_input() {
    for cut in [0, 1, 5, 20, XML_SAMPLE.len() / 2] {
        assert!(
            Plist::parse(&XML_SAMPLE.as_bytes()[..cut]).is_err(),
            "XML cut at {cut} should fail"
        );
    }
    let binary = binary_sample();
    for cut in [0, 1, 8, 20, binary.len() / 2] {
        assert!(
            Plist::parse(&binary[..cut]).is_err(),
            "binary cut at {cut} should fail"
        );
    }
}

#[test]
fn rejects_bad_trailer_offsets() {
    // Offset table position beyond the file.
    let mut data = binary_sample();
    let len = data.len();
    data[len - 8..].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(Plist::parse(&data).is_err());

    // Top object index beyond the object count.
    let mut data = binary_sample();
    let len = data.len();
    data[len - 16..len - 8].copy_from_slice(&999u64.to_be_bytes());
    assert!(Plist::parse(&data).is_err());

    // Offset size zero.
    let mut data = binary_sample();
    let len = data.len();
    data[len - 26] = 0;
    assert!(Plist::parse(&data).is_err());

    // An offset table entry pointing at the table itself.
    let mut data = binary_sample();
    let len = data.len();
    let table = u64::from_be_bytes(data[len - 8..].try_into().unwrap()) as usize;
    let offset_size = data[len - 26] as usize;
    for byte in &mut data[table..table + offset_size] {
        *byte = 0xFF;
    }
    assert!(Plist::parse(&data).is_err());
}

#[test]
fn rejects_cyclic_binary_plist() {
    // An array whose only element is itself.
    let data = binary_plist(&[array_object(&[0])], 0);
    assert!(Plist::parse(&data).is_err());

    // A dictionary whose value leads back to it: 0 dict -> 1 array -> 0.
    let objects = vec![
        dict_object(&[2], &[1]),
        array_object(&[0]),
        ascii_object("self"),
    ];
    let data = binary_plist(&objects, 0);
    assert!(Plist::parse(&data).is_err());
}

#[test]
fn depth_is_capped_but_ordinary_nesting_parses() {
    // 50 levels parse.
    let mut xml = String::from("<plist version=\"1.0\">");
    for _ in 0..50 {
        xml.push_str("<array>");
    }
    xml.push_str("<integer>1</integer>");
    for _ in 0..50 {
        xml.push_str("</array>");
    }
    xml.push_str("</plist>");
    assert!(Plist::parse(xml.as_bytes()).is_ok());

    // 300 levels are rejected instead of exhausting the stack.
    let mut xml = String::from("<plist version=\"1.0\">");
    for _ in 0..300 {
        xml.push_str("<array>");
    }
    xml.push_str("<integer>1</integer>");
    for _ in 0..300 {
        xml.push_str("</array>");
    }
    xml.push_str("</plist>");
    assert!(Plist::parse(xml.as_bytes()).is_err());

    // The same through the binary object graph.
    let depth = 200u8;
    let mut objects = Vec::new();
    for index in 0..depth {
        objects.push(array_object(&[index + 1]));
    }
    objects.push(int_object(1, 1));
    let data = binary_plist(&objects, 0);
    assert!(Plist::parse(&data).is_err());
}

#[test]
fn accepts_nul_padding_after_the_document_but_rejects_trailing_garbage() {
    // Fixed-size fields (e.g. CoreStorage context plists) are NUL-padded
    // after the document, wrapped or not.
    let wrapped =
        b"<plist version=\"1.0\"><dict><key>a</key><integer>1</integer></dict></plist>".to_vec();
    let unwrapped = b"<dict><key>a</key><integer>1</integer></dict>".to_vec();
    for document in [wrapped.clone(), unwrapped.clone()] {
        let mut padded = document.clone();
        padded.extend([0u8; 64]);
        let plist = Plist::parse(&padded).expect("NUL padding after the document parses");
        assert_eq!(plist.get("a").unwrap().as_i64(), Some(1));
    }
    // Non-NUL trailing garbage is still rejected, even after NUL padding.
    for trailing in [&b"garbage"[..], &[0, 0, b'x'][..], &[0, b'<', b'd'][..]] {
        for document in [&wrapped, &unwrapped] {
            let mut data = document.to_vec();
            data.extend_from_slice(trailing);
            assert!(Plist::parse(&data).is_err(), "{data:?} should fail");
        }
    }
}

#[test]
fn rejects_malformed_xml() {
    for xml in [
        "<plist version=\"1.0\"><dict><key>a</key></dict></plist>",
        "<plist version=\"1.0\"><dict><key>a</key><integer>x</integer></dict></plist>",
        "<plist version=\"1.0\"><bogus/></plist>",
        "<plist version=\"1.0\"><string>unclosed</plist>",
        "<plist version=\"1.0\"><string>&nope;</string></plist>",
        "<plist version=\"1.0\"><date>not a date</date></plist>",
        "<plist version=\"1.0\"><integer>1</integer><integer>2</integer></plist>",
    ] {
        assert!(Plist::parse(xml.as_bytes()).is_err(), "{xml} should fail");
    }
}

// ---------------------------------------------------------------------------
// Every binary object type
// ---------------------------------------------------------------------------

fn parse_top(objects: &[Vec<u8>], top: usize) -> Value {
    Plist::parse(&binary_plist(objects, top))
        .expect("parse")
        .value()
        .clone()
}

fn real_object32(value: f32) -> Vec<u8> {
    let mut out = vec![0x22];
    out.extend_from_slice(&value.to_bits().to_be_bytes());
    out
}

fn real_object64(value: f64) -> Vec<u8> {
    let mut out = vec![0x23];
    out.extend_from_slice(&value.to_bits().to_be_bytes());
    out
}

fn date_seconds(apple_seconds: f64) -> Vec<u8> {
    let mut out = vec![0x33];
    out.extend_from_slice(&apple_seconds.to_bits().to_be_bytes());
    out
}

#[test]
fn binary_decodes_every_scalar_object_type() {
    assert_eq!(parse_top(&[vec![0x08]], 0), Value::Bool(false));
    assert_eq!(parse_top(&[vec![0x09]], 0), Value::Bool(true));
    assert_eq!(parse_top(&[int_object(42, 1)], 0), Value::Integer(42));
    assert_eq!(parse_top(&[int_object(300, 2)], 0), Value::Integer(300));
    assert_eq!(
        parse_top(&[int_object(70_000, 4)], 0),
        Value::Integer(70_000)
    );
    assert_eq!(parse_top(&[int_object(-5, 8)], 0), Value::Integer(-5));
    // One-, two- and four-byte integers are sign-extended.
    assert_eq!(parse_top(&[int_object(-1, 1)], 0), Value::Integer(-1));
    assert_eq!(parse_top(&[int_object(-2, 2)], 0), Value::Integer(-2));
    assert_eq!(parse_top(&[int_object(-3, 4)], 0), Value::Integer(-3));
    assert_eq!(parse_top(&[real_object32(1.5)], 0), Value::Real(1.5));
    assert_eq!(parse_top(&[real_object64(-2.25)], 0), Value::Real(-2.25));
    assert_eq!(
        parse_top(&[data_object(&[0xDE, 0xAD])], 0),
        Value::Data(vec![0xDE, 0xAD])
    );
    assert_eq!(
        parse_top(&[ascii_object("plain")], 0),
        Value::String("plain".into())
    );
    assert_eq!(
        parse_top(&[utf16_object("Grüße 🚀")], 0),
        Value::String("Grüße 🚀".into())
    );
    assert_eq!(parse_top(&[uid_object(42)], 0), Value::Uid(42));
    // A four-byte UID (marker 0x83).
    assert_eq!(
        parse_top(&[vec![0x83, 0x00, 0x00, 0x01, 0x00]], 0),
        Value::Uid(0x100)
    );
}

#[test]
fn binary_decodes_uids_at_wider_widths_nested_in_containers() {
    for (value, width) in [
        (42u64, 1usize),
        (0x1234, 2),
        (0x01_0203, 3),
        (0x1_0000, 4),
        (u64::MAX, 8),
    ] {
        assert_eq!(
            parse_top(&[uid_object_width(value, width)], 0),
            Value::Uid(value),
            "{value:#X} in {width} bytes"
        );
    }

    let objects = vec![
        dict_object(&[3, 4], &[1, 2]),
        uid_object_width(0x0102_0304_0506_0708, 8),
        array_object(&[5, 6]),
        ascii_object("id"),
        ascii_object("refs"),
        uid_object(7),
        uid_object_width(0xBEEF, 2),
    ];
    let plist = Plist::parse(&binary_plist(&objects, 0)).unwrap();
    assert_eq!(plist.get("id").unwrap(), &Value::Uid(0x0102_0304_0506_0708));
    assert_eq!(
        plist.get("refs").unwrap(),
        &Value::Array(vec![Value::Uid(7), Value::Uid(0xBEEF)])
    );
}

#[test]
fn binary_decodes_sixteen_byte_integers() {
    for value in [
        i128::MAX,
        i128::MIN,
        i64::MAX as i128 + 1,
        i64::MIN as i128 - 1,
        u64::MAX as i128,
        -(1i128 << 100),
    ] {
        assert_eq!(
            parse_top(&[int128_object(value)], 0),
            Value::Int128(value),
            "{value}"
        );
    }
    // A 16-byte object holding a 64-bit value decodes as a plain integer, so
    // the i64 consumers keep seeing it.
    for value in [42i128, -5, i64::MAX as i128, i64::MIN as i128] {
        let parsed = parse_top(&[int128_object(value)], 0);
        assert_eq!(parsed, Value::Integer(value as i64), "{value}");
        assert_eq!(parsed.as_i64(), Some(value as i64), "{value}");
    }

    let objects = vec![
        dict_object(&[3, 4], &[1, 2]),
        int128_object(i64::MAX as i128 + 1),
        array_object(&[5, 6]),
        ascii_object("big"),
        ascii_object("list"),
        int128_object(i128::MIN),
        int128_object(-1),
    ];
    let plist = Plist::parse(&binary_plist(&objects, 0)).unwrap();
    assert_eq!(
        plist.get("big").unwrap(),
        &Value::Int128(i64::MAX as i128 + 1)
    );
    assert_eq!(plist.get("big").unwrap().as_i64(), None);
    assert_eq!(plist.get("list.0").unwrap(), &Value::Int128(i128::MIN));
    assert_eq!(plist.get("list.1").unwrap(), &Value::Integer(-1));
}

#[test]
fn binary_rejects_truncated_wide_objects_and_wide_lengths() {
    let data = binary_plist(&[vec![0x14, 0x00, 0x01]], 0);
    assert_eq!(Plist::parse(&data), Err(PlistError::Truncated));

    let data = binary_plist(&[vec![0x83, 0x01]], 0);
    assert_eq!(Plist::parse(&data), Err(PlistError::Truncated));

    let mut uid = vec![0x88];
    uid.extend_from_slice(&[0xFF; 9]);
    let data = binary_plist(&[uid], 0);
    assert!(matches!(
        Plist::parse(&data),
        Err(PlistError::Unsupported(_))
    ));

    let mut integer = vec![0x15];
    integer.extend_from_slice(&[0; 32]);
    let data = binary_plist(&[integer], 0);
    assert!(matches!(
        Plist::parse(&data),
        Err(PlistError::Unsupported(_))
    ));

    // An extended length in a 16-byte integer object stays unsupported,
    // even when the length itself is small.
    for marker in [0x5F, 0xAF] {
        let mut object = vec![marker, 0x14];
        object.extend_from_slice(&1i128.to_be_bytes());
        object.push(b'a');
        let data = binary_plist(&[object], 0);
        assert!(
            matches!(Plist::parse(&data), Err(PlistError::Unsupported(_))),
            "marker {marker:#04X}"
        );
    }
}

#[test]
fn int128_values_write_binary_xml_and_summary() {
    for value in [i128::MAX, i128::MIN, i64::MAX as i128 + 1] {
        let binary = Value::Int128(value).to_binary();
        assert_eq!(binary[8], 0x14, "{value}");
        let parsed = Plist::parse(&binary).unwrap();
        assert_eq!(parsed.value(), &Value::Int128(value), "{value}");
        assert_eq!(parsed.to_binary(), binary, "{value}");
        assert!(
            Value::Int128(value)
                .to_xml()
                .contains(&format!("<integer>{value}</integer>")),
            "{value}"
        );
        assert_eq!(Value::Int128(value).to_text(), format!("integer {value}\n"));
    }
    // An in-range Int128 is written in 16 bytes and reads back as Integer.
    assert_eq!(
        Plist::parse(&Value::Int128(42).to_binary())
            .unwrap()
            .value(),
        &Value::Integer(42)
    );
}

#[test]
fn binary_decodes_every_container_object_type() {
    let objects = vec![array_object(&[1, 2]), int_object(1, 1), ascii_object("two")];
    assert_eq!(
        parse_top(&objects, 0),
        Value::Array(vec![Value::Integer(1), Value::String("two".into())])
    );

    let objects = vec![
        dict_object(&[2], &[1]),
        int_object(7, 1),
        ascii_object("key"),
    ];
    let mut expected = std::collections::BTreeMap::new();
    expected.insert("key".to_string(), Value::Integer(7));
    assert_eq!(parse_top(&objects, 0), Value::Dict(expected));

    // Sets and ordered sets are exposed as arrays.
    let objects = vec![vec![0xB2, 1, 2], ascii_object("a"), ascii_object("b")];
    assert_eq!(
        parse_top(&objects, 0),
        Value::Array(vec![Value::String("a".into()), Value::String("b".into())])
    );
    let objects = vec![vec![0xC1, 1], ascii_object("only")];
    assert_eq!(
        parse_top(&objects, 0),
        Value::Array(vec![Value::String("only".into())])
    );

    // A shared object is expanded where it is referenced, not a cycle.
    let objects = vec![
        array_object(&[1, 2, 1]),
        int_object(9, 1),
        ascii_object("x"),
    ];
    assert_eq!(
        parse_top(&objects, 0),
        Value::Array(vec![
            Value::Integer(9),
            Value::String("x".into()),
            Value::Integer(9),
        ])
    );
}

#[test]
fn binary_rejects_undefined_object_types() {
    for marker in [0x00u8, 0x0F, 0x21, 0x24, 0xE0] {
        let object = vec![marker, 0, 0, 0, 0, 0, 0, 0, 0];
        let data = binary_plist(&[object], 0);
        assert!(Plist::parse(&data).is_err(), "marker {marker:#04X}");
    }
}

#[test]
fn binary_accepts_eight_byte_offsets_and_references() {
    let mut data = b"bplist00".to_vec();
    data.push(0xA1);
    data.extend_from_slice(&1u64.to_be_bytes()); // 8-byte reference
    let second = data.len() as u64;
    data.extend_from_slice(&int_object(9, 1));
    let table = data.len() as u64;
    data.extend_from_slice(&8u64.to_be_bytes());
    data.extend_from_slice(&second.to_be_bytes());
    data.extend_from_slice(&[0; 6]);
    data.push(8); // offset size
    data.push(8); // reference size
    data.extend_from_slice(&2u64.to_be_bytes());
    data.extend_from_slice(&0u64.to_be_bytes());
    data.extend_from_slice(&table.to_be_bytes());
    assert_eq!(
        Plist::parse(&data).unwrap().value(),
        &Value::Array(vec![Value::Integer(9)])
    );
}

#[test]
fn binary_dates_handle_fractions_and_bad_values() {
    let apple = (DATE_2021 - 978_307_200) as f64;
    assert_eq!(parse_top(&[date_seconds(apple)], 0), Value::Date(DATE_2021));
    // Fractions of a second round to the nearest second.
    assert_eq!(
        parse_top(&[date_seconds(apple + 0.75)], 0),
        Value::Date(DATE_2021 + 1)
    );
    assert_eq!(
        parse_top(&[date_seconds(apple - 0.75)], 0),
        Value::Date(DATE_2021 - 1)
    );
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let data = binary_plist(&[date_seconds(bad)], 0);
        assert!(Plist::parse(&data).is_err(), "{bad}");
    }
}

#[test]
fn binary_huge_container_counts_are_rejected() {
    // An array and a dictionary claiming 2^64-1 elements.
    for marker in [0xAFu8, 0xDF] {
        let mut object = vec![marker, 0x13];
        object.extend_from_slice(&[0xFF; 8]);
        let data = binary_plist(&[object], 0);
        assert!(Plist::parse(&data).is_err());
    }
}

#[test]
fn validates_the_binary_trailer() {
    let base = binary_sample();
    let len = base.len();

    // Reference size zero.
    let mut data = base.clone();
    data[len - 25] = 0;
    assert!(Plist::parse(&data).is_err());

    // Object count zero.
    let mut data = base.clone();
    data[len - 24..len - 16].copy_from_slice(&0u64.to_be_bytes());
    assert!(Plist::parse(&data).is_err());

    // Object count beyond any sane cap.
    let mut data = base.clone();
    data[len - 24..len - 16].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(Plist::parse(&data).is_err());

    // Offset table overlapping the trailer.
    let mut data = base.clone();
    let overlapping = (len - 32 - 4) as u64;
    data[len - 8..].copy_from_slice(&overlapping.to_be_bytes());
    assert!(Plist::parse(&data).is_err());

    // An offset table entry pointing into the header.
    let mut data = base.clone();
    let table = u64::from_be_bytes(data[len - 8..].try_into().unwrap()) as usize;
    data[table..table + 1].copy_from_slice(&[0]);
    assert!(Plist::parse(&data).is_err());

    // Only bplist00 is understood.
    let mut data = base.clone();
    data[7] = b'1';
    assert!(Plist::parse(&data).is_err());
}

#[test]
fn binary_byte_flips_and_truncations_never_panic() {
    let data = binary_sample();
    for end in 0..data.len() {
        let _ = Plist::parse(&data[..end]);
    }
    for index in 0..data.len() {
        let mut flipped = data.clone();
        flipped[index] ^= 0xFF;
        let _ = Plist::parse(&flipped);
    }
    // Deterministic noise, including offsets that point everywhere.
    let mut noise = vec![0u8; 256];
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for byte in &mut noise {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        *byte = (state >> 33) as u8;
    }
    noise[..8].copy_from_slice(b"bplist00");
    let _ = Plist::parse(&noise);
}

// ---------------------------------------------------------------------------
// XML entities, nested types and dates
// ---------------------------------------------------------------------------

#[test]
fn xml_decodes_cdata_entities_and_nested_types() {
    let xml = r#"<plist version="1.0"><dict>
        <key>cdata</key><string><![CDATA[<raw> & not &amp; decoded]]></string>
        <key>nested</key><array><dict><key>inner</key><array><integer>1</integer><true/></array></dict></array>
        <key>emoji</key><string>&#x1F680;&#128640;</string>
        <key>newline</key><string>a&#10;b</string>
        <key>attribute</key><string note="a > b">kept</string>
    </dict></plist>"#;
    let plist = Plist::parse(xml.as_bytes()).unwrap();
    assert_eq!(
        plist.get("cdata").unwrap().as_str(),
        Some("<raw> & not &amp; decoded")
    );
    assert_eq!(plist.get("nested.0.inner.1").unwrap(), &Value::Bool(true));
    assert_eq!(plist.get("emoji").unwrap().as_str(), Some("🚀🚀"));
    assert_eq!(plist.get("newline").unwrap().as_str(), Some("a\nb"));
    assert_eq!(plist.get("attribute").unwrap().as_str(), Some("kept"));

    // An unclosed CDATA section is an error, not a silent truncation.
    assert!(Plist::parse(b"<plist><string><![CDATA[open</string></plist>").is_err());
}

#[test]
fn xml_dates_are_validated_and_offset() {
    let good = [
        ("2024-02-29T00:00:00Z", 1_709_164_800),
        ("2023-03-01", 1_677_628_800),
        ("2021-01-01T01:00:00+01:00", DATE_2021),
        ("2021-01-01T00:00:00.500Z", DATE_2021),
        ("2021-01-01t00:00:00z", DATE_2021),
        ("1969-12-31T23:59:59Z", -1),
    ];
    for (text, expected) in good {
        let xml = format!("<plist><date>{text}</date></plist>");
        assert_eq!(
            Plist::parse(xml.as_bytes()).unwrap().value(),
            &Value::Date(expected),
            "{text}"
        );
    }
    for text in [
        "2023-02-29T00:00:00Z",
        "2021-04-31",
        "2021-13-01",
        "2021-00-10",
        "2021-01-01T24:00:00Z",
        "2021-01-01T00:00:00+24:00",
        "not a date",
    ] {
        let xml = format!("<plist><date>{text}</date></plist>");
        assert!(Plist::parse(xml.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn xml_numbers_and_entities_keep_their_values() {
    let xml = r#"<plist><dict>
        <key>min</key><integer>-9223372036854775808</integer>
        <key>max</key><integer>9223372036854775807</integer>
        <key>exp</key><real>1.5e3</real>
        <key>nan</key><real>nan</real>
        <key>entities</key><string>&amp;&lt;&gt;&quot;&apos;&#65;&#x42;</string>
    </dict></plist>"#;
    let plist = Plist::parse(xml.as_bytes()).unwrap();
    assert_eq!(plist.get("min").unwrap().as_i64(), Some(i64::MIN));
    assert_eq!(plist.get("max").unwrap().as_i64(), Some(i64::MAX));
    assert_eq!(plist.get("exp").unwrap(), &Value::Real(1500.0));
    assert!(matches!(plist.get("nan").unwrap(), Value::Real(v) if v.is_nan()));
    assert_eq!(plist.get("entities").unwrap().as_str(), Some("&<>\"'AB"));

    // An integer beyond 64 bits is rejected instead of wrapping.
    let big = b"<plist><integer>18446744073709551616</integer></plist>";
    assert!(Plist::parse(big).is_err());
}

#[test]
fn xml_roundtrip_preserves_every_value_type() {
    let xml = r#"<plist version="1.0"><dict>
        <key>array</key><array><integer>-1</integer><real>1e300</real><true/></array>
        <key>data</key><data>AP8=</data>
        <key>date</key><date>1969-12-31T23:59:59Z</date>
        <key>dict</key><dict/>
        <key>real</key><real>-0.125</real>
        <key>string</key><string>a &lt; b &amp; c &gt; d "quoted"</string>
        <key>integer</key><integer>-9223372036854775808</integer>
    </dict></plist>"#;
    let first = Plist::parse(xml.as_bytes()).unwrap();
    let second = Plist::parse(first.to_xml().as_bytes()).unwrap();
    assert_eq!(first.value(), second.value());
    assert_eq!(
        second.get("string").unwrap().as_str(),
        Some("a < b & c > d \"quoted\"")
    );
    assert_eq!(second.get("date").unwrap(), &Value::Date(-1));
    assert_eq!(second.get("data").unwrap().as_data(), Some(&[0, 0xFF][..]));
    assert_eq!(second.get("array.1").unwrap(), &Value::Real(1e300));
}

// ---------------------------------------------------------------------------
// Text summary
// ---------------------------------------------------------------------------

#[test]
fn text_summary_renders_the_tree() {
    let plist = Plist::parse(&binary_sample()).unwrap();
    let text = plist.to_text();
    for line in [
        "dict (6 keys)",
        "\"name\": string \"Grüße 🚀\"",
        "\"nums\": array (2 items)",
        "[0]: integer 42",
        "[1]: integer -5",
        "\"blob\": data (4 bytes) DE AD BE EF",
        "\"when\": date 2021-01-01T00:00:00Z",
        "\"id\": uid 42",
        "\"flag\": bool true",
    ] {
        assert!(text.contains(line), "missing {line:?} in\n{text}");
    }
    assert_eq!(plist.value().to_text(), text);

    let scalar = Plist::parse(b"<plist><real>2.5</real></plist>").unwrap();
    assert_eq!(scalar.to_text(), "real 2.5\n");
}

// ---------------------------------------------------------------------------
// Serialization: the XML and binary writers
// ---------------------------------------------------------------------------

use std::collections::BTreeMap;

use hexcraft::plist::MAX_OUTPUT_BYTES;

fn dict(entries: &[(&str, Value)]) -> Value {
    let mut map = BTreeMap::new();
    for (key, value) in entries {
        map.insert((*key).to_string(), value.clone());
    }
    Value::Dict(map)
}

/// Values the XML writer can express exactly. UIDs are tested separately
/// because XML has no UID type.
fn roundtrip_values() -> Vec<Value> {
    vec![
        Value::String(String::new()),
        Value::String("plain ascii".into()),
        Value::String("Grüße 🚀 中文".into()),
        Value::String("a < b & c > d \"quoted\" 'single'".into()),
        Value::String("line\nbreak\ttab".into()),
        Value::Integer(0),
        Value::Integer(1),
        Value::Integer(-1),
        Value::Integer(127),
        Value::Integer(128),
        Value::Integer(-129),
        Value::Integer(70_000),
        Value::Integer(i64::MIN),
        Value::Integer(i64::MAX),
        Value::Real(0.0),
        Value::Real(-2.25),
        Value::Real(1e300),
        Value::Real(f64::MIN_POSITIVE),
        Value::Bool(true),
        Value::Bool(false),
        Value::Data(Vec::new()),
        Value::Data(vec![0, 1, 2, 0xFE, 0xFF]),
        Value::Date(0),
        Value::Date(-1),
        Value::Date(DATE_2021),
        Value::Array(Vec::new()),
        Value::Dict(BTreeMap::new()),
        Value::Array(vec![
            Value::Integer(1),
            Value::String("two".into()),
            Value::Array(vec![Value::Bool(true)]),
        ]),
        dict(&[
            ("data", Value::Data(vec![0xDE, 0xAD])),
            ("empty_array", Value::Array(Vec::new())),
            ("empty_dict", Value::Dict(BTreeMap::new())),
            ("integer", Value::Integer(-42)),
            (
                "nested",
                dict(&[
                    ("date", Value::Date(DATE_2021)),
                    ("unicode", Value::String("Grüße 🚀".into())),
                ]),
            ),
            ("real", Value::Real(1.5)),
            ("flag", Value::Bool(false)),
        ]),
    ]
}

#[test]
fn xml_writer_roundtrips_a_table_of_values() {
    for value in roundtrip_values() {
        let xml = value.to_xml();
        assert!(
            xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"),
            "{value:?}"
        );
        assert!(xml.contains("<!DOCTYPE plist PUBLIC"), "{value:?}");
        assert!(xml.contains("<plist version=\"1.0\">"), "{value:?}");
        let parsed = Plist::parse(xml.as_bytes())
            .unwrap_or_else(|error| panic!("{value:?}: {error}\n{xml}"));
        assert_eq!(parsed.format(), PlistFormat::Xml, "{value:?}");
        assert_eq!(parsed.value(), &value, "{value:?}\n{xml}");
        // Parsing and rewriting is canonical: the same document comes back.
        assert_eq!(parsed.to_xml(), xml, "{value:?}");
    }
}

#[test]
fn binary_writer_roundtrips_a_table_of_values() {
    let mut values = roundtrip_values();
    values.extend([
        Value::Uid(0),
        Value::Uid(42),
        Value::Uid(u64::MAX),
        Value::Array(vec![Value::Uid(1), Value::Uid(u64::MAX)]),
        dict(&[("uid", Value::Uid(7))]),
    ]);
    for value in values {
        let binary = value.to_binary();
        assert!(binary.starts_with(b"bplist00"), "{value:?}");
        let parsed = Plist::parse(&binary).unwrap_or_else(|error| panic!("{value:?}: {error}"));
        assert_eq!(parsed.format(), PlistFormat::Binary, "{value:?}");
        assert_eq!(parsed.value(), &value, "{value:?}");
        // The encoding is deterministic, so a rewrite is byte-identical.
        assert_eq!(parsed.to_binary(), binary, "{value:?}");
    }
}

#[test]
fn binary_integers_use_the_smallest_encoding() {
    for (value, marker) in [
        (0i64, 0x10u8),
        (127, 0x10),
        (-128, 0x10),
        (128, 0x11),
        (-129, 0x11),
        (32_767, 0x11),
        (-32_768, 0x11),
        (32_768, 0x12),
        (-32_769, 0x12),
        (i64::from(i32::MAX), 0x12),
        (i64::from(i32::MIN), 0x12),
        (i64::from(i32::MAX) + 1, 0x13),
        (i64::from(i32::MIN) - 1, 0x13),
        (i64::MIN, 0x13),
        (i64::MAX, 0x13),
    ] {
        let binary = Value::Integer(value).to_binary();
        assert_eq!(binary[8], marker, "{value}");
        assert_eq!(
            Plist::parse(&binary).unwrap().value(),
            &Value::Integer(value),
            "{value}"
        );
    }
}

#[test]
fn binary_strings_pick_ascii_or_utf16_and_extended_lengths() {
    assert_eq!(Value::String("abc".into()).to_binary()[8], 0x53);
    // Five UTF-16 code units.
    assert_eq!(Value::String("Grüße".into()).to_binary()[8], 0x65);
    // A surrogate pair is two code units.
    assert_eq!(Value::String("🚀".into()).to_binary()[8], 0x62);

    let long = "x".repeat(300);
    let binary = Value::String(long.clone()).to_binary();
    assert_eq!(binary[8], 0x5F);
    assert_eq!(binary[9], 0x11);
    assert_eq!(&binary[10..12], &300u16.to_be_bytes()[..]);
    assert_eq!(Plist::parse(&binary).unwrap().value(), &Value::String(long));

    let boundary = Value::String("x".repeat(14)).to_binary();
    assert_eq!(boundary[8], 0x5E);
    let boundary = Value::String("x".repeat(15)).to_binary();
    assert_eq!(boundary[8], 0x5F);
    assert_eq!(boundary[9], 0x10);
    assert_eq!(boundary[10], 15);
}

#[test]
fn value_to_xml_escapes_text_and_indents() {
    let value = dict(&[(
        "key<&>",
        Value::Array(vec![Value::String("a & b < c > d".into())]),
    )]);
    let xml = value.to_xml();
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
    assert!(xml.contains(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    ));
    assert!(xml.contains("\n\t<dict>\n\t\t<key>key&lt;&amp;&gt;</key>\n"));
    assert!(xml.contains("\t\t<array>\n\t\t\t<string>a &amp; b &lt; c &gt; d</string>\n"));
    assert!(xml.ends_with("</plist>\n"));
    assert_eq!(Plist::parse(xml.as_bytes()).unwrap().value(), &value);
}

#[test]
fn xml_writes_uids_as_integers() {
    let xml = Value::Uid(42).to_xml();
    assert!(xml.contains("<integer>42</integer>"), "{xml}");
    assert_eq!(
        Plist::parse(xml.as_bytes()).unwrap().value(),
        &Value::Integer(42)
    );
}

#[test]
fn binary_writes_empty_containers() {
    let array = Value::Array(Vec::new()).to_binary();
    assert_eq!(array[8], 0xA0);
    assert_eq!(
        Plist::parse(&array).unwrap().value(),
        &Value::Array(Vec::new())
    );
    let map = Value::Dict(BTreeMap::new()).to_binary();
    assert_eq!(map[8], 0xD0);
    assert_eq!(
        Plist::parse(&map).unwrap().value(),
        &Value::Dict(BTreeMap::new())
    );
}

#[test]
fn serialization_order_is_deterministic() {
    let value = dict(&[
        ("zeta", Value::Integer(1)),
        ("alpha", Value::Integer(2)),
        ("mu", Value::Integer(3)),
    ]);
    let xml = value.to_xml();
    let alpha = xml.find("<key>alpha</key>").unwrap();
    let mu = xml.find("<key>mu</key>").unwrap();
    let zeta = xml.find("<key>zeta</key>").unwrap();
    assert!(alpha < mu && mu < zeta, "{xml}");
    assert_eq!(xml, value.to_xml());
    let binary = value.to_binary();
    assert_eq!(binary, value.to_binary());
    assert_eq!(Plist::parse(&binary).unwrap().value(), &value);
}

#[test]
fn non_finite_reals_roundtrip() {
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        for parsed in [
            Plist::parse(Value::Real(value).to_xml().as_bytes()).unwrap(),
            Plist::parse(&Value::Real(value).to_binary()).unwrap(),
        ] {
            match parsed.value() {
                Value::Real(parsed) if value.is_nan() => assert!(parsed.is_nan()),
                Value::Real(parsed) => assert_eq!(*parsed, value),
                other => panic!("{value} became {other:?}"),
            }
        }
    }
}

#[test]
fn parsed_plists_rewrite_to_every_format() {
    let xml = Plist::parse(XML_SAMPLE.as_bytes()).unwrap();
    let binary = xml.to_binary();
    let reparsed = Plist::parse(&binary).unwrap();
    assert_eq!(reparsed.format(), PlistFormat::Binary);
    assert_eq!(reparsed.value(), xml.value());
    assert_eq!(reparsed.to_xml(), xml.to_xml());

    let source = Plist::parse(&binary_sample()).unwrap();
    let rewritten = source.to_binary();
    assert_eq!(Plist::parse(&rewritten).unwrap().value(), source.value());
}

#[test]
fn oversized_values_are_capped_not_panicking() {
    let huge = Value::String("x".repeat(MAX_OUTPUT_BYTES + 1));
    assert_eq!(huge.to_xml(), "");
    assert!(huge.to_binary().is_empty());

    let nested = Value::Array(vec![huge, Value::Integer(1)]);
    assert_eq!(nested.to_xml(), "");
    assert!(nested.to_binary().is_empty());

    let huge_data = Value::Data(vec![0; MAX_OUTPUT_BYTES]);
    assert_eq!(huge_data.to_xml(), "");
    assert!(huge_data.to_binary().is_empty());

    // A value comfortably under the cap still writes both formats.
    let big = Value::String("y".repeat(1024 * 1024));
    let xml = big.to_xml();
    assert!(!xml.is_empty());
    assert_eq!(Plist::parse(xml.as_bytes()).unwrap().value(), &big);
    let binary = big.to_binary();
    assert!(!binary.is_empty());
    assert_eq!(Plist::parse(&binary).unwrap().value(), &big);
}

#[test]
fn deeply_nested_values_are_capped_not_crashing() {
    let mut value = Value::Integer(1);
    for _ in 0..1000 {
        value = Value::Array(vec![value]);
    }
    assert_eq!(value.to_xml(), "");
    assert!(value.to_binary().is_empty());
}
