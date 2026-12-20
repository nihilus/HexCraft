//! Tests for rescue-style acquisition of damaged media.

use hexcraft::forensics::{rescue, rescue_reader};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;

/// A reader that fails on chosen byte ranges, like a disk with bad sectors.
struct FaultyReader {
    data: Vec<u8>,
    bad: Vec<Range<usize>>,
    pos: usize,
}

impl FaultyReader {
    fn new(data: Vec<u8>, bad: Vec<Range<usize>>) -> Self {
        Self { data, bad, pos: 0 }
    }
}

impl Read for FaultyReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let end = (self.pos + buffer.len()).min(self.data.len());
        if self
            .bad
            .iter()
            .any(|range| range.start < end && self.pos < range.end)
        {
            return Err(io::Error::other("bad sector"));
        }
        let count = end - self.pos;
        buffer[..count].copy_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(count)
    }
}

impl Seek for FaultyReader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let target = match position {
            SeekFrom::Start(offset) => offset as i64,
            SeekFrom::Current(delta) => self.pos as i64 + delta,
            SeekFrom::End(delta) => self.data.len() as i64 + delta,
        };
        if target < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative"));
        }
        self.pos = target as usize;
        Ok(self.pos as u64)
    }
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

#[test]
fn rescues_a_clean_reader_exactly() {
    let data = sample(4096);
    let mut reader = FaultyReader::new(data.clone(), Vec::new());
    let mut out = Vec::new();
    let report = rescue_reader(&mut reader, &mut out, data.len() as u64, 1024).unwrap();
    assert_eq!(out, data);
    assert!(report.bad.is_empty());
    assert_eq!(report.bytes, data.len() as u64);
    assert_eq!(report.good_bytes(), data.len() as u64);
}

#[test]
fn one_bad_sector_costs_one_sector() {
    let data = sample(4096);
    let mut reader = FaultyReader::new(data.clone(), std::iter::once(1024..1536).collect());
    let mut out = Vec::new();
    let report = rescue_reader(&mut reader, &mut out, data.len() as u64, 1024).unwrap();
    assert_eq!(report.bad, vec![1024..1536]);
    assert_eq!(&out[..1024], &data[..1024]);
    assert_eq!(&out[1024..1536], &[0u8; 512]);
    assert_eq!(&out[1536..], &data[1536..]);
    assert_eq!(report.good_bytes(), 4096 - 512);
}

#[test]
fn adjacent_bad_sectors_merge() {
    let data = sample(4096);
    let mut reader = FaultyReader::new(data.clone(), vec![1024..1536, 1536..2048]);
    let mut out = Vec::new();
    let report = rescue_reader(&mut reader, &mut out, data.len() as u64, 1024).unwrap();
    assert_eq!(report.bad, vec![1024..2048]);
    assert_eq!(&out[1024..2048], &[0u8; 1024]);
}

#[test]
fn bad_sectors_in_separate_blocks_are_reported_in_order() {
    let data = sample(8192);
    let mut reader = FaultyReader::new(data, vec![5000..5512, 512..1024]);
    let mut out = Vec::new();
    let report = rescue_reader(&mut reader, &mut out, 8192, 2048).unwrap();
    // Damage is reported at 512-byte sector granularity: the bad range
    // 5000..5512 makes sectors 4608..5632 unreadable.
    assert_eq!(report.bad, vec![512..1024, 4608..5632]);
}

#[test]
fn the_length_limit_truncates_the_copy() {
    let data = sample(4096);
    let mut reader = FaultyReader::new(data.clone(), Vec::new());
    let mut out = Vec::new();
    let report = rescue_reader(&mut reader, &mut out, 1000, 1024).unwrap();
    assert_eq!(out.len(), 1000);
    assert_eq!(out, data[..1000]);
    assert_eq!(report.bytes, 1000);
}

#[test]
fn file_rescue_writes_image_and_map() {
    let dir = std::env::temp_dir().join(format!("hexcraft-rescue-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source.bin");
    let image = dir.join("image.dd");
    let map = dir.join("image.map");
    let data = sample(8192);
    std::fs::write(&source, &data).unwrap();

    let report = rescue(&source, &image, None, Some(&map)).unwrap();
    assert_eq!(std::fs::read(&image).unwrap(), data);
    assert!(report.verified);
    assert!(report.bad.is_empty());
    assert_eq!(report.bytes, data.len() as u64);
    assert!(!report.image_hashes.is_empty());
    let map_text = std::fs::read_to_string(&map).unwrap();
    assert!(map_text.contains(" +"), "{map_text}");
    assert!(
        !map_text.lines().any(|line| line.trim_end().ends_with(" -")),
        "{map_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_rescue_rejects_self_copy_and_directories() {
    let dir = std::env::temp_dir().join(format!("hexcraft-rescue-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source.bin");
    std::fs::write(&source, b"data").unwrap();
    assert!(rescue(&source, &source, None, None).is_err());
    assert!(rescue(&dir, &dir.join("image.dd"), None, None).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_report_hashes_what_was_copied_so_the_image_can_be_checked() {
    let data: Vec<u8> = (0..4096u32).map(|i| i as u8).collect();
    let mut reader = FaultyReader::new(data.clone(), std::iter::once(1024..1536).collect());
    let mut image = Vec::new();
    let report = rescue_reader(&mut reader, &mut image, data.len() as u64, 2048).unwrap();
    let mut expected = data;
    expected[1024..1536].fill(0);
    assert_eq!(image, expected);
    assert_eq!(
        report.source_hashes,
        hexcraft::checksums::checksums(&expected)
    );
}
