//! Tests for the ffmpeg/ffprobe sidecar. Parsing and argument handling run
//! against fake executables; a real round trip only runs when the tools exist.

use hexcraft::video::{
    MAX_EXTRACT_FRAMES, MAX_PROBE_OUTPUT_BYTES, VideoContainer, VideoError, VideoTools,
    detect_container, detect_container_file, is_video, parse_audio_tracks, parse_probe_json,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-video-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn png_bytes() -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&[8, 6, 0, 0, 0]);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// A child shell writes the script: a descriptor open for writing here would be
/// inherited by the commands other tests start, and running it would then fail
/// with "Text file busy".
#[cfg(unix)]
fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$1" > "$0" && chmod 755 "$0""#,
        ])
        .arg(&path)
        .arg(body)
        .status()
        .expect("write script");
    assert!(status.success(), "write script: {status}");
    path
}

const PROBE_OUTPUT: &str = concat!(
    "index=0\n",
    "codec_name=h264\n",
    "codec_type=video\n",
    "width=1920\n",
    "height=1080\n",
    "pix_fmt=yuv420p\n",
    "r_frame_rate=30000/1001\n",
    "duration=12.500000\n",
    "index=1\n",
    "codec_name=aac\n",
    "codec_type=audio\n",
    "sample_rate=48000\n",
    "channels=2\n",
    "filename=movie.mp4\n",
    "nb_streams=2\n",
    "format_name=mov,mp4,m4a,3gp,3g2,mj2\n",
    "duration=12.520000\n",
    "size=1048576\n",
    "bit_rate=670000"
);

#[cfg(unix)]
fn fake_ffprobe(dir: &Path, output: &str) -> (PathBuf, PathBuf) {
    let args_log = dir.join("ffprobe-args.log");
    let body = format!(
        "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' '{}'\n",
        args_log.display(),
        output.replace('\'', "'\\''")
    );
    let program = write_script(dir, "ffprobe", &body);
    (program, args_log)
}

#[cfg(unix)]
fn fake_ffmpeg(dir: &Path, fixture: &Path) -> (PathBuf, PathBuf) {
    let args_log = dir.join("ffmpeg-args.log");
    let body = format!(
        "printf '%s\\n' \"$@\" > '{}'\nfor last in \"$@\"; do :; done\ncp '{}' \"$last\"",
        args_log.display(),
        fixture.display()
    );
    let program = write_script(dir, "ffmpeg", &body);
    (program, args_log)
}

fn tools(ffmpeg: PathBuf, ffprobe: PathBuf) -> VideoTools {
    VideoTools { ffmpeg, ffprobe }
}

fn read_args(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("read args log")
        .lines()
        .map(str::to_string)
        .collect()
}

#[cfg(unix)]
#[test]
fn probes_key_value_output() {
    let dir = TempDir::new("probe");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"not really a movie").expect("write input");
    let (ffprobe, args_log) = fake_ffprobe(dir.path(), PROBE_OUTPUT);
    let tools = tools(dir.path().join("unused-ffmpeg"), ffprobe);

    let info = tools.probe(&input).expect("probe");
    assert_eq!(info.format_name, "mov,mp4,m4a,3gp,3g2,mj2");
    assert_eq!(info.duration_seconds, Some(12.52));
    assert_eq!(info.bit_rate, Some(670_000));
    assert_eq!(info.size, Some(1_048_576));
    assert_eq!(info.video_streams.len(), 1);
    assert_eq!(info.audio_streams.len(), 1);

    let video = &info.video_streams[0];
    assert_eq!(video.codec, "h264");
    assert_eq!((video.width, video.height), (1920, 1080));
    assert_eq!(video.pix_fmt.as_deref(), Some("yuv420p"));
    assert_eq!(video.duration, Some(12.5));
    let rate = video.frame_rate.expect("frame rate");
    assert!((rate - 29.970_029_970_03).abs() < 1e-6, "{rate}");

    let audio = &info.audio_streams[0];
    assert_eq!(audio.codec, "aac");
    assert_eq!(audio.sample_rate, Some(48_000));
    assert_eq!(audio.channels, Some(2));

    let args = read_args(&args_log);
    assert_eq!(args[0], "-v");
    assert_eq!(args[1], "error");
    assert_eq!(args[2], "-of");
    assert_eq!(args[3], "default=noprint_wrappers=1");
    assert_eq!(args[4], "-show_format");
    assert_eq!(args[5], "-show_streams");
    assert_eq!(args[6], input.to_string_lossy());
}

#[cfg(unix)]
#[test]
fn probe_failures_are_typed() {
    let dir = TempDir::new("probe-errors");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"input").expect("write input");

    let (ffprobe, _) = fake_ffprobe(dir.path(), "");
    let error = tools(dir.path().join("unused"), ffprobe)
        .probe(&input)
        .unwrap_err();
    assert!(matches!(error, VideoError::EmptyOutput(_)), "{error:?}");

    let failing = write_script(dir.path(), "ffprobe-fail", "echo 'probe boom' >&2\nexit 1");
    let error = tools(dir.path().join("unused"), failing)
        .probe(&input)
        .unwrap_err();
    match &error {
        VideoError::CommandFailed { status, stderr, .. } => {
            assert_eq!(*status, Some(1));
            assert!(stderr.contains("probe boom"), "{stderr}");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let big = write_script(
        dir.path(),
        "ffprobe-big",
        &format!("yes 'index=0' | head -c {}", MAX_PROBE_OUTPUT_BYTES + 4096),
    );
    let error = tools(dir.path().join("unused"), big)
        .probe(&input)
        .unwrap_err();
    assert!(matches!(error, VideoError::OutputTooLarge { .. }));

    let error = tools(
        dir.path().join("unused"),
        dir.path().join("no-such-ffprobe"),
    )
    .probe(&input)
    .unwrap_err();
    assert!(matches!(error, VideoError::ToolNotFound(_)), "{error:?}");

    let error = tools(dir.path().join("unused"), dir.path().join("missing"))
        .probe(&dir.path().join("missing.mp4"))
        .unwrap_err();
    assert!(matches!(error, VideoError::InputNotFound(_)), "{error:?}");
}

#[cfg(unix)]
#[test]
fn extracts_frames_through_fake_ffmpeg() {
    let dir = TempDir::new("extract");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"input").expect("write input");
    let fixture = dir.path().join("frame.png");
    let image = png_bytes();
    fs::write(&fixture, &image).expect("write fixture");
    let (ffmpeg, args_log) = fake_ffmpeg(dir.path(), &fixture);
    let tools = tools(ffmpeg, dir.path().join("unused"));

    let frame = dir.path().join("frame-out.png");
    tools
        .extract_frame(&input, 1.5, &frame)
        .expect("extract frame");
    assert_eq!(fs::read(&frame).expect("read frame"), image);
    let args = read_args(&args_log);
    assert_eq!(args[0], "-v");
    assert_eq!(args[1], "error");
    assert_eq!(args[2], "-ss");
    assert_eq!(args[3], "1.5");
    assert_eq!(args[4], "-i");
    assert_eq!(args[5], input.to_string_lossy());
    let frame_text = frame.to_string_lossy().into_owned();
    assert_eq!(&args[6..], ["-frames:v", "1", "-y", frame_text.as_str()]);

    let thumb = dir.path().join("thumb.png");
    tools
        .extract_thumbnail(&input, 2.0, 64, &thumb)
        .expect("extract thumbnail");
    assert_eq!(fs::read(&thumb).expect("read thumbnail"), image);
    let args = read_args(&args_log);
    assert!(args.windows(2).any(|pair| pair == ["-vf", "scale=64:-2"]));

    let pattern = dir.path().join("key-%03d.png");
    tools
        .extract_keyframes(&input, &pattern, 3)
        .expect("extract keyframes");
    let args = read_args(&args_log);
    assert!(
        args.windows(2)
            .any(|pair| pair == ["-vf", "select=eq(pict_type,I)"])
    );
    assert!(args.windows(2).any(|pair| pair == ["-vsync", "vfr"]));
    assert!(args.windows(2).any(|pair| pair == ["-frames:v", "3"]));
}

#[cfg(unix)]
#[test]
fn frame_at_reads_and_removes_the_temp_png() {
    let dir = TempDir::new("frame-at");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"input").expect("write input");
    let fixture = dir.path().join("frame.png");
    let image = png_bytes();
    fs::write(&fixture, &image).expect("write fixture");
    let (ffmpeg, args_log) = fake_ffmpeg(dir.path(), &fixture);
    let tools = tools(ffmpeg, dir.path().join("unused"));

    let bytes = tools.frame_at(&input, 0.5, 32).expect("frame at");
    assert_eq!(bytes, image);
    let args = read_args(&args_log);
    let output = PathBuf::from(args.last().expect("output argument"));
    assert!(
        output
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("hexcraft-video-frame-"),
        "{output:?}"
    );
    assert!(
        !output.exists(),
        "temporary frame was not removed: {output:?}"
    );
}

#[cfg(unix)]
#[test]
fn rejects_bad_arguments_and_missing_tools() {
    let dir = TempDir::new("validation");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"input").expect("write input");
    let output = dir.path().join("out.png");
    let tools = tools(
        dir.path().join("no-such-ffmpeg"),
        dir.path().join("no-such-ffprobe"),
    );

    assert!(matches!(
        tools.extract_frame(&input, -1.0, &output),
        Err(VideoError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        tools.extract_frame(&input, f64::NAN, &output),
        Err(VideoError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        tools.extract_frame(&input, f64::INFINITY, &output),
        Err(VideoError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        tools.extract_thumbnail(&input, 1.0, 0, &output),
        Err(VideoError::InvalidWidth(0))
    ));
    assert!(matches!(
        tools.extract_keyframes(&input, &output, 0),
        Err(VideoError::InvalidFrameCount(0))
    ));
    assert!(matches!(
        tools.extract_frame(&dir.path().join("missing.mp4"), 1.0, &output),
        Err(VideoError::InputNotFound(_))
    ));
    assert!(matches!(
        tools.extract_frame(&input, 1.0, &output),
        Err(VideoError::ToolNotFound(_))
    ));
}

#[test]
fn is_video_accepts_container_signatures() {
    let mut ts = vec![0u8; 376];
    ts[0] = 0x47;
    ts[188] = 0x47;
    let cases: &[&[u8]] = &[
        b"\0\0\0\x18ftypisom",
        b"\0\0\0\x14ftypqt  ",
        &[0x1A, 0x45, 0xDF, 0xA3],
        b"RIFF\x10\0\0\0AVI LIST",
        &[0x00, 0x00, 0x01, 0xBA],
        &ts,
        b"FLV\x01\x05\0\0\0\x09",
        b"OggS\0\x02",
    ];
    for case in cases {
        assert!(is_video(case), "{case:02X?}");
    }
    for case in [
        &b""[..],
        &b"plain text"[..],
        &b"\x89PNG\r\n\x1a\n"[..],
        &b"\xFF\xD8\xFF\xE0"[..],
        &b"RIFF\x10\0\0\0WAVE"[..],
        &b"ftypisom"[..],
        &[0x47][..],
    ] {
        assert!(!is_video(case), "{case:02X?}");
    }
}

#[test]
fn detect_and_available_are_graceful() {
    if let Some(tools) = VideoTools::detect() {
        assert!(!tools.ffmpeg.as_os_str().is_empty());
        assert!(!tools.ffprobe.as_os_str().is_empty());
        assert!(tools.available());
    }
    let bogus = VideoTools {
        ffmpeg: PathBuf::from("no-such-ffmpeg"),
        ffprobe: PathBuf::from("no-such-ffprobe"),
    };
    assert!(!bogus.available());
}

#[cfg(unix)]
#[test]
fn real_tools_round_trip_when_installed() {
    let Some(tools) = VideoTools::detect() else {
        return;
    };
    let dir = TempDir::new("real");
    let video = dir.path().join("sample.avi");
    let status = Command::new(&tools.ffmpeg)
        .args([
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:s=16x16:d=0.2",
            "-c:v",
            "mpeg4",
            "-y",
        ])
        .arg(&video)
        .status();
    let Ok(status) = status else {
        return;
    };
    if !status.success() || !video.exists() {
        return;
    }
    let info = tools.probe(&video).expect("probe generated video");
    assert!(!info.video_streams.is_empty());
    assert!(info.duration_seconds.is_some());
    let frame = tools.frame_at(&video, 0.0, 16).expect("extract frame");
    assert!(frame.starts_with(b"\x89PNG"));

    let json = tools
        .probe_json(&video)
        .expect("probe generated video as JSON");
    assert_eq!(json.video_streams.len(), info.video_streams.len());
    assert_eq!(json.container(), info.container());
    let tracks = tools.audio_tracks(&video).expect("list audio tracks");
    assert!(tracks.is_empty());

    let around = dir.path().join("around-%02d.png");
    tools
        .extract_frames_around(&video, 0.0, 3, &around)
        .expect("extract frames around");
    let extracted = fs::read_dir(dir.path())
        .expect("read output dir")
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("around-"))
        .count();
    assert!(extracted > 0, "no frame extracted around the timestamp");
}

const WMV_HEADER: [u8; 16] = [
    0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
];

#[test]
fn detects_named_containers() {
    let mkv = [0x1A, 0x45, 0xDF, 0xA3, 0x42, 0x82, 0x88];
    let cases: &[(&[u8], VideoContainer)] = &[
        (b"\0\0\0\x18ftypisom\0\0\0\0isom", VideoContainer::Mp4),
        (b"\0\0\0\x14ftypqt  \0\0\0\0", VideoContainer::Mov),
        (&mkv, VideoContainer::Mkv),
        (b"RIFF\x10\0\0\0AVI LIST", VideoContainer::Avi),
        (&WMV_HEADER, VideoContainer::Wmv),
        (b"FLV\x01\x05\0\0\0\x09", VideoContainer::Flv),
    ];
    for (bytes, expected) in cases {
        assert_eq!(detect_container(bytes), Some(*expected), "{bytes:02X?}");
        assert!(is_video(bytes), "{bytes:02X?}");
        assert_eq!(
            VideoContainer::detect(bytes),
            Some(*expected),
            "{bytes:02X?}"
        );
    }
    for case in [
        &b""[..],
        &b"plain text"[..],
        &b"\x89PNG\r\n\x1a\n"[..],
        &b"RIFF\x10\0\0\0WAVE"[..],
        &b"ftypisom"[..],
        &[0x47][..],
    ] {
        assert_eq!(detect_container(case), None, "{case:02X?}");
        assert!(!is_video(case), "{case:02X?}");
    }
    assert_eq!(VideoContainer::Mp4.extension(), "mp4");
    assert_eq!(VideoContainer::Wmv.extension(), "wmv");
    assert_eq!(
        VideoContainer::from_format_name("matroska,webm"),
        Some(VideoContainer::Mkv)
    );
    assert_eq!(
        VideoContainer::from_format_name("mov,mp4,m4a,3gp,3g2,mj2"),
        Some(VideoContainer::Mp4)
    );
    assert_eq!(VideoContainer::from_format_name("unknown"), None);
}

#[test]
fn container_detection_reads_files_without_tools() {
    let dir = TempDir::new("container-file");
    let mkv = dir.path().join("movie.mkv");
    fs::write(&mkv, [0x1A, 0x45, 0xDF, 0xA3, 0x00]).expect("write mkv header");
    assert_eq!(
        detect_container_file(&mkv).expect("detect mkv"),
        Some(VideoContainer::Mkv)
    );

    let text = dir.path().join("notes.txt");
    fs::write(&text, b"plain text").expect("write text");
    assert_eq!(detect_container_file(&text).expect("detect text"), None);

    assert!(matches!(
        detect_container_file(&dir.path().join("missing.mkv")),
        Err(VideoError::InputNotFound(_))
    ));
}

const PROBE_JSON: &str = r#"{
  "streams": [
    {
      "index": 0,
      "codec_name": "h264",
      "codec_type": "video",
      "width": 1920,
      "height": 1080,
      "pix_fmt": "yuv420p",
      "r_frame_rate": "30000/1001",
      "avg_frame_rate": "30000/1001",
      "duration": "12.500000"
    },
    {
      "index": 1,
      "codec_name": "aac",
      "codec_type": "audio",
      "sample_rate": "48000",
      "channels": 2
    }
  ],
  "format": {
    "filename": "movie.mp4",
    "format_name": "mov,mp4,m4a,3gp,3g2,mj2",
    "duration": "12.520000",
    "size": "1048576",
    "bit_rate": "670000"
  }
}"#;

#[test]
fn parses_ffprobe_json_output() {
    let info = parse_probe_json(PROBE_JSON).expect("parse ffprobe json");
    assert_eq!(info.format_name, "mov,mp4,m4a,3gp,3g2,mj2");
    assert_eq!(info.duration_seconds, Some(12.52));
    assert_eq!(info.bit_rate, Some(670_000));
    assert_eq!(info.size, Some(1_048_576));
    assert_eq!(info.container(), Some(VideoContainer::Mp4));

    assert_eq!(info.video_streams.len(), 1);
    let video = &info.video_streams[0];
    assert_eq!(video.codec, "h264");
    assert_eq!((video.width, video.height), (1920, 1080));
    assert_eq!(video.pix_fmt.as_deref(), Some("yuv420p"));
    assert_eq!(video.duration, Some(12.5));
    let rate = video.frame_rate.expect("frame rate");
    assert!((rate - 29.970_029_970_03).abs() < 1e-6, "{rate}");

    assert_eq!(info.audio_streams.len(), 1);
    let audio = &info.audio_streams[0];
    assert_eq!(audio.codec, "aac");
    assert_eq!(audio.sample_rate, Some(48_000));
    assert_eq!(audio.channels, Some(2));

    let escaped =
        parse_probe_json(r#"{"format":{"format_name":"a\u00e9b"}}"#).expect("parse escaped string");
    assert_eq!(escaped.format_name, "aéb");
    let emoji = parse_probe_json(r#"{"format":{"format_name":"\ud83d\ude00"}}"#)
        .expect("parse surrogate pair");
    assert_eq!(emoji.format_name, "😀");
    let numeric = parse_probe_json(r#"{"format":{"format_name":"avi","duration":1.25}}"#)
        .expect("parse numeric duration");
    assert_eq!(numeric.duration_seconds, Some(1.25));
    assert_eq!(numeric.container(), Some(VideoContainer::Avi));
}

#[test]
fn malformed_json_is_rejected_without_panicking() {
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    let bad: &[&str] = &[
        "",
        "{",
        "{\"streams\": [}",
        "{\"format\": {\"format_name\": }}",
        "{\"format\": {\"duration\": 1e999}}",
        "{\"streams\": \"not an array\"}",
        "{\"format\": {\"format_name\": \"avi\"} trailing",
        "{\"format\": {\"format_name\": \"\\uD800\"}}",
        "{\"format\": {\"format_name\": \"\\uZZZZ\"}}",
        "{\"format\": {\"format_name\": \"unterminated}}",
        "null",
        deep.as_str(),
    ];
    for case in bad {
        assert!(parse_probe_json(case).is_none(), "{case:?}");
    }
    for end in PROBE_JSON.char_indices().map(|(index, _)| index) {
        let _ = parse_probe_json(&PROBE_JSON[..end]);
    }
}

#[cfg(unix)]
#[test]
fn probes_json_through_fake_ffprobe() {
    let dir = TempDir::new("probe-json");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"input").expect("write input");
    let (ffprobe, args_log) = fake_ffprobe(dir.path(), PROBE_JSON);
    let tools = tools(dir.path().join("unused-ffmpeg"), ffprobe);

    let info = tools.probe_json(&input).expect("probe json");
    assert_eq!(info.video_streams.len(), 1);
    let args = read_args(&args_log);
    assert_eq!(&args[..4], ["-v", "error", "-of", "json"]);
    assert_eq!(
        &args[4..],
        [
            "-show_format",
            "-show_streams",
            input.to_string_lossy().as_ref()
        ]
    );
}

const AUDIO_STREAMS: &str = concat!(
    "index=1\n",
    "codec_name=aac\n",
    "codec_type=audio\n",
    "sample_rate=48000\n",
    "channels=2\n",
    "channel_layout=stereo\n",
    "bit_rate=128000\n",
    "duration=12.500000\n",
    "TAG:language=eng\n",
    "TAG:title=Main\n",
    "index=2\n",
    "codec_name=ac3\n",
    "codec_type=audio\n",
    "sample_rate=48000\n",
    "channels=6\n",
    "channel_layout=5.1(side)\n",
    "TAG:language=deu\n",
    "index=3\n",
    "codec_name=h264\n",
    "codec_type=video\n",
);

#[test]
fn parses_audio_tracks_from_key_value_output() {
    let tracks = parse_audio_tracks(AUDIO_STREAMS);
    assert_eq!(tracks.len(), 2);
    assert_eq!(tracks[0].index, 1);
    assert_eq!(tracks[0].codec, "aac");
    assert_eq!(tracks[0].sample_rate, Some(48_000));
    assert_eq!(tracks[0].channels, Some(2));
    assert_eq!(tracks[0].channel_layout.as_deref(), Some("stereo"));
    assert_eq!(tracks[0].bit_rate, Some(128_000));
    assert_eq!(tracks[0].duration, Some(12.5));
    assert_eq!(tracks[0].language.as_deref(), Some("eng"));
    assert_eq!(tracks[0].title.as_deref(), Some("Main"));
    assert_eq!(tracks[1].index, 2);
    assert_eq!(tracks[1].codec, "ac3");
    assert_eq!(tracks[1].channels, Some(6));
    assert_eq!(tracks[1].language.as_deref(), Some("deu"));
    assert_eq!(tracks[1].title, None);
    assert!(parse_audio_tracks("no sections here").is_empty());
}

#[cfg(unix)]
#[test]
fn lists_audio_tracks_through_fake_ffprobe() {
    let dir = TempDir::new("audio-tracks");
    let input = dir.path().join("movie.mkv");
    fs::write(&input, b"input").expect("write input");
    let (ffprobe, args_log) = fake_ffprobe(dir.path(), AUDIO_STREAMS);
    let probe_tools = tools(dir.path().join("unused-ffmpeg"), ffprobe);

    let tracks = probe_tools.audio_tracks(&input).expect("audio tracks");
    assert_eq!(tracks.len(), 2);
    let args = read_args(&args_log);
    assert_eq!(
        &args[..],
        [
            "-v",
            "error",
            "-of",
            "default=noprint_wrappers=1",
            "-select_streams",
            "a",
            "-show_streams",
            input.to_string_lossy().as_ref()
        ]
    );

    let (empty_ffprobe, _) = fake_ffprobe(dir.path(), "");
    let empty = tools(dir.path().join("unused-ffmpeg"), empty_ffprobe)
        .audio_tracks(&input)
        .expect("empty audio tracks");
    assert!(empty.is_empty());
}

#[cfg(unix)]
#[test]
fn extracts_bounded_frames_around_a_timestamp() {
    let dir = TempDir::new("frames-around");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"input").expect("write input");
    let fixture = dir.path().join("frame.png");
    fs::write(&fixture, png_bytes()).expect("write fixture");
    let (ffmpeg, args_log) = fake_ffmpeg(dir.path(), &fixture);
    let tools = tools(ffmpeg, dir.path().join("unused"));
    let pattern = dir.path().join("frame-%03d.png");

    tools
        .extract_frames_around(&input, 2.2, 5, &pattern)
        .expect("extract around");
    let args = read_args(&args_log);
    assert_eq!(&args[..2], ["-v", "error"]);
    assert_eq!(args[2], "-ss");
    assert_eq!(args[3], "1.7");
    assert_eq!(args[4], "-i");
    assert_eq!(args[5], input.to_string_lossy());
    assert!(args.windows(2).any(|pair| pair == ["-frames:v", "5"]));
    assert!(args.iter().any(|arg| arg == "-an"));

    tools
        .extract_frames_around(&input, 0.2, 1, &pattern)
        .expect("extract at the start");
    let args = read_args(&args_log);
    assert_eq!(args[3], "0");

    assert!(matches!(
        tools.extract_frames_around(&input, 1.0, 0, &pattern),
        Err(VideoError::InvalidFrameCount(0))
    ));
    let too_many = tools
        .extract_frames_around(&input, 1.0, MAX_EXTRACT_FRAMES + 1, &pattern)
        .unwrap_err();
    assert!(matches!(
        too_many,
        VideoError::FrameCountTooLarge {
            requested,
            limit: MAX_EXTRACT_FRAMES
        } if requested == MAX_EXTRACT_FRAMES + 1
    ));
    assert!(too_many.to_string().contains("exceeds the limit"));
    assert!(matches!(
        tools.extract_frames_around(&input, f64::NAN, 1, &pattern),
        Err(VideoError::InvalidTimestamp(_))
    ));
}

#[test]
fn missing_tools_degrade_to_typed_errors() {
    let dir = TempDir::new("missing-tools");
    let input = dir.path().join("movie.mp4");
    fs::write(&input, b"\0\0\0\x18ftypisom").expect("write input");
    let tools = tools(
        dir.path().join("no-such-ffmpeg"),
        dir.path().join("no-such-ffprobe"),
    );
    assert!(!tools.available());
    assert!(matches!(
        tools.probe(&input),
        Err(VideoError::ToolNotFound(_))
    ));
    assert!(matches!(
        tools.probe_json(&input),
        Err(VideoError::ToolNotFound(_))
    ));
    assert!(matches!(
        tools.audio_tracks(&input),
        Err(VideoError::ToolNotFound(_))
    ));
    assert!(matches!(
        tools.extract_frames_around(&input, 1.0, 2, &dir.path().join("frame-%d.png")),
        Err(VideoError::ToolNotFound(_))
    ));
    assert_eq!(
        detect_container_file(&input).expect("detect mp4"),
        Some(VideoContainer::Mp4)
    );
    match VideoTools::detect() {
        Some(_) => assert!(VideoTools::detect_or_error().is_ok()),
        None => assert!(matches!(
            VideoTools::detect_or_error(),
            Err(VideoError::ToolNotFound(_))
        )),
    }
}
