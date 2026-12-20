//! Video metadata and frame extraction through ffmpeg and ffprobe.
//!
//! The module runs the two external tools and parses ffprobe's key=value and
//! JSON output with a small internal parser, so no media decoder or JSON
//! library is pulled in. Containers are also recognized from magic bytes
//! alone, which still works when the tools are missing. Every command's
//! output is capped, a missing input or tool is a typed error, and hostile
//! timestamps or frame sizes are rejected before a command is built.

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

/// Largest ffprobe output accepted, in bytes.
pub const MAX_PROBE_OUTPUT_BYTES: usize = 1024 * 1024;

/// Largest frame count one extraction may request.
pub const MAX_EXTRACT_FRAMES: u32 = 1000;
/// Largest extracted PNG a face scan reads, in bytes.
const MAX_FACE_FRAME_BYTES: u64 = 32 * 1024 * 1024;

/// Largest diagnostic output kept from ffmpeg, in bytes.
const MAX_TOOL_OUTPUT_BYTES: usize = 64 * 1024;
/// Longest stderr excerpt put into an error message, in characters.
const MAX_ERROR_STDERR_CHARS: usize = 2048;
/// Bytes read from a file to detect its container.
const CONTAINER_HEADER_BYTES: usize = 32;
/// Longest JSON nesting accepted from ffprobe.
const MAX_JSON_DEPTH: usize = 32;
/// Seconds before the requested timestamp that frame extraction starts.
const FRAME_SEEK_MARGIN_SECONDS: f64 = 0.5;
/// Frame seeks are rounded to milliseconds.
const SEEK_MILLIS_PER_SECOND: f64 = 1000.0;

const EBML_MAGIC: [u8; 4] = [0x1A, 0x45, 0xDF, 0xA3];
const MPEG_PS_MAGIC: [u8; 4] = [0x00, 0x00, 0x01, 0xBA];
const ASF_MAGIC: [u8; 16] = [
    0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
];

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// The two executables the module uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoTools {
    pub ffmpeg: PathBuf,
    pub ffprobe: PathBuf,
}

impl VideoTools {
    /// Find working tools, preferring `FFMPEG` and `FFPROBE` over the names.
    pub fn detect() -> Option<VideoTools> {
        let ffmpeg = find_tool("FFMPEG", "ffmpeg")?;
        let ffprobe = find_tool("FFPROBE", "ffprobe")?;
        Some(VideoTools { ffmpeg, ffprobe })
    }

    /// Find working tools or report the first configured executable that is
    /// missing, so a caller can degrade instead of failing later.
    pub fn detect_or_error() -> Result<VideoTools, VideoError> {
        let ffmpeg = find_tool("FFMPEG", "ffmpeg")
            .ok_or_else(|| VideoError::ToolNotFound(configured_tool("FFMPEG", "ffmpeg")))?;
        let ffprobe = find_tool("FFPROBE", "ffprobe")
            .ok_or_else(|| VideoError::ToolNotFound(configured_tool("FFPROBE", "ffprobe")))?;
        Ok(VideoTools { ffmpeg, ffprobe })
    }

    /// Whether both configured executables run.
    pub fn available(&self) -> bool {
        tool_works(&self.ffmpeg) && tool_works(&self.ffprobe)
    }

    /// Read the container format and stream list of `path`.
    pub fn probe(&self, path: &Path) -> Result<VideoInfo, VideoError> {
        check_input(path)?;
        let mut command = Command::new(&self.ffprobe);
        command
            .arg("-v")
            .arg("error")
            .arg("-of")
            .arg("default=noprint_wrappers=1")
            .arg("-show_format")
            .arg("-show_streams")
            .arg("-show_chapters")
            .arg(path);
        let output = run_tool(command, MAX_PROBE_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
            .map_err(|error| tool_io_error(&self.ffprobe, error))?;
        self.check_probe_status(&output)?;
        if probe_is_empty(&output) {
            return Err(VideoError::EmptyOutput(self.ffprobe.clone()));
        }
        parse_probe(&probe_text(&output)).ok_or_else(|| VideoError::InvalidOutput {
            program: self.ffprobe.clone(),
            reason: "no format or stream fields",
        })
    }

    /// Read the container format and stream list of `path` from ffprobe's
    /// JSON output.
    pub fn probe_json(&self, path: &Path) -> Result<VideoInfo, VideoError> {
        check_input(path)?;
        let mut command = Command::new(&self.ffprobe);
        command
            .arg("-v")
            .arg("error")
            .arg("-of")
            .arg("json")
            .arg("-show_format")
            .arg("-show_streams")
            .arg("-show_chapters")
            .arg(path);
        let output = run_tool(command, MAX_PROBE_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
            .map_err(|error| tool_io_error(&self.ffprobe, error))?;
        self.check_probe_status(&output)?;
        if probe_is_empty(&output) {
            return Err(VideoError::EmptyOutput(self.ffprobe.clone()));
        }
        parse_probe_json(&probe_text(&output)).ok_or_else(|| VideoError::InvalidOutput {
            program: self.ffprobe.clone(),
            reason: "no JSON format or stream fields",
        })
    }

    /// List the audio tracks of `path`, with their stream indexes and tags.
    /// A file without audio tracks yields an empty list.
    pub fn audio_tracks(&self, path: &Path) -> Result<Vec<AudioTrack>, VideoError> {
        check_input(path)?;
        let mut command = Command::new(&self.ffprobe);
        command
            .arg("-v")
            .arg("error")
            .arg("-of")
            .arg("default=noprint_wrappers=1")
            .arg("-select_streams")
            .arg("a")
            .arg("-show_streams")
            .arg(path);
        let output = run_tool(command, MAX_PROBE_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
            .map_err(|error| tool_io_error(&self.ffprobe, error))?;
        self.check_probe_status(&output)?;
        Ok(parse_audio_tracks(&probe_text(&output)))
    }

    /// List the subtitle streams of `path`, with their indexes and tags.
    /// A file without subtitle streams yields an empty list.
    pub fn subtitle_tracks(&self, path: &Path) -> Result<Vec<SubtitleStream>, VideoError> {
        check_input(path)?;
        let mut command = Command::new(&self.ffprobe);
        command
            .arg("-v")
            .arg("error")
            .arg("-of")
            .arg("default=noprint_wrappers=1")
            .arg("-select_streams")
            .arg("s")
            .arg("-show_streams")
            .arg(path);
        let output = run_tool(command, MAX_PROBE_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
            .map_err(|error| tool_io_error(&self.ffprobe, error))?;
        self.check_probe_status(&output)?;
        Ok(parse_subtitle_tracks(&probe_text(&output)))
    }

    /// List the attachment streams of `path`, with their indexes and tags.
    /// A file without attachments yields an empty list.
    pub fn attachment_tracks(&self, path: &Path) -> Result<Vec<AttachmentStream>, VideoError> {
        check_input(path)?;
        let mut command = Command::new(&self.ffprobe);
        command
            .arg("-v")
            .arg("error")
            .arg("-of")
            .arg("default=noprint_wrappers=1")
            .arg("-select_streams")
            .arg("t")
            .arg("-show_streams")
            .arg(path);
        let output = run_tool(command, MAX_PROBE_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
            .map_err(|error| tool_io_error(&self.ffprobe, error))?;
        self.check_probe_status(&output)?;
        Ok(parse_attachment_tracks(&probe_text(&output)))
    }

    /// List the chapters of `path`. A file without chapters yields an
    /// empty list.
    pub fn chapters(&self, path: &Path) -> Result<Vec<Chapter>, VideoError> {
        check_input(path)?;
        let mut command = Command::new(&self.ffprobe);
        command
            .arg("-v")
            .arg("error")
            .arg("-of")
            .arg("default=noprint_wrappers=1")
            .arg("-show_chapters")
            .arg(path);
        let output = run_tool(command, MAX_PROBE_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
            .map_err(|error| tool_io_error(&self.ffprobe, error))?;
        self.check_probe_status(&output)?;
        Ok(parse_chapters(&probe_text(&output)))
    }

    /// Extract the frame at `timestamp_seconds` as a PNG.
    pub fn extract_frame(
        &self,
        input: &Path,
        timestamp_seconds: f64,
        output_png: &Path,
    ) -> Result<(), VideoError> {
        check_timestamp(timestamp_seconds)?;
        check_input(input)?;
        let mut command = Command::new(&self.ffmpeg);
        command
            .arg("-v")
            .arg("error")
            .arg("-ss")
            .arg(timestamp_arg(timestamp_seconds))
            .arg("-i")
            .arg(input)
            .arg("-frames:v")
            .arg("1")
            .arg("-y")
            .arg(output_png);
        self.run_ffmpeg(command)?;
        check_output(output_png)
    }

    /// Extract the frame at `at_seconds`, scaled to `max_width` pixels wide.
    pub fn extract_thumbnail(
        &self,
        input: &Path,
        at_seconds: f64,
        max_width: u32,
        output: &Path,
    ) -> Result<(), VideoError> {
        check_timestamp(at_seconds)?;
        check_width(max_width)?;
        check_input(input)?;
        let mut command = Command::new(&self.ffmpeg);
        command
            .arg("-v")
            .arg("error")
            .arg("-ss")
            .arg(timestamp_arg(at_seconds))
            .arg("-i")
            .arg(input)
            .arg("-frames:v")
            .arg("1")
            .arg("-vf")
            .arg(format!("scale={max_width}:-2"))
            .arg("-y")
            .arg(output);
        self.run_ffmpeg(command)?;
        check_output(output)
    }

    /// Extract up to `max_frames` I-frames to `output_pattern`, such as
    /// `frames/key-%03d.png`.
    pub fn extract_keyframes(
        &self,
        input: &Path,
        output_pattern: &Path,
        max_frames: u32,
    ) -> Result<(), VideoError> {
        check_frames(max_frames)?;
        check_input(input)?;
        let mut command = Command::new(&self.ffmpeg);
        command
            .arg("-v")
            .arg("error")
            .arg("-i")
            .arg(input)
            .arg("-vf")
            .arg(r"select=eq(pict_type\,I)")
            .arg("-vsync")
            .arg("vfr")
            .arg("-frames:v")
            .arg(max_frames.to_string())
            .arg("-y")
            .arg(output_pattern);
        self.run_ffmpeg(command)
    }

    /// Extract up to `max_frames` I-frames and run frontal-face detection on
    /// each one, returning the face boxes per frame in extraction order.
    ///
    /// The extracted files live in a temporary directory that is removed on
    /// return; oversized frames are skipped rather than decoded.
    pub fn scan_faces_in_keyframes(
        &self,
        input: &Path,
        max_frames: u32,
    ) -> Result<Vec<FrameFaces>, VideoError> {
        check_frames(max_frames)?;
        check_frame_limit(max_frames)?;
        check_input(input)?;
        let dir = TempFrameDir::new().map_err(|source| VideoError::Io {
            action: "create",
            path: std::env::temp_dir(),
            source,
        })?;
        let pattern = dir.path.join("frame-%03d.png");
        self.extract_keyframes(input, &pattern, max_frames)?;
        let mut paths: Vec<PathBuf> = fs::read_dir(&dir.path)
            .map_err(|source| VideoError::Io {
                action: "read",
                path: dir.path.clone(),
                source,
            })?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "png"))
            .collect();
        paths.sort();
        let mut frames = Vec::new();
        for (index, path) in paths.iter().enumerate().take(max_frames as usize) {
            let size = fs::metadata(path)
                .map_err(|source| VideoError::Io {
                    action: "stat",
                    path: path.clone(),
                    source,
                })?
                .len();
            if size > MAX_FACE_FRAME_BYTES {
                continue;
            }
            let bytes = fs::read(path).map_err(|source| VideoError::Io {
                action: "read",
                path: path.clone(),
                source,
            })?;
            frames.push(FrameFaces {
                index,
                boxes: crate::media::detect_faces_in_image(&bytes),
            });
        }
        Ok(frames)
    }

    /// Extract one frame to a temporary PNG and return its bytes.
    pub fn frame_at(
        &self,
        input: &Path,
        at_seconds: f64,
        max_width: u32,
    ) -> Result<Vec<u8>, VideoError> {
        check_timestamp(at_seconds)?;
        check_width(max_width)?;
        check_input(input)?;
        let temp = TempFrame::new();
        self.extract_thumbnail(input, at_seconds, max_width, &temp.path)?;
        let bytes = fs::read(&temp.path).map_err(|source| VideoError::Io {
            action: "read",
            path: temp.path.clone(),
            source,
        })?;
        if bytes.is_empty() {
            return Err(VideoError::EmptyFrame(temp.path.clone()));
        }
        Ok(bytes)
    }

    /// Extract up to `max_frames` frames starting just before `at_seconds`
    /// to `output_pattern`, such as `frames/frame-%03d.png`. Seeking starts
    /// half a second before the timestamp (but never before zero) so the
    /// frame at the timestamp is included; `max_frames` is capped at
    /// [`MAX_EXTRACT_FRAMES`].
    pub fn extract_frames_around(
        &self,
        input: &Path,
        at_seconds: f64,
        max_frames: u32,
        output_pattern: &Path,
    ) -> Result<(), VideoError> {
        check_timestamp(at_seconds)?;
        check_frames(max_frames)?;
        check_frame_limit(max_frames)?;
        check_input(input)?;
        let mut command = Command::new(&self.ffmpeg);
        command
            .arg("-v")
            .arg("error")
            .arg("-ss")
            .arg(timestamp_arg(seek_start(at_seconds)))
            .arg("-i")
            .arg(input)
            .arg("-an")
            .arg("-frames:v")
            .arg(max_frames.to_string())
            .arg("-y")
            .arg(output_pattern);
        self.run_ffmpeg(command)
    }

    /// Extract the subtitle stream at `stream_index` (an absolute stream
    /// index, as reported in [`SubtitleStream::index`]) to `output`, whose
    /// extension selects the subtitle format, such as `subs.srt`.
    pub fn extract_subtitle(
        &self,
        input: &Path,
        stream_index: u32,
        output: &Path,
    ) -> Result<(), VideoError> {
        check_input(input)?;
        let mut command = Command::new(&self.ffmpeg);
        command
            .arg("-v")
            .arg("error")
            .arg("-i")
            .arg(input)
            .arg("-map")
            .arg(format!("0:{stream_index}"))
            .arg("-y")
            .arg(output);
        self.run_ffmpeg(command)?;
        check_stream_output(output)
    }

    /// Extract the attachment stream at `stream_index` (an absolute stream
    /// index, as reported in [`AttachmentStream::index`]) verbatim to
    /// `output`. An existing `output` is replaced.
    pub fn extract_attachment(
        &self,
        input: &Path,
        stream_index: u32,
        output: &Path,
    ) -> Result<(), VideoError> {
        check_input(input)?;
        match fs::remove_file(output) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(VideoError::Io {
                    action: "remove",
                    path: output.to_path_buf(),
                    source,
                });
            }
        }
        let mut command = Command::new(&self.ffmpeg);
        command
            .arg("-v")
            .arg("error")
            .arg("-y")
            .arg(format!("-dump_attachment:{stream_index}"))
            .arg(output)
            .arg("-i")
            .arg(input)
            .arg("-f")
            .arg("null")
            .arg("-");
        self.run_ffmpeg(command)?;
        check_stream_output(output)
    }

    fn check_probe_status(&self, output: &CommandOutput) -> Result<(), VideoError> {
        if output.stdout_truncated {
            return Err(VideoError::OutputTooLarge {
                program: self.ffprobe.clone(),
                limit: MAX_PROBE_OUTPUT_BYTES,
            });
        }
        if !output.success {
            return Err(VideoError::CommandFailed {
                program: self.ffprobe.clone(),
                status: output.code,
                stderr: stderr_excerpt(&output.stderr),
            });
        }
        Ok(())
    }

    fn run_ffmpeg(&self, command: Command) -> Result<(), VideoError> {
        let output = run_tool(command, MAX_TOOL_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
            .map_err(|error| tool_io_error(&self.ffmpeg, error))?;
        if output.stdout_truncated || output.stderr_truncated {
            return Err(VideoError::OutputTooLarge {
                program: self.ffmpeg.clone(),
                limit: MAX_TOOL_OUTPUT_BYTES,
            });
        }
        if !output.success {
            return Err(VideoError::CommandFailed {
                program: self.ffmpeg.clone(),
                status: output.code,
                stderr: stderr_excerpt(&output.stderr),
            });
        }
        Ok(())
    }
}

fn find_tool(env_var: &str, name: &str) -> Option<PathBuf> {
    let configured = configured_tool(env_var, name);
    let default = PathBuf::from(name);
    let mut candidates = vec![configured.clone()];
    if configured != default {
        candidates.push(default);
    }
    candidates.into_iter().find(|program| tool_works(program))
}

fn configured_tool(env_var: &str, name: &str) -> PathBuf {
    std::env::var_os(env_var)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(name))
}

fn tool_works(program: &Path) -> bool {
    let mut command = Command::new(program);
    command.arg("-version");
    run_tool(command, MAX_TOOL_OUTPUT_BYTES, MAX_TOOL_OUTPUT_BYTES)
        .map(|output| output.success)
        .unwrap_or(false)
}

/// The container and streams read from one file.
/// Frontal faces detected in one extracted video frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameFaces {
    /// Zero-based index of the frame in extraction order.
    pub index: usize,
    /// Face rectangles in frame pixel coordinates.
    pub boxes: Vec<crate::media::FaceBox>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VideoInfo {
    pub format_name: String,
    pub duration_seconds: Option<f64>,
    pub bit_rate: Option<u64>,
    pub size: Option<u64>,
    pub video_streams: Vec<VideoStream>,
    pub audio_streams: Vec<AudioStream>,
    pub subtitle_streams: Vec<SubtitleStream>,
    pub attachment_streams: Vec<AttachmentStream>,
    pub chapters: Vec<Chapter>,
}

impl VideoInfo {
    /// The container named by ffprobe's `format_name`, when recognized.
    /// ffprobe reports MP4 and QuickTime under one combined name, which is
    /// mapped to [`VideoContainer::Mp4`].
    pub fn container(&self) -> Option<VideoContainer> {
        VideoContainer::from_format_name(&self.format_name)
    }
}

/// One video stream.
#[derive(Clone, Debug, PartialEq)]
pub struct VideoStream {
    pub index: u32,
    pub codec: String,
    pub width: u32,
    pub height: u32,
    pub frame_rate: Option<f64>,
    pub pix_fmt: Option<String>,
    pub duration: Option<f64>,
    pub language: Option<String>,
    pub title: Option<String>,
    /// A still picture attached to the container (cover art), not a
    /// moving video track.
    pub is_attached_pic: bool,
}

/// One audio stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioStream {
    pub index: u32,
    pub codec: String,
    pub sample_rate: Option<u32>,
    pub channels: Option<u32>,
    pub channel_layout: Option<String>,
    pub bit_rate: Option<u64>,
    pub language: Option<String>,
    pub title: Option<String>,
}

/// One subtitle stream.
#[derive(Clone, Debug, PartialEq)]
pub struct SubtitleStream {
    pub index: u32,
    pub codec: String,
    pub duration: Option<f64>,
    pub language: Option<String>,
    pub title: Option<String>,
    pub is_default: bool,
    pub is_forced: bool,
}

/// One attachment stream: an embedded file such as a font or a note.
/// The codec is the container's generic attachment codec (`unknown`
/// where ffprobe reports none); `filename` and `mimetype` name the
/// embedded file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentStream {
    pub index: u32,
    pub codec: String,
    pub filename: Option<String>,
    pub mimetype: Option<String>,
    pub language: Option<String>,
    pub title: Option<String>,
}

/// One chapter of a file.
#[derive(Clone, Debug, PartialEq)]
pub struct Chapter {
    pub id: Option<u64>,
    pub start_seconds: Option<f64>,
    pub end_seconds: Option<f64>,
    pub title: Option<String>,
}

/// One audio track with its stream index and tags.
#[derive(Clone, Debug, PartialEq)]
pub struct AudioTrack {
    pub index: u32,
    pub codec: String,
    pub sample_rate: Option<u32>,
    pub channels: Option<u32>,
    pub channel_layout: Option<String>,
    pub bit_rate: Option<u64>,
    pub duration: Option<f64>,
    pub language: Option<String>,
    pub title: Option<String>,
}

/// A video container recognized from the first bytes of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoContainer {
    /// MP4 and its ISO base media relatives.
    Mp4,
    /// QuickTime movie (`ftyp` brand `qt  `).
    Mov,
    /// Matroska or WebM (EBML).
    Mkv,
    /// AVI (RIFF).
    Avi,
    /// Windows Media through ASF.
    Wmv,
    /// Flash video.
    Flv,
    /// MPEG transport stream.
    MpegTs,
    /// MPEG program stream.
    MpegPs,
    /// Ogg.
    Ogg,
}

impl VideoContainer {
    /// Detect a container from the leading bytes.
    pub fn detect(bytes: &[u8]) -> Option<VideoContainer> {
        if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
            return Some(if &bytes[8..12] == b"qt  " {
                VideoContainer::Mov
            } else {
                VideoContainer::Mp4
            });
        }
        if bytes.starts_with(&EBML_MAGIC) {
            return Some(VideoContainer::Mkv);
        }
        if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
            return Some(VideoContainer::Avi);
        }
        if bytes.starts_with(&ASF_MAGIC) {
            return Some(VideoContainer::Wmv);
        }
        if bytes.starts_with(b"FLV") {
            return Some(VideoContainer::Flv);
        }
        if bytes.starts_with(&MPEG_PS_MAGIC) {
            return Some(VideoContainer::MpegPs);
        }
        if is_mpeg_ts(bytes) {
            return Some(VideoContainer::MpegTs);
        }
        if bytes.starts_with(b"OggS") {
            return Some(VideoContainer::Ogg);
        }
        None
    }

    /// Detect the container named by ffprobe's comma-separated `format_name`.
    pub fn from_format_name(format_name: &str) -> Option<VideoContainer> {
        let names: Vec<&str> = format_name.split(',').map(str::trim).collect();
        let has = |name: &str| names.contains(&name);
        if has("mp4") || has("m4a") || has("m4v") || has("3gp") || has("3g2") || has("mj2") {
            return Some(VideoContainer::Mp4);
        }
        if has("mov") {
            return Some(VideoContainer::Mov);
        }
        if has("matroska") || has("webm") {
            return Some(VideoContainer::Mkv);
        }
        if has("avi") {
            return Some(VideoContainer::Avi);
        }
        if has("asf") {
            return Some(VideoContainer::Wmv);
        }
        if has("flv") {
            return Some(VideoContainer::Flv);
        }
        if has("mpegts") {
            return Some(VideoContainer::MpegTs);
        }
        if has("mpeg") {
            return Some(VideoContainer::MpegPs);
        }
        if has("ogg") {
            return Some(VideoContainer::Ogg);
        }
        None
    }

    /// The usual file extension, without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            VideoContainer::Mp4 => "mp4",
            VideoContainer::Mov => "mov",
            VideoContainer::Mkv => "mkv",
            VideoContainer::Avi => "avi",
            VideoContainer::Wmv => "wmv",
            VideoContainer::Flv => "flv",
            VideoContainer::MpegTs => "ts",
            VideoContainer::MpegPs => "mpg",
            VideoContainer::Ogg => "ogg",
        }
    }
}

/// Detect the container of `bytes`, if it starts with a known signature.
pub fn detect_container(bytes: &[u8]) -> Option<VideoContainer> {
    VideoContainer::detect(bytes)
}

/// Read the start of `path` and detect its container without external tools.
pub fn detect_container_file(path: &Path) -> Result<Option<VideoContainer>, VideoError> {
    check_input(path)?;
    let mut file = fs::File::open(path).map_err(|source| VideoError::Io {
        action: "open",
        path: path.to_path_buf(),
        source,
    })?;
    let mut header = [0u8; CONTAINER_HEADER_BYTES];
    let mut filled = 0;
    while filled < header.len() {
        match file.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(VideoError::Io {
                    action: "read",
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(VideoContainer::detect(&header[..filled]))
}

/// Whether `bytes` start with a video container signature.
pub fn is_video(bytes: &[u8]) -> bool {
    VideoContainer::detect(bytes).is_some()
}

fn is_mpeg_ts(bytes: &[u8]) -> bool {
    bytes.len() >= 188 && bytes[0] == 0x47 && (bytes.len() < 376 || bytes[188] == 0x47)
}

#[derive(Default)]
struct StreamDraft {
    index: Option<u32>,
    codec_type: Option<String>,
    codec: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    frame_rate: Option<f64>,
    pix_fmt: Option<String>,
    duration: Option<f64>,
    sample_rate: Option<u32>,
    channels: Option<u32>,
    channel_layout: Option<String>,
    bit_rate: Option<u64>,
    language: Option<String>,
    title: Option<String>,
    filename: Option<String>,
    mimetype: Option<String>,
    is_default: bool,
    is_forced: bool,
    is_attached_pic: bool,
    pending_id: Option<String>,
}

#[derive(Default)]
struct ChapterDraft {
    id: Option<u64>,
    time_base: Option<f64>,
    start_pts: Option<f64>,
    end_pts: Option<f64>,
    start_seconds: Option<f64>,
    end_seconds: Option<f64>,
    title: Option<String>,
}

impl ChapterDraft {
    fn finish(self) -> Chapter {
        Chapter {
            id: self.id,
            start_seconds: chapter_seconds(self.start_seconds, self.start_pts, self.time_base),
            end_seconds: chapter_seconds(self.end_seconds, self.end_pts, self.time_base),
            title: self.title,
        }
    }
}

fn chapter_seconds(seconds: Option<f64>, pts: Option<f64>, time_base: Option<f64>) -> Option<f64> {
    seconds
        .or(match (pts, time_base) {
            (Some(pts), Some(base)) => Some(pts * base),
            _ => None,
        })
        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
}

fn push_chapter(chapters: &mut Vec<Chapter>, draft: Option<ChapterDraft>) {
    if let Some(draft) = draft {
        chapters.push(draft.finish());
    }
}

#[derive(Default)]
struct FormatDraft {
    format_name: Option<String>,
    duration: Option<f64>,
    bit_rate: Option<u64>,
    size: Option<u64>,
}

#[derive(Default)]
struct ProbeSections {
    streams: Vec<StreamDraft>,
    chapters: Vec<Chapter>,
    format: FormatDraft,
    saw_field: bool,
}

/// Parse ffprobe's `default=noprint_wrappers=1` output. The default writer
/// emits each stream as a run of `key=value` lines starting at `index=`, then
/// each chapter starting at `id=` and carrying bare `start=`/`end=` lines
/// (streams carry `start_pts=` instead), then the format fields, with
/// `format_name` marking the format section.
fn parse_probe_sections(text: &str) -> ProbeSections {
    let mut sections = ProbeSections::default();
    let mut current: Option<StreamDraft> = None;
    let mut chapter: Option<ChapterDraft> = None;
    let mut in_format = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"');
        if key.is_empty() {
            continue;
        }
        if key == "index" {
            if let Some(draft) = current.take() {
                sections.streams.push(draft);
            }
            push_chapter(&mut sections.chapters, chapter.take());
            current = Some(StreamDraft {
                index: value.parse().ok(),
                ..StreamDraft::default()
            });
            in_format = false;
            sections.saw_field = true;
            continue;
        }
        if key == "format_name" {
            if let Some(draft) = current.take() {
                sections.streams.push(draft);
            }
            push_chapter(&mut sections.chapters, chapter.take());
            in_format = true;
            sections.saw_field = true;
        }
        if in_format {
            match key {
                "format_name" => {
                    sections.format.format_name = (!value.is_empty()).then(|| value.to_string());
                }
                "duration" => sections.format.duration = parse_seconds(value),
                "bit_rate" => sections.format.bit_rate = value.parse().ok(),
                "size" => sections.format.size = value.parse().ok(),
                _ => {}
            }
            continue;
        }
        if key == "id" {
            if chapter.is_some() {
                push_chapter(&mut sections.chapters, chapter.take());
                chapter = Some(ChapterDraft {
                    id: value.parse().ok(),
                    ..ChapterDraft::default()
                });
                sections.saw_field = true;
            } else if current.is_none() {
                chapter = Some(ChapterDraft {
                    id: value.parse().ok(),
                    ..ChapterDraft::default()
                });
                sections.saw_field = true;
            } else if let Some(draft) = current.as_mut() {
                draft.pending_id = Some(value.to_string());
            }
            continue;
        }
        if key == "start" || key == "end" {
            if chapter.is_none() {
                let mut pending_id = None;
                if let Some(draft) = current.take() {
                    pending_id = draft.pending_id.clone();
                    sections.streams.push(draft);
                }
                chapter = Some(ChapterDraft {
                    id: pending_id.as_deref().and_then(|id| id.parse().ok()),
                    ..ChapterDraft::default()
                });
            }
            if let Some(draft) = chapter.as_mut() {
                let pts = value
                    .parse::<f64>()
                    .ok()
                    .filter(|number| number.is_finite());
                if key == "start" {
                    draft.start_pts = pts;
                } else {
                    draft.end_pts = pts;
                }
                sections.saw_field = true;
            }
            continue;
        }
        if let Some(draft) = chapter.as_mut() {
            sections.saw_field = true;
            match key {
                "time_base" => draft.time_base = parse_rate(value),
                "start_time" => draft.start_seconds = parse_seconds(value),
                "end_time" => draft.end_seconds = parse_seconds(value),
                _ => {
                    if key.strip_prefix("TAG:") == Some("title") && !value.is_empty() {
                        draft.title = Some(value.to_string());
                    }
                }
            }
            continue;
        }
        let Some(draft) = current.as_mut() else {
            continue;
        };
        sections.saw_field = true;
        match key {
            "codec_type" => draft.codec_type = Some(value.to_ascii_lowercase()),
            "codec_name" => draft.codec = (!value.is_empty()).then(|| value.to_string()),
            "width" => draft.width = value.parse().ok(),
            "height" => draft.height = value.parse().ok(),
            "r_frame_rate" | "avg_frame_rate" => {
                if draft.frame_rate.is_none() {
                    draft.frame_rate = parse_rate(value);
                }
            }
            "pix_fmt" => draft.pix_fmt = (!value.is_empty()).then(|| value.to_string()),
            "duration" => draft.duration = parse_seconds(value),
            "sample_rate" => draft.sample_rate = value.parse().ok(),
            "channels" => draft.channels = value.parse().ok(),
            "channel_layout" => {
                draft.channel_layout = (!value.is_empty()).then(|| value.to_string());
            }
            "bit_rate" => draft.bit_rate = value.parse().ok(),
            _ => {
                if let Some(disposition) = key.strip_prefix("DISPOSITION:") {
                    let on = value == "1" || value.eq_ignore_ascii_case("true");
                    match disposition {
                        "default" => draft.is_default = on,
                        "forced" => draft.is_forced = on,
                        "attached_pic" => draft.is_attached_pic = on,
                        _ => {}
                    }
                } else if let Some(tag) = key.strip_prefix("TAG:") {
                    match tag {
                        "language" => {
                            draft.language = (!value.is_empty()).then(|| value.to_string());
                        }
                        "title" => draft.title = (!value.is_empty()).then(|| value.to_string()),
                        "filename" => {
                            draft.filename = (!value.is_empty()).then(|| value.to_string());
                        }
                        "mimetype" => {
                            draft.mimetype = (!value.is_empty()).then(|| value.to_string());
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if let Some(draft) = current.take() {
        sections.streams.push(draft);
    }
    push_chapter(&mut sections.chapters, chapter.take());
    sections
}

fn subtitle_from_draft(stream: StreamDraft) -> SubtitleStream {
    SubtitleStream {
        index: stream.index.unwrap_or(0),
        codec: stream.codec.unwrap_or_else(|| "unknown".to_string()),
        duration: stream.duration,
        language: stream.language,
        title: stream.title,
        is_default: stream.is_default,
        is_forced: stream.is_forced,
    }
}

fn attachment_from_draft(stream: StreamDraft) -> AttachmentStream {
    AttachmentStream {
        index: stream.index.unwrap_or(0),
        codec: stream.codec.unwrap_or_else(|| "unknown".to_string()),
        filename: stream.filename,
        mimetype: stream.mimetype,
        language: stream.language,
        title: stream.title,
    }
}

fn parse_probe(text: &str) -> Option<VideoInfo> {
    let ProbeSections {
        streams,
        chapters,
        format,
        saw_field,
    } = parse_probe_sections(text);
    if !saw_field {
        return None;
    }
    let mut video_streams = Vec::new();
    let mut audio_streams = Vec::new();
    let mut subtitle_streams = Vec::new();
    let mut attachment_streams = Vec::new();
    for draft in streams {
        match draft.codec_type.as_deref() {
            Some("video") => video_streams.push(VideoStream {
                index: draft.index.unwrap_or(0),
                codec: draft.codec.unwrap_or_else(|| "unknown".to_string()),
                width: draft.width.unwrap_or(0),
                height: draft.height.unwrap_or(0),
                frame_rate: draft.frame_rate,
                pix_fmt: draft.pix_fmt,
                duration: draft.duration,
                language: draft.language,
                title: draft.title,
                is_attached_pic: draft.is_attached_pic,
            }),
            Some("audio") => audio_streams.push(AudioStream {
                index: draft.index.unwrap_or(0),
                codec: draft.codec.unwrap_or_else(|| "unknown".to_string()),
                sample_rate: draft.sample_rate,
                channels: draft.channels,
                channel_layout: draft.channel_layout,
                bit_rate: draft.bit_rate,
                language: draft.language,
                title: draft.title,
            }),
            Some("subtitle") => subtitle_streams.push(subtitle_from_draft(draft)),
            Some("attachment") => attachment_streams.push(attachment_from_draft(draft)),
            _ => {}
        }
    }
    if format.format_name.is_none()
        && video_streams.is_empty()
        && audio_streams.is_empty()
        && subtitle_streams.is_empty()
        && attachment_streams.is_empty()
        && chapters.is_empty()
    {
        return None;
    }
    Some(VideoInfo {
        format_name: format.format_name.unwrap_or_else(|| "unknown".to_string()),
        duration_seconds: format.duration,
        bit_rate: format.bit_rate,
        size: format.size,
        video_streams,
        audio_streams,
        subtitle_streams,
        attachment_streams,
        chapters,
    })
}

/// Parse ffprobe stream output into audio tracks, keeping indexes and tags.
pub fn parse_audio_tracks(text: &str) -> Vec<AudioTrack> {
    parse_probe_sections(text)
        .streams
        .into_iter()
        .filter(|stream| stream.codec_type.as_deref() == Some("audio"))
        .map(|stream| AudioTrack {
            index: stream.index.unwrap_or(0),
            codec: stream.codec.unwrap_or_else(|| "unknown".to_string()),
            sample_rate: stream.sample_rate,
            channels: stream.channels,
            channel_layout: stream.channel_layout,
            bit_rate: stream.bit_rate,
            duration: stream.duration,
            language: stream.language,
            title: stream.title,
        })
        .collect()
}

/// Parse ffprobe stream output into subtitle streams, keeping indexes
/// and tags.
pub fn parse_subtitle_tracks(text: &str) -> Vec<SubtitleStream> {
    parse_probe_sections(text)
        .streams
        .into_iter()
        .filter(|stream| stream.codec_type.as_deref() == Some("subtitle"))
        .map(subtitle_from_draft)
        .collect()
}

/// Parse ffprobe stream output into attachment streams, keeping indexes
/// and tags.
pub fn parse_attachment_tracks(text: &str) -> Vec<AttachmentStream> {
    parse_probe_sections(text)
        .streams
        .into_iter()
        .filter(|stream| stream.codec_type.as_deref() == Some("attachment"))
        .map(attachment_from_draft)
        .collect()
}

/// Parse ffprobe chapter output into chapters.
pub fn parse_chapters(text: &str) -> Vec<Chapter> {
    parse_probe_sections(text).chapters
}

fn parse_seconds(value: &str) -> Option<f64> {
    value
        .parse::<f64>()
        .ok()
        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
}

fn parse_rate(value: &str) -> Option<f64> {
    if let Some((numerator, denominator)) = value.split_once('/') {
        let numerator = numerator.trim().parse::<f64>().ok()?;
        let denominator = denominator.trim().parse::<f64>().ok()?;
        if denominator <= 0.0 {
            return None;
        }
        let rate = numerator / denominator;
        return rate.is_finite().then_some(rate).filter(|rate| *rate >= 0.0);
    }
    parse_seconds(value)
}

/// Parse ffprobe's JSON output (`-of json`) into [`VideoInfo`].
///
/// Numbers and numeric strings are both accepted, because ffprobe emits
/// durations, bit rates and sizes as strings and dimensions as numbers. A
/// document deeper than the nesting cap or with a non-finite number is
/// rejected as a whole.
pub fn parse_probe_json(text: &str) -> Option<VideoInfo> {
    let root = JsonParser::new(text).parse()?;
    let mut video_streams = Vec::new();
    let mut audio_streams = Vec::new();
    let mut subtitle_streams = Vec::new();
    let mut attachment_streams = Vec::new();
    if let Some(streams) = root.get("streams").and_then(JsonValue::as_array) {
        for stream in streams {
            let index = stream.get("index").and_then(JsonValue::as_u32).unwrap_or(0);
            match stream.get("codec_type").and_then(JsonValue::as_str) {
                Some("video") => video_streams.push(VideoStream {
                    index,
                    codec: json_codec(stream),
                    width: stream.get("width").and_then(JsonValue::as_u32).unwrap_or(0),
                    height: stream
                        .get("height")
                        .and_then(JsonValue::as_u32)
                        .unwrap_or(0),
                    frame_rate: json_rate(
                        stream
                            .get("r_frame_rate")
                            .or_else(|| stream.get("avg_frame_rate")),
                    ),
                    pix_fmt: stream
                        .get("pix_fmt")
                        .and_then(JsonValue::as_non_empty_str)
                        .map(str::to_string),
                    duration: json_seconds(stream.get("duration")),
                    language: json_tag(stream, "language"),
                    title: json_tag(stream, "title"),
                    is_attached_pic: json_disposition(stream, "attached_pic"),
                }),
                Some("audio") => audio_streams.push(AudioStream {
                    index,
                    codec: json_codec(stream),
                    sample_rate: stream.get("sample_rate").and_then(JsonValue::as_u32),
                    channels: stream.get("channels").and_then(JsonValue::as_u32),
                    channel_layout: stream
                        .get("channel_layout")
                        .and_then(JsonValue::as_non_empty_str)
                        .map(str::to_string),
                    bit_rate: stream.get("bit_rate").and_then(JsonValue::as_u64),
                    language: json_tag(stream, "language"),
                    title: json_tag(stream, "title"),
                }),
                Some("subtitle") => subtitle_streams.push(SubtitleStream {
                    index,
                    codec: json_codec(stream),
                    duration: json_seconds(stream.get("duration")),
                    language: json_tag(stream, "language"),
                    title: json_tag(stream, "title"),
                    is_default: json_disposition(stream, "default"),
                    is_forced: json_disposition(stream, "forced"),
                }),
                Some("attachment") => attachment_streams.push(AttachmentStream {
                    index,
                    codec: json_codec(stream),
                    filename: json_tag(stream, "filename"),
                    mimetype: json_tag(stream, "mimetype"),
                    language: json_tag(stream, "language"),
                    title: json_tag(stream, "title"),
                }),
                _ => {}
            }
        }
    }
    let mut chapters = Vec::new();
    if let Some(items) = root.get("chapters").and_then(JsonValue::as_array) {
        for chapter in items {
            chapters.push(Chapter {
                id: chapter.get("id").and_then(JsonValue::as_u64),
                start_seconds: json_chapter_seconds(chapter, "start_time", "start"),
                end_seconds: json_chapter_seconds(chapter, "end_time", "end"),
                title: json_tag(chapter, "title"),
            });
        }
    }
    let format = root.get("format");
    let format_name = format
        .and_then(|format| format.get("format_name"))
        .and_then(JsonValue::as_non_empty_str);
    let duration_seconds = format.and_then(|format| json_seconds(format.get("duration")));
    let bit_rate = format
        .and_then(|format| format.get("bit_rate"))
        .and_then(JsonValue::as_u64);
    let size = format
        .and_then(|format| format.get("size"))
        .and_then(JsonValue::as_u64);
    if format_name.is_none()
        && video_streams.is_empty()
        && audio_streams.is_empty()
        && subtitle_streams.is_empty()
        && attachment_streams.is_empty()
        && chapters.is_empty()
    {
        return None;
    }
    Some(VideoInfo {
        format_name: format_name.unwrap_or("unknown").to_string(),
        duration_seconds,
        bit_rate,
        size,
        video_streams,
        audio_streams,
        subtitle_streams,
        attachment_streams,
        chapters,
    })
}

fn json_tag(owner: &JsonValue, key: &str) -> Option<String> {
    let JsonValue::Object(fields) = owner.get("tags")? else {
        return None;
    };
    fields
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .and_then(|(_, value)| value.as_non_empty_str())
        .map(str::to_string)
}

fn json_disposition(owner: &JsonValue, key: &str) -> bool {
    match owner.get("disposition").and_then(|value| value.get(key)) {
        Some(JsonValue::Number(number)) => *number != 0.0,
        Some(JsonValue::Bool(on)) => *on,
        Some(JsonValue::String(text)) => text == "1" || text.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn json_chapter_seconds(chapter: &JsonValue, time_key: &str, pts_key: &str) -> Option<f64> {
    let time_base = chapter
        .get("time_base")
        .and_then(JsonValue::as_str)
        .and_then(parse_rate);
    chapter_seconds(
        json_seconds(chapter.get(time_key)),
        chapter.get(pts_key).and_then(JsonValue::as_f64),
        time_base,
    )
}

fn json_codec(stream: &JsonValue) -> String {
    stream
        .get("codec_name")
        .and_then(JsonValue::as_non_empty_str)
        .unwrap_or("unknown")
        .to_string()
}

fn json_seconds(value: Option<&JsonValue>) -> Option<f64> {
    value
        .and_then(JsonValue::as_f64)
        .filter(|seconds| *seconds >= 0.0)
}

fn json_rate(value: Option<&JsonValue>) -> Option<f64> {
    match value? {
        JsonValue::String(text) => parse_rate(text),
        JsonValue::Number(rate) => rate
            .is_finite()
            .then_some(*rate)
            .filter(|rate| *rate >= 0.0),
        _ => None,
    }
}

/// A JSON value from ffprobe output. Booleans and null are parsed so a
/// document is accepted as a whole, but only objects, arrays, strings and
/// numbers are read.
enum JsonValue {
    Null,
    #[allow(dead_code)]
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(fields) => fields
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(text) => Some(text),
            _ => None,
        }
    }

    fn as_non_empty_str(&self) -> Option<&str> {
        self.as_str().filter(|text| !text.is_empty())
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(number) => number.is_finite().then_some(*number),
            JsonValue::String(text) => text
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|number| number.is_finite()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(number) => {
                (number.is_finite() && *number >= 0.0 && *number <= u64::MAX as f64)
                    .then_some(*number as u64)
            }
            JsonValue::String(text) => text.trim().parse().ok(),
            _ => None,
        }
    }

    fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|value| u32::try_from(value).ok())
    }
}

/// A bounded recursive-descent JSON parser: the nesting depth is capped and
/// every read is bounds-checked, so truncated or hostile output fails with
/// `None` instead of panicking.
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> JsonParser<'a> {
        JsonParser {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn parse(mut self) -> Option<JsonValue> {
        let value = self.value()?;
        self.skip_whitespace();
        (self.pos == self.bytes.len()).then_some(value)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Option<JsonValue> {
        self.skip_whitespace();
        match self.peek()? {
            b'n' => {
                self.expect_literal(b"null")?;
                Some(JsonValue::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Some(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Some(JsonValue::Bool(false))
            }
            b'"' => self.string().map(JsonValue::String),
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn expect_literal(&mut self, expected: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(expected.len())?;
        if self.bytes.get(self.pos..end)? != expected {
            return None;
        }
        self.pos = end;
        Some(())
    }

    fn array(&mut self) -> Option<JsonValue> {
        if self.depth >= MAX_JSON_DEPTH {
            return None;
        }
        self.depth += 1;
        self.bump()?;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.bump()?;
            self.depth -= 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_whitespace();
            match self.bump()? {
                b',' => continue,
                b']' => break,
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(JsonValue::Array(items))
    }

    fn object(&mut self) -> Option<JsonValue> {
        if self.depth >= MAX_JSON_DEPTH {
            return None;
        }
        self.depth += 1;
        self.bump()?;
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.bump()?;
            self.depth -= 1;
            return Some(JsonValue::Object(fields));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            if self.bump()? != b':' {
                return None;
            }
            let value = self.value()?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.bump()? {
                b',' => continue,
                b'}' => break,
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(JsonValue::Object(fields))
    }

    fn number(&mut self) -> Option<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut digits = 0;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
            digits += 1;
        }
        if digits == 0 {
            return None;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let mut fraction = 0;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
                fraction += 1;
            }
            if fraction == 0 {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let mut exponent = 0;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
                exponent += 1;
            }
            if exponent == 0 {
                return None;
            }
        }
        let text = std::str::from_utf8(self.bytes.get(start..self.pos)?).ok()?;
        text.parse::<f64>()
            .ok()
            .filter(|number| number.is_finite())
            .map(JsonValue::Number)
    }

    fn string(&mut self) -> Option<String> {
        if self.bump()? != b'"' {
            return None;
        }
        let mut out = String::new();
        loop {
            match self.bump()? {
                b'"' => return Some(out),
                b'\\' => match self.bump()? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => out.push(self.unicode_escape()?),
                    _ => return None,
                },
                byte if byte < 0x20 => return None,
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(self.bytes.get(start..)?).ok()?;
                    let character = rest.chars().next()?;
                    out.push(character);
                    self.pos = start + character.len_utf8();
                }
            }
        }
    }

    fn unicode_escape(&mut self) -> Option<char> {
        let first = self.hex4()?;
        if (0xD800..=0xDBFF).contains(&first) {
            if self.bump()? != b'\\' || self.bump()? != b'u' {
                return None;
            }
            let second = self.hex4()?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return None;
            }
            let code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
            char::from_u32(code)
        } else if (0xDC00..=0xDFFF).contains(&first) {
            None
        } else {
            char::from_u32(first)
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let digit = char::from(self.bump()?).to_digit(16)?;
            value = value.checked_mul(16)?.checked_add(digit)?;
        }
        Some(value)
    }
}

fn check_timestamp(seconds: f64) -> Result<(), VideoError> {
    if seconds.is_finite() && seconds >= 0.0 {
        Ok(())
    } else {
        Err(VideoError::InvalidTimestamp(seconds))
    }
}

fn check_width(width: u32) -> Result<(), VideoError> {
    if width == 0 {
        Err(VideoError::InvalidWidth(width))
    } else {
        Ok(())
    }
}

fn check_frames(frames: u32) -> Result<(), VideoError> {
    if frames == 0 {
        Err(VideoError::InvalidFrameCount(frames))
    } else {
        Ok(())
    }
}

fn check_frame_limit(frames: u32) -> Result<(), VideoError> {
    if frames > MAX_EXTRACT_FRAMES {
        Err(VideoError::FrameCountTooLarge {
            requested: frames,
            limit: MAX_EXTRACT_FRAMES,
        })
    } else {
        Ok(())
    }
}

/// Seek half a second before the timestamp, clamped at zero and rounded to
/// whole milliseconds so the command line stays readable.
fn seek_start(at_seconds: f64) -> f64 {
    let start = (at_seconds - FRAME_SEEK_MARGIN_SECONDS).max(0.0);
    (start * SEEK_MILLIS_PER_SECOND).round() / SEEK_MILLIS_PER_SECOND
}

fn check_input(path: &Path) -> Result<(), VideoError> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(VideoError::InputNotFound(path.to_path_buf())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(VideoError::InputNotFound(path.to_path_buf()))
        }
        Err(source) => Err(VideoError::Io {
            action: "inspect",
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn check_output(path: &Path) -> Result<(), VideoError> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.len() > 0 => Ok(()),
        Ok(_) => Err(VideoError::EmptyFrame(path.to_path_buf())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(VideoError::EmptyFrame(path.to_path_buf()))
        }
        Err(source) => Err(VideoError::Io {
            action: "inspect",
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// An extracted stream must exist as a regular file; an empty file is
/// accepted, unlike a frame, because an attachment may be empty.
fn check_stream_output(path: &Path) -> Result<(), VideoError> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(VideoError::StreamOutputMissing(path.to_path_buf())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(VideoError::StreamOutputMissing(path.to_path_buf()))
        }
        Err(source) => Err(VideoError::Io {
            action: "inspect",
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn timestamp_arg(seconds: f64) -> String {
    if seconds == 0.0 {
        "0".to_string()
    } else {
        format!("{seconds}")
    }
}

fn tool_io_error(program: &Path, error: io::Error) -> VideoError {
    if error.kind() == io::ErrorKind::NotFound {
        VideoError::ToolNotFound(program.to_path_buf())
    } else {
        VideoError::Io {
            action: "run",
            path: program.to_path_buf(),
            source: error,
        }
    }
}

fn stderr_excerpt(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .trim()
        .chars()
        .take(MAX_ERROR_STDERR_CHARS)
        .collect()
}

fn probe_text(output: &CommandOutput) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn probe_is_empty(output: &CommandOutput) -> bool {
    output.stdout.iter().all(u8::is_ascii_whitespace)
}

struct TempFrame {
    path: PathBuf,
}

impl TempFrame {
    fn new() -> TempFrame {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexcraft-video-frame-{}-{sequence}.png",
            std::process::id()
        ));
        TempFrame { path }
    }
}

impl Drop for TempFrame {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct TempFrameDir {
    path: PathBuf,
}

impl TempFrameDir {
    fn new() -> io::Result<TempFrameDir> {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hexcraft-video-faces-{}-{sequence}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(TempFrameDir { path })
    }
}

impl Drop for TempFrameDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CommandOutput {
    success: bool,
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

fn run_tool(
    mut command: Command,
    stdout_limit: usize,
    stderr_limit: usize,
) -> io::Result<CommandOutput> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let stdout_thread = child
        .stdout
        .take()
        .and_then(|pipe| spawn_reader(pipe, stdout_limit));
    let stderr_thread = child
        .stderr
        .take()
        .and_then(|pipe| spawn_reader(pipe, stderr_limit));
    let (stdout, stdout_truncated) = join_reader(stdout_thread);
    let (stderr, stderr_truncated) = join_reader(stderr_thread);
    if stdout_truncated || stderr_truncated {
        let _ = child.kill();
    }
    let status = child.wait()?;
    Ok(CommandOutput {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

fn read_capped(mut reader: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return (kept, false),
            Ok(read) => {
                let remaining = limit.saturating_sub(kept.len());
                if read > remaining {
                    kept.extend_from_slice(&chunk[..remaining]);
                    return (kept, true);
                }
                kept.extend_from_slice(&chunk[..read]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return (kept, false),
        }
    }
}

fn spawn_reader(
    pipe: impl Read + Send + 'static,
    limit: usize,
) -> Option<std::thread::JoinHandle<(Vec<u8>, bool)>> {
    std::thread::Builder::new()
        .spawn(move || read_capped(pipe, limit))
        .ok()
}

fn join_reader(handle: Option<std::thread::JoinHandle<(Vec<u8>, bool)>>) -> (Vec<u8>, bool) {
    match handle {
        Some(handle) => handle.join().unwrap_or((Vec::new(), false)),
        None => (Vec::new(), false),
    }
}

/// Why video handling failed.
#[derive(Debug)]
pub enum VideoError {
    /// The configured executable could not be started.
    ToolNotFound(PathBuf),
    /// A file or program access failed.
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The input path is not an existing regular file.
    InputNotFound(PathBuf),
    /// A timestamp was negative, infinite or NaN.
    InvalidTimestamp(f64),
    /// A requested thumbnail width was zero.
    InvalidWidth(u32),
    /// A requested keyframe limit was zero.
    InvalidFrameCount(u32),
    /// A requested frame count was above [`MAX_EXTRACT_FRAMES`].
    FrameCountTooLarge { requested: u32, limit: u32 },
    /// The tool exited with a failure status.
    CommandFailed {
        program: PathBuf,
        status: Option<i32>,
        stderr: String,
    },
    /// The tool exited successfully but wrote nothing.
    EmptyOutput(PathBuf),
    /// A tool wrote more than the cap.
    OutputTooLarge { program: PathBuf, limit: usize },
    /// ffprobe output carried no usable field.
    InvalidOutput {
        program: PathBuf,
        reason: &'static str,
    },
    /// An extracted frame is missing or empty.
    EmptyFrame(PathBuf),
    /// An extracted subtitle or attachment stream wrote no file.
    StreamOutputMissing(PathBuf),
}

impl fmt::Display for VideoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VideoError::ToolNotFound(program) => {
                write!(f, "video tool not found: {}", program.display())
            }
            VideoError::Io {
                action,
                path,
                source,
            } => write!(f, "cannot {action} {}: {source}", path.display()),
            VideoError::InputNotFound(path) => {
                write!(f, "input video not found: {}", path.display())
            }
            VideoError::InvalidTimestamp(seconds) => {
                write!(f, "invalid timestamp: {seconds}")
            }
            VideoError::InvalidWidth(width) => {
                write!(f, "invalid thumbnail width: {width}")
            }
            VideoError::InvalidFrameCount(frames) => {
                write!(f, "invalid keyframe limit: {frames}")
            }
            VideoError::FrameCountTooLarge { requested, limit } => {
                write!(f, "frame count {requested} exceeds the limit {limit}")
            }
            VideoError::CommandFailed {
                program,
                status,
                stderr,
            } => {
                let status = status
                    .map(|code| format!("exit status {code}"))
                    .unwrap_or_else(|| "a signal".to_string());
                if stderr.is_empty() {
                    write!(f, "{} failed with {status}", program.display())
                } else {
                    write!(f, "{} failed with {status}: {stderr}", program.display())
                }
            }
            VideoError::EmptyOutput(program) => {
                write!(f, "{} produced no output", program.display())
            }
            VideoError::OutputTooLarge { program, limit } => {
                write!(f, "{} output exceeds {limit} bytes", program.display())
            }
            VideoError::InvalidOutput { program, reason } => {
                write!(f, "{} output is not usable: {reason}", program.display())
            }
            VideoError::EmptyFrame(path) => {
                write!(f, "no frame written to {}", path.display())
            }
            VideoError::StreamOutputMissing(path) => {
                write!(f, "no stream written to {}", path.display())
            }
        }
    }
}

impl std::error::Error for VideoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VideoError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
