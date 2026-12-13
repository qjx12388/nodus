use chrono::Utc;
use nodus_core::{HlcTimestamp, LogBookmark};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

use crate::error::{Result, TerminalError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsciicastHeader {
    pub version: u8,
    pub width: usize,
    pub height: usize,
    pub timestamp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsciicastFrame {
    pub time_secs: f64,
    pub event_type: String,
    pub data: String,
}

#[derive(Debug, Clone)]
pub struct AsciicastRecording {
    pub header: AsciicastHeader,
    pub frames: Vec<AsciicastFrame>,
}

pub struct SessionRecorder {
    session_id: Uuid,
    started_at: Instant,
    text_path: PathBuf,
    cast_path: PathBuf,
    text_writer: BufWriter<File>,
    cast_writer: BufWriter<File>,
    bytes_written: u64,
    line_count: u64,
}

impl SessionRecorder {
    pub fn create(
        log_dir: &Path,
        title: Option<String>,
        cols: usize,
        rows: usize,
    ) -> Result<Self> {
        std::fs::create_dir_all(log_dir)?;
        let session_id = Uuid::now_v7();
        let text_path = log_dir.join(format!("{session_id}.log"));
        let cast_path = log_dir.join(format!("{session_id}.cast"));

        let text_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&text_path)?;
        let cast_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&cast_path)?;

        let mut cast_writer = BufWriter::new(cast_file);
        let header = AsciicastHeader {
            version: 2,
            width: cols,
            height: rows,
            timestamp: Utc::now().timestamp(),
            title,
        };
        let header_line = serde_json::to_string(&header).map_err(|e| TerminalError::InvalidCast(e.to_string()))?;
        writeln!(cast_writer, "{header_line}")?;
        cast_writer.flush()?;

        Ok(Self {
            session_id,
            started_at: Instant::now(),
            text_path,
            cast_path,
            text_writer: BufWriter::new(text_file),
            cast_writer,
            bytes_written: 0,
            line_count: 0,
        })
    }

    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub fn text_path(&self) -> &Path {
        &self.text_path
    }

    pub fn cast_path(&self) -> &Path {
        &self.cast_path
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn record_output(&mut self, bytes: &[u8]) -> Result<()> {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        let raw_str = String::from_utf8_lossy(bytes);
        let entry = serde_json::to_string(&(elapsed, "o", raw_str.as_ref()))
            .map_err(|e| TerminalError::InvalidCast(e.to_string()))?;
        writeln!(self.cast_writer, "{entry}")?;

        let stripped = strip_ansi(bytes);
        self.line_count += stripped.iter().filter(|&&b| b == b'\n').count() as u64;
        self.text_writer.write_all(&stripped)?;
        self.bytes_written += bytes.len() as u64;
        Ok(())
    }

    pub fn record_input(&mut self, bytes: &[u8]) -> Result<()> {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        let raw_str = String::from_utf8_lossy(bytes);
        let entry = serde_json::to_string(&(elapsed, "i", raw_str.as_ref()))
            .map_err(|e| TerminalError::InvalidCast(e.to_string()))?;
        writeln!(self.cast_writer, "{entry}")?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.text_writer.flush()?;
        self.cast_writer.flush()?;
        Ok(())
    }

    pub fn create_bookmark(
        &self,
        vault_id: Uuid,
        host_id: Uuid,
        title: impl Into<String>,
        excerpt: impl Into<String>,
        hlc: HlcTimestamp,
    ) -> LogBookmark {
        LogBookmark {
            id: Uuid::now_v7(),
            vault_id,
            host_id,
            session_log_id: Some(self.session_id),
            title: title.into(),
            excerpt: excerpt.into(),
            line_offset: self.line_count,
            created_at: Utc::now(),
            tags: vec![],
            updated_hlc: hlc,
            deleted: false,
        }
    }
}

pub fn parse_asciicast_v2(path: &Path) -> Result<AsciicastRecording> {
    let raw = std::fs::read_to_string(path)?;
    let mut lines = raw.lines();
    let header_line = lines
        .next()
        .ok_or_else(|| TerminalError::InvalidCast("empty cast file".into()))?;
    let header: AsciicastHeader =
        serde_json::from_str(header_line).map_err(|e| TerminalError::InvalidCast(e.to_string()))?;
    if header.version != 2 {
        return Err(TerminalError::InvalidCast(format!(
            "unsupported asciicast version {}",
            header.version
        )));
    }
    let mut frames = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let (t, ty, data): (f64, String, String) =
            serde_json::from_str(line).map_err(|e| TerminalError::InvalidCast(e.to_string()))?;
        frames.push(AsciicastFrame {
            time_secs: t,
            event_type: ty,
            data,
        });
    }
    Ok(AsciicastRecording { header, frames })
}

fn strip_ansi(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
                b']' => {
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                _ => {
                    i += 2;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}
