use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProgramStatus {
    Idle,
    Working { command: Option<String> },
    WaitingForInput { prompt: Option<String> },
    Done { exit_code: i32 },
    Failed { exit_code: i32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OscEvent {
    CurrentWorkingDir(String),
    ProgramStatus(ProgramStatus),
    ClipboardSet(String),
    Hyperlink { uri: Option<String>, id: Option<String> },
}

/// Incremental state machine extracting OSC 7, 8, 52, and 7501 sequences safely across chunk boundaries.
#[derive(Default)]
pub struct OscScanner {
    state: ScanState,
    buf: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ScanState {
    #[default]
    Ground,
    Esc,
    Osc,
    OscEsc,
}

impl OscScanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<OscEvent> {
        let mut events = Vec::new();
        for &b in bytes {
            match self.state {
                ScanState::Ground => {
                    if b == 0x1b {
                        self.state = ScanState::Esc;
                    }
                }
                ScanState::Esc => {
                    if b == b']' {
                        self.buf.clear();
                        self.state = ScanState::Osc;
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else {
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::Osc => {
                    if b == 0x07 {
                        if let Some(ev) = self.finish_osc() {
                            events.push(ev);
                        }
                        self.state = ScanState::Ground;
                    } else if b == 0x1b {
                        self.state = ScanState::OscEsc;
                    } else if self.buf.len() < 16 * 1024 {
                        self.buf.push(b);
                    }
                }
                ScanState::OscEsc => {
                    if b == b'\\' {
                        if let Some(ev) = self.finish_osc() {
                            events.push(ev);
                        }
                        self.state = ScanState::Ground;
                    } else {
                        self.buf.clear();
                        self.state = ScanState::Ground;
                    }
                }
            }
        }
        events
    }

    fn finish_osc(&mut self) -> Option<OscEvent> {
        let raw = String::from_utf8_lossy(&self.buf).into_owned();
        self.buf.clear();
        let (code, payload) = raw.split_once(';')?;
        match code {
            "7" => {
                // file://hostname/path -> extract decoded path
                let path = if let Some(rest) = payload.strip_prefix("file://") {
                    if let Some(idx) = rest.find('/') {
                        percent_decode(&rest[idx..])
                    } else {
                        payload.to_string()
                    }
                } else {
                    payload.to_string()
                };
                Some(OscEvent::CurrentWorkingDir(path))
            }
            "8" => {
                // 8;params;uri
                let (params, uri) = payload.split_once(';')?;
                let id = params
                    .split(':')
                    .find_map(|kv| kv.strip_prefix("id="))
                    .map(ToString::to_string);
                let uri_opt = if uri.is_empty() {
                    None
                } else {
                    Some(uri.to_string())
                };
                Some(OscEvent::Hyperlink { uri: uri_opt, id })
            }
            "52" => {
                // 52;c;<base64>
                let (_, b64) = payload.split_once(';')?;
                if b64 == "?" {
                    return None;
                }
                let decoded = STANDARD.decode(b64.trim()).ok()?;
                let text = String::from_utf8(decoded).ok()?;
                Some(OscEvent::ClipboardSet(text))
            }
            "7501" => parse_osc_7501(payload).map(OscEvent::ProgramStatus),
            _ => None,
        }
    }
}

/// Parses Termius Program Status Protocol (OSC 7501) payloads:
/// - `working` / `working;<cmd>`
/// - `waiting` / `waiting;<prompt>` / `waiting_for_input;<prompt>`
/// - `done` / `done;<exit_code>` / `0`
/// - `failed;<exit_code>` / `error;<exit_code>` / `idle`
fn parse_osc_7501(payload: &str) -> Option<ProgramStatus> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (kind, detail) = match trimmed.split_once(';') {
        Some((k, d)) => (
            k.trim().to_ascii_lowercase(),
            if d.trim().is_empty() {
                None
            } else {
                Some(d.trim().to_string())
            },
        ),
        None => (trimmed.to_ascii_lowercase(), None),
    };

    match kind.as_str() {
        "idle" | "ready" => Some(ProgramStatus::Idle),
        "working" | "running" | "busy" => Some(ProgramStatus::Working { command: detail }),
        "waiting" | "waiting_for_input" | "prompt" | "input" => {
            Some(ProgramStatus::WaitingForInput { prompt: detail })
        }
        "done" | "success" | "ok" => {
            let code = detail.and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
            if code == 0 {
                Some(ProgramStatus::Done { exit_code: 0 })
            } else {
                Some(ProgramStatus::Failed { exit_code: code })
            }
        }
        "failed" | "fail" | "error" => {
            let code = detail.and_then(|s| s.parse::<i32>().ok()).unwrap_or(1);
            Some(ProgramStatus::Failed { exit_code: code })
        }
        _ => {
            if let Ok(code) = kind.parse::<i32>() {
                if code == 0 {
                    Some(ProgramStatus::Done { exit_code: 0 })
                } else {
                    Some(ProgramStatus::Failed { exit_code: code })
                }
            } else {
                None
            }
        }
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
