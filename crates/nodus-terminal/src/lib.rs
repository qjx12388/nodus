pub mod engine;
pub mod error;
pub mod osc;
pub mod pty;
pub mod recorder;

pub use engine::*;
pub use error::*;
pub use osc::*;
#[allow(unused_imports)]
pub use pty::*;
pub use recorder::*;

#[cfg(test)]
mod tests {
    use super::*;
    use nodus_core::{find_theme, HlcTimestamp};
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn terminal_engine_osc7501_dirty_diff_kitty_and_scrollback_search() {
        let theme = find_theme("nodus-dark").unwrap();
        let mut engine = TerminalEngine::new(80, 24, 5000);

        // Initial snapshot clears initial full damage
        let snap = engine.snapshot(&theme);
        assert_eq!(snap.cols, 80);
        assert_eq!(snap.rows, 24);

        // Split OSC 7 + OSC 7501 across chunks + ANSI TrueColor output
        let outcome1 = engine.feed_bytes(b"\x1b]7;file://host/var/log\x07\x1b]7501;wor");
        assert_eq!(outcome1.cwd.as_deref(), Some("/var/log"));
        assert!(outcome1.program_status.is_none());

        let outcome2 = engine.feed_bytes(b"king;cargo test\x07\x1b[38;2;255;100;50mERR_TOKEN_42\x1b[0m\r\n");
        assert_eq!(
            outcome2.program_status,
            Some(ProgramStatus::Working {
                command: Some("cargo test".into())
            })
        );
        assert_eq!(engine.cwd(), Some("/var/log"));

        let diff = engine.take_dirty_diff(&theme);
        assert!(!diff.dirty_rows.is_empty());

        let outcome3 = engine.feed_bytes(b"\x1b]7501;failed;2\x07");
        assert_eq!(
            outcome3.program_status,
            Some(ProgramStatus::Failed { exit_code: 2 })
        );

        let matches = engine.search_scrollback("err_token_\\d+", false).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].text, "ERR_TOKEN_42");

        // Key encoding check
        assert_eq!(
            engine.encode_key(
                TerminalKey::Char('c'),
                KeyModifiers {
                    ctrl: true,
                    ..Default::default()
                }
            ),
            vec![0x03]
        );
        assert_eq!(
            engine.encode_key(TerminalKey::Up, KeyModifiers::default()),
            b"\x1b[A"
        );
    }

    #[test]
    fn asciicast_v2_recording_and_bookmarks() {
        let dir = tempdir().unwrap();
        let mut rec = SessionRecorder::create(dir.path(), Some("demo".into()), 100, 30).unwrap();
        rec.record_input(b"echo ok\r").unwrap();
        rec.record_output(b"\x1b[32mok\x1b[0m\r\n").unwrap();
        rec.flush().unwrap();

        let text = std::fs::read_to_string(rec.text_path()).unwrap();
        assert_eq!(text, "ok\r\n");

        let parsed = parse_asciicast_v2(rec.cast_path()).unwrap();
        assert_eq!(parsed.header.version, 2);
        assert_eq!(parsed.header.width, 100);
        assert_eq!(parsed.frames.len(), 2);

        let bm = rec.create_bookmark(
            Uuid::now_v7(),
            Uuid::now_v7(),
            "Deploy check",
            "ok",
            HlcTimestamp::new(1, 0, "n"),
        );
        assert_eq!(bm.line_offset, 1);
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[tokio::test]
    async fn local_pty_spawns_and_outputs() {
        #[cfg(windows)]
        let cmd: (&str, &[&str]) = ("cmd.exe", &["/Q", "/K"]);
        #[cfg(not(windows))]
        let cmd: (&str, &[&str]) = ("/bin/sh", &["-c", "echo NODUS_PTY_OK"]);

        let mut pty =
            LocalPtySession::spawn(Some(cmd), None, 80, 24, &Default::default()).unwrap();
        #[cfg(windows)]
        pty.send_input(b"set X=NODUS_PTY\r\necho %X%_OK\r\nexit\r\n".to_vec());

        let theme = find_theme("nodus-dark").unwrap();
        let mut engine = TerminalEngine::new(80, 24, 500);
        let mut collected = Vec::new();
        let mut found = false;

        let wait_res = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while let Some(chunk) = pty.rx_output.recv().await {
                collected.extend_from_slice(&chunk);
                let outcome = engine.feed_bytes(&chunk);
                for reply in outcome.pty_replies {
                    pty.send_input(reply);
                }
                let snap = engine.snapshot(&theme);
                let rendered: String = snap
                    .lines
                    .iter()
                    .map(|row| row.cells.iter().map(|c| c.ch).collect::<String>())
                    .collect::<Vec<_>>()
                    .join("\n");
                if String::from_utf8_lossy(&collected).contains("NODUS_PTY_OK")
                    || rendered.contains("NODUS_PTY_OK")
                {
                    found = true;
                    break;
                }
            }
        })
        .await;

        pty.close();
        assert!(
            found,
            "missing NODUS_PTY_OK (timed_out={}): raw={}",
            wait_res.is_err(),
            String::from_utf8_lossy(&collected).escape_debug()
        );
    }
}
