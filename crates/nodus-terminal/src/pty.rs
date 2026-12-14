#[cfg(not(any(target_os = "ios", target_os = "android")))]
mod desktop_pty {
    use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use tokio::sync::mpsc;

    use crate::error::{Result, TerminalError};

    pub enum PtyCmd {
        Input(Vec<u8>),
        Resize { cols: u16, rows: u16 },
        Close,
    }

    pub struct LocalPtySession {
        tx: mpsc::UnboundedSender<PtyCmd>,
        pub rx_output: mpsc::UnboundedReceiver<Vec<u8>>,
        pub rx_exit: tokio::sync::oneshot::Receiver<Option<u32>>,
    }

    impl LocalPtySession {
        pub fn spawn(
            command_override: Option<(&str, &[&str])>,
            cwd: Option<&str>,
            cols: u16,
            rows: u16,
            env: &BTreeMap<String, String>,
        ) -> Result<Self> {
            let pty_system = native_pty_system();
            let pair = pty_system
                .openpty(PtySize {
                    rows: rows.max(1),
                    cols: cols.max(2),
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|e| TerminalError::Pty(e.to_string()))?;

            let mut cmd = if let Some((prog, args)) = command_override {
                let mut c = CommandBuilder::new(prog);
                c.args(args);
                c
            } else {
                let shell = default_shell();
                let mut c = CommandBuilder::new(&shell);
                if cfg!(unix) && !shell.ends_with("sh") {
                    c.arg("-l");
                }
                c
            };

            if let Some(dir) = cwd
                && !dir.is_empty()
            {
                cmd.cwd(dir);
            }
            cmd.env("TERM", "xterm-256color");
            cmd.env("COLORTERM", "truecolor");
            for (k, v) in env {
                cmd.env(k, v);
            }

            let mut child = pair
                .slave
                .spawn_command(cmd)
                .map_err(|e| TerminalError::Pty(e.to_string()))?;
            drop(pair.slave);

            let mut reader = pair
                .master
                .try_clone_reader()
                .map_err(|e| TerminalError::Pty(e.to_string()))?;
            let mut writer = pair
                .master
                .take_writer()
                .map_err(|e| TerminalError::Pty(e.to_string()))?;

            let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<PtyCmd>();
            let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<Option<u32>>();

            let cmd_tx_exit = cmd_tx.clone();
            std::thread::spawn(move || {
                let code = child.wait().ok().map(|s| s.exit_code());
                let _ = exit_tx.send(code);
                #[cfg(windows)]
                {
                    // ConPTY reader.read() blocks until ClosePseudoConsole (master drop).
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let _ = cmd_tx_exit.send(PtyCmd::Close);
                }
                #[cfg(not(windows))]
                let _ = cmd_tx_exit;
            });

            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if out_tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            let master: Box<dyn MasterPty + Send> = pair.master;
            tokio::spawn(async move {
                while let Some(cmd) = cmd_rx.recv().await {
                    match cmd {
                        PtyCmd::Input(bytes) => {
                            if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                                break;
                            }
                        }
                        PtyCmd::Resize { cols, rows } => {
                            let _ = master.resize(PtySize {
                                rows: rows.max(1),
                                cols: cols.max(2),
                                pixel_width: 0,
                                pixel_height: 0,
                            });
                        }
                        PtyCmd::Close => break,
                    }
                }
            });

            Ok(Self {
                tx: cmd_tx,
                rx_output: out_rx,
                rx_exit: exit_rx,
            })
        }

        pub fn send_input(&self, data: Vec<u8>) {
            let _ = self.tx.send(PtyCmd::Input(data));
        }

        pub fn resize(&self, cols: u16, rows: u16) {
            let _ = self.tx.send(PtyCmd::Resize { cols, rows });
        }

        pub fn close(&self) {
            let _ = self.tx.send(PtyCmd::Close);
        }

        pub fn cmd_sender(&self) -> mpsc::UnboundedSender<PtyCmd> {
            self.tx.clone()
        }
    }

    fn default_shell() -> String {
        #[cfg(windows)]
        {
            std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_string())
        }
        #[cfg(not(windows))]
        {
            std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub use desktop_pty::{LocalPtySession, PtyCmd};
