use russh::{ChannelMsg, Pty};
use std::collections::BTreeMap;
use tokio::sync::mpsc;

use crate::error::Result;

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub exit_code: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub enum ShellCommand {
    Input(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

pub struct InteractiveShell {
    tx: mpsc::UnboundedSender<ShellCommand>,
    pub rx_output: mpsc::UnboundedReceiver<Vec<u8>>,
    pub rx_exit: tokio::sync::oneshot::Receiver<Option<u32>>,
}

impl InteractiveShell {
    pub fn send_input(&self, data: Vec<u8>) -> Result<()> {
        let _ = self.tx.send(ShellCommand::Input(data));
        Ok(())
    }

    pub fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        let _ = self.tx.send(ShellCommand::Resize { cols, rows });
        Ok(())
    }

    pub fn close(&self) {
        let _ = self.tx.send(ShellCommand::Close);
    }

    pub fn input_sender(&self) -> mpsc::UnboundedSender<ShellCommand> {
        self.tx.clone()
    }
}

pub async fn open_interactive_shell(
    channel: russh::Channel<russh::client::Msg>,
    term: &str,
    cols: u32,
    rows: u32,
    env: &BTreeMap<String, String>,
    startup_script: Option<&str>,
) -> Result<InteractiveShell> {
    for (k, v) in env {
        let _ = channel.set_env(false, k, v).await;
    }

    channel
        .request_pty(
            true,
            term,
            cols,
            rows,
            0,
            0,
            &[(Pty::TTY_OP_ISPEED, 14400), (Pty::TTY_OP_OSPEED, 14400)],
        )
        .await?;
    channel.request_shell(true).await?;

    if let Some(script) = startup_script
        && !script.trim().is_empty()
    {
        let mut line = script.trim_end().to_string();
        line.push('\n');
        let _ = channel.data(line.as_bytes()).await;
    }

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ShellCommand>();
    let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<Option<u32>>();

    tokio::spawn(async move {
        let mut ch = channel;
        let mut exit_code: Option<u32> = None;
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ShellCommand::Input(data)) => {
                            if ch.data(data.as_slice()).await.is_err() {
                                break;
                            }
                        }
                        Some(ShellCommand::Resize { cols, rows }) => {
                            let _ = ch.window_change(cols, rows, 0, 0).await;
                        }
                        Some(ShellCommand::Close) | None => {
                            let _ = ch.eof().await;
                            let _ = ch.close().await;
                            break;
                        }
                    }
                }
                msg = ch.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                            if out_tx.send(data.to_vec()).is_err() {
                                break;
                            }
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            exit_code = Some(exit_status);
                        }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        let _ = exit_tx.send(exit_code);
    });

    Ok(InteractiveShell {
        tx: cmd_tx,
        rx_output: out_rx,
        rx_exit: exit_rx,
    })
}

pub async fn run_exec_command(
    mut channel: russh::Channel<russh::client::Msg>,
    command: &str,
    env: &BTreeMap<String, String>,
) -> Result<ExecOutput> {
    for (k, v) in env {
        let _ = channel.set_env(false, k, v).await;
    }
    channel.exec(true, command).await?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = None;

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext } => {
                if ext == 1 {
                    stderr.extend_from_slice(&data);
                } else {
                    stdout.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }

    Ok(ExecOutput {
        exit_code,
        stdout,
        stderr,
    })
}
