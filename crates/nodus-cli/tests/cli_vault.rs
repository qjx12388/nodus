use std::process::Command;
use tempfile::tempdir;

fn nodus_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nodus")
}

#[test]
fn cli_vault_host_key_snippet_and_backup_flow() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("cli.db");
    let ssh_cfg = dir.path().join("ssh_config");
    let backup = dir.path().join("vault.nodusvault");

    std::fs::write(
        &ssh_cfg,
        "Host edge-gw\n    HostName 203.0.113.10\n    User ubuntu\n    Port 2222\n",
    )
    .unwrap();

    let run = |args: &[&str]| -> String {
        let out = Command::new(nodus_bin())
            .arg("--db")
            .arg(&db)
            .arg("--password")
            .arg("cli-pass-123")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let init_out = run(&["vault", "init"]);
    assert!(init_out.contains("NODUS-"));

    run(&["host", "add", "db-01", "10.0.0.5", "--port", "2200", "--user", "pg"]);
    run(&["host", "import-ssh-config", "--path", ssh_cfg.to_str().unwrap()]);

    let ls_out = run(&["host", "ls"]);
    assert!(ls_out.contains("db-01"));
    assert!(ls_out.contains("edge-gw"));

    let exported = run(&["host", "export-ssh-config"]);
    assert!(exported.contains("Host db-01"));
    assert!(exported.contains("Host edge-gw"));

    let key_out = run(&["key", "gen", "deploy-ed25519", "--alg", "ed25519"]);
    assert!(key_out.contains("SHA256:"));

    run(&[
        "snippet",
        "add",
        "restart-svc",
        "--script",
        "sudo systemctl restart {{service}}",
    ]);
    let rendered = run(&["snippet", "render", "restart-svc", "--var", "service=caddy"]);
    assert_eq!(rendered, "sudo systemctl restart caddy");

    run(&[
        "vault",
        "export",
        "--out",
        backup.to_str().unwrap(),
        "--backup-password",
        "bak-pw",
    ]);
    assert!(backup.exists());

    let status = run(&["vault", "status"]);
    assert!(status.contains("2 hosts"));
    assert!(status.contains("1 keys"));
    assert!(status.contains("1 snippets"));
}
