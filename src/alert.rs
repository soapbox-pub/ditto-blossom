//! `scan.alert_command`: run on each match, and when a report to NCMEC
//! keeps failing, with what happened (JSON) on stdin, to tell someone.

use std::time::Duration;

/// How long an alert command may run.
const TIMEOUT: Duration = Duration::from_secs(60);

pub async fn send(command: &[String], body: Vec<u8>) {
    let Some((cmd, args)) = command.split_first() else {
        return;
    };
    let run = async {
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new(cmd)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&body).await?;
        }
        anyhow::Ok(child.wait().await?)
    };
    match tokio::time::timeout(TIMEOUT, run).await {
        Ok(Ok(status)) if status.success() => {}
        Ok(Ok(status)) => crate::error!("alert_failed", "status": status.to_string()),
        Ok(Err(e)) => crate::error!("alert_failed", "error": format!("{e:#}")),
        Err(_) => crate::error!("alert_failed", "error": "timed out"),
    }
}
