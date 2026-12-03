mod identity;
mod profile;
mod runner;
mod scheduling;
mod traffic;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use std::fs::{File, OpenOptions};
    use std::io::{BufWriter, Write};
    use std::sync::Arc;
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, dir, count] if cmd == "init" => identity::init(dir.as_ref(), count.parse()?),
        [cmd, role, config, dir, remote, addr, report] if cmd == "run" => {
            let profile: Arc<profile::Profile> =
                Arc::new(serde_json::from_reader(File::open(config)?)?);
            let mut out = BufWriter::new(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(report)?,
            );
            let result = runner::run(
                runner::Role::parse(role)?,
                dir.as_ref(),
                remote.as_ref(),
                addr.parse()?,
                profile.clone(),
            )
            .await;
            match result {
                Ok(rounds) => serde_json::to_writer_pretty(
                    &mut out,
                    &serde_json::json!({"schema":1,"status":"complete","role":role,"profile":&*profile,"rounds":rounds}),
                )?,
                Err(e) => {
                    // Failures may contain host addresses. Report only status
                    // in the shareable artifact. Keep stderr on the local host.
                    writeln!(out, "{{\"schema\":1,\"status\":\"failed\"}}")?;
                    return Err(e);
                }
            }
            out.flush()?;
            Ok(())
        }
        _ => anyhow::bail!(
            "usage: lp2ln-bench init NEW_DIRECTORY IDENTITY_COUNT\n       lp2ln-bench run listen|dial|relay|pair PROFILE KEY_DIR OTHER_PUBLIC_JSON IP:BASE_PORT NEW_REPORT_JSON"
        ),
    }
}
