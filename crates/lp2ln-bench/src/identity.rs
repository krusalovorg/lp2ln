use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use lp2ln_core_v2::{PeerId, crypto::NodeKeypair};

pub fn init(dir: &Path, count: usize) -> Result<()> {
    ensure!((1..=8192).contains(&count), "invalid number of identities");
    #[cfg(unix)]
    let created =
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(dir);
    #[cfg(not(unix))]
    let created = fs::create_dir(dir);
    created.context("init requires a new directory")?;
    let mut public = Vec::with_capacity(count);
    for i in 0..count {
        let key = NodeKeypair::generate();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(dir.join(format!("{i}.key")))?
            .write_all(key.to_hex().as_bytes())?;
        public.push(key.peer_id().to_owned());
    }
    fs::write(dir.join("public.json"), serde_json::to_vec_pretty(&public)?)?;
    Ok(())
}

pub fn private(dir: &Path, i: usize) -> Result<NodeKeypair> {
    let raw = fs::read_to_string(dir.join(format!("{i}.key")))
        .context("opening local benchmark identity")?;
    NodeKeypair::from_hex(raw.trim())
        .map_err(|_| anyhow::anyhow!("invalid local benchmark identity"))
}

pub fn manifest(path: &Path, count: usize) -> Result<Vec<PeerId>> {
    let ids: Vec<String> = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(
        ids.len() >= count && ids.len() <= 8192,
        "public manifest has incorrect size"
    );
    let mut unique = HashSet::new();
    for id in &ids {
        ensure!(
            id.len() == 66 && id.bytes().all(|c| c.is_ascii_hexdigit()) && unique.insert(id),
            "invalid or duplicated public identity"
        );
    }
    Ok(ids.into_iter().take(count).map(PeerId::from).collect())
}
