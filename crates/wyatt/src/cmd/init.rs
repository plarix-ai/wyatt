//! `wyatt init` and `wyatt uninstall`.

use std::path::PathBuf;

use anyhow::bail;

pub fn install(_settings: Option<PathBuf>, _dry_run: bool) -> anyhow::Result<()> {
    bail!("not built yet")
}

pub fn remove(_settings: Option<PathBuf>, _dry_run: bool) -> anyhow::Result<()> {
    bail!("not built yet")
}
