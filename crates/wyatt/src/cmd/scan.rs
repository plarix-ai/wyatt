//! `wyatt scan`: what the agent on this machine could leak today.

use std::path::Path;

use anyhow::bail;

/// Returns true if nothing was found.
pub fn run(_project: &Path, _json: bool) -> anyhow::Result<bool> {
    bail!("not built yet")
}
