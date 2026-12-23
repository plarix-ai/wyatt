//! `wyatt hook <agent>`: one short process per hook event. Each adapter maps
//! its agent's JSON to a [`crate::session`] event and the reply back.

mod claude;
mod shell;

pub use claude::claude_code;
pub use shell::shell;
