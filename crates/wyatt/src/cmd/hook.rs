//! `wyatt hook claude-code`: one short process per hook event.

/// Returns the process exit code: 0, or 2 to block a tool call.
pub fn claude_code() -> u8 {
    eprintln!("wyatt: the hook is not built yet, so this call is blocked");
    2
}
