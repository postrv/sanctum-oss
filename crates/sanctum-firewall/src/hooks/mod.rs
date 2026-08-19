//! Agent hook handlers.
//!
//! Implements pre- and post-tool-call hooks that enforce security policy for
//! AI coding agents. Hooks inspect tool names and arguments to detect and
//! block dangerous operations such as credential exfiltration, supply chain
//! writes, and reading sensitive files.
//!
//! The handlers in [`claude`] are harness-agnostic: [`harness`] normalises
//! Claude Code, Grok CLI, and Cursor payloads into one shape before dispatch,
//! and encodes the decision in the dialect each harness reads back.

pub mod claude;
pub mod harness;
pub mod protocol;
