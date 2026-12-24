//! hproxee: rule-based transparent proxy client for Windows.
/// Microsoft Store edition, which must not use a driver or administrator rights.
pub const STORE: bool = cfg!(feature = "store");

pub mod autostart;
pub mod config;
pub mod divert;
pub mod dns;
pub mod engine;
pub mod packet;
pub mod process;
pub mod proxy;
pub mod rules;
