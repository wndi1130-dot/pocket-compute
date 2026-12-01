//! Cross-platform OS abstraction boundary (13 core primitives + hardware/thermal/cpuset telemetry).

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;
