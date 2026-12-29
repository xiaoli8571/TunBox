//! Windows specific network types.

// Concord: registers mio's handle wait with the I/O driver.
#[cfg(windows)]
pub mod handle_wait;
pub mod named_pipe;
