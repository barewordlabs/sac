//! Reports what a long operation is doing.
use std::sync::Arc;

/// A part of an operation that can take a while.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Reading and validating data on this machine.
    Checking,
    /// Data leaves this machine.
    Sending,
    /// Data arrives on this machine, or leaves a local registry.
    Receiving,
    /// The registry validates what it received.
    Waiting,
}

/// Follows an operation. Methods are called often and from several threads, so
/// they must return quickly.
pub trait Observer: Send + Sync {
    /// A step begins, and the previous one is over. `total` is the number of
    /// bytes that it handles, if that is known. While an archive is checked,
    /// `total` includes framing that is not reported, so that step can end
    /// slightly below its total. No step exceeds its total.
    fn start(&self, step: Step, total: Option<u64>);
    /// The current step handled this many more bytes.
    fn advance(&self, bytes: u64);
}

struct Silent;

impl Observer for Silent {
    fn start(&self, _: Step, _: Option<u64>) {}
    fn advance(&self, _: u64) {}
}

pub(crate) fn silent() -> Arc<dyn Observer> {
    Arc::new(Silent)
}
