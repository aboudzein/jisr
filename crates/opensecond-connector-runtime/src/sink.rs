//! Composite downstream [`EventSink`] combinators.

use std::fmt;
use std::sync::Arc;

use opensecond_connector_core::{BoxFuture, EventSink, SignalEvent, SinkError};

/// Composite [`EventSink`] forwarding each batch sequentially to multiple downstream sinks.
///
/// Any sink error aborts delivery immediately and propagates [`SinkError`], preserving
/// commit-after-persist guarantees so callers do not advance cursors when one consumer fails.
#[derive(Default)]
pub struct FanOutEventSink {
    sinks: Vec<Arc<dyn EventSink>>,
}

impl fmt::Debug for FanOutEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FanOutEventSink")
            .field("sink_count", &self.sinks.len())
            .finish()
    }
}

impl FanOutEventSink {
    /// Creates a composite fan-out sink delivering batches to `sinks` in slice order.
    pub fn new(sinks: Vec<Arc<dyn EventSink>>) -> Self {
        Self { sinks }
    }

    /// Appends another downstream [`EventSink`].
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    /// Returns the number of attached downstream sinks.
    pub fn len(&self) -> usize {
        self.sinks.len()
    }

    /// Returns `true` when no downstream sinks are attached.
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }
}

impl EventSink for FanOutEventSink {
    fn emit_batch<'a>(&'a self, events: &'a [SignalEvent]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            for sink in &self.sinks {
                sink.emit_batch(events).await?;
            }
            Ok(())
        })
    }
}
