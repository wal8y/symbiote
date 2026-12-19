use std::borrow::Cow;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
pub struct BusEvent {
    pub topic: Cow<'static, str>,
    pub data: Value,
    pub at: String,
}

#[derive(Clone)]
pub struct Bus {
    tx: broadcast::Sender<Arc<BusEvent>>,
}

impl Bus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish(&self, topic: impl Into<Cow<'static, str>>, data: impl Serialize) {
        let event = BusEvent {
            topic: topic.into(),
            data: serde_json::to_value(data).unwrap_or(Value::Null),
            at: chrono::Utc::now().to_rfc3339(),
        };
        let _ = self.tx.send(Arc::new(event));
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<BusEvent>> {
        self.tx.subscribe()
    }

    pub fn listeners(&self) -> usize {
        self.tx.receiver_count()
    }
}

impl Default for Bus {
    fn default() -> Self {
        Self::new(1024)
    }
}

pub mod topics {
    pub const AUDIT: &str = "audit";
    pub const ALERT: &str = "alert";
    pub const REQUEST: &str = "request";
    pub const THREAT: &str = "threat";
    pub const TELEMETRY: &str = "telemetry";
    pub const SOURCE: &str = "source";
    pub const LOG: &str = "log";
    pub const GEO: &str = "geo";
}
