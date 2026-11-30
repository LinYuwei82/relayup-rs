use serde::Serialize;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

/// Structured update event for host UIs, console frontends and log pipelines.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateEvent {
    pub seq: u64,
    pub at_unix_ms: u128,
    pub state: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<u8>,
}

impl UpdateEvent {
    pub fn new(
        seq: u64,
        state: impl Into<String>,
        message: impl Into<String>,
        update_id: Option<String>,
        progress: Option<u8>,
    ) -> Self {
        let at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis())
            .unwrap_or(0);
        Self {
            seq,
            at_unix_ms,
            state: state.into(),
            message: message.into(),
            update_id,
            progress,
        }
    }
}

/// Hosts implement this to receive progress. Sinks are called synchronously
/// and must not block the transaction.
pub trait EventSink: Send {
    fn emit(&mut self, event: &UpdateEvent);
}

/// One JSON object per line, suitable for log files and IPC.
pub struct JsonLineSink<W: Write + Send> {
    writer: W,
}

impl<W: Write + Send> JsonLineSink<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }
}

impl<W: Write + Send> EventSink for JsonLineSink<W> {
    fn emit(&mut self, event: &UpdateEvent) {
        if let Ok(bytes) = serde_json::to_vec(event) {
            let _ = self.writer.write_all(&bytes);
            let _ = self.writer.write_all(b"\n");
            let _ = self.writer.flush();
        }
    }
}

/// Human-readable console output, e.g. `staging: copying payload`.
pub struct ConsoleSink<W: Write + Send> {
    writer: W,
}

impl<W: Write + Send> ConsoleSink<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }
}

impl<W: Write + Send> EventSink for ConsoleSink<W> {
    fn emit(&mut self, event: &UpdateEvent) {
        let progress = event
            .progress
            .map(|value| format!(" ({value}%)"))
            .unwrap_or_default();
        let _ = writeln!(
            self.writer,
            "{}{}: {}",
            event.state, progress, event.message
        );
        let _ = self.writer.flush();
    }
}

/// Collects events in memory; useful for tests and embedders.
#[derive(Default)]
pub struct VecSink {
    pub events: Vec<UpdateEvent>,
}

impl EventSink for VecSink {
    fn emit(&mut self, event: &UpdateEvent) {
        self.events.push(event.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_line_sink_writes_one_object_per_line() {
        let mut bytes = Vec::new();
        {
            let mut sink = JsonLineSink::new(&mut bytes);
            sink.emit(&UpdateEvent::new(1, "checking", "feed", None, None));
            sink.emit(&UpdateEvent::new(
                2,
                "staging",
                "download",
                Some("id".to_string()),
                Some(50),
            ));
        }
        let text = String::from_utf8(bytes).unwrap();
        let lines: Vec<&str> = text.trim().lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["state"], "checking");
        assert!(first.get("update_id").is_none());
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["progress"], 50);
        assert_eq!(second["update_id"], "id");
    }

    #[test]
    fn console_sink_formats_progress() {
        let mut bytes = Vec::new();
        {
            let mut sink = ConsoleSink::new(&mut bytes);
            sink.emit(&UpdateEvent::new(1, "staging", "payload", None, Some(25)));
        }
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "staging (25%): payload\n"
        );
    }
}
