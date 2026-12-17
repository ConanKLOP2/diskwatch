//! The server-sent events of a streamed Messages API answer.
//!
//! Only the `data:` lines matter: each holds one JSON event whose `type` says what it is.

use serde_json::Value;

/// True when a response body is an event stream and not one JSON document.
pub(crate) fn is_stream(body: &str) -> bool {
    let start = body.trim_start();
    start.starts_with("event:") || start.starts_with("data:")
}

/// The JSON of one line, when it is a `data:` line that holds JSON.
pub(crate) fn event(line: &str) -> Option<Value> {
    serde_json::from_str(line.trim_end().strip_prefix("data:")?.trim_start()).ok()
}

/// The piece of answer text in an event. Thinking and other deltas give nothing.
pub(crate) fn text_delta(event: &Value) -> Option<&str> {
    if event["type"] != "content_block_delta" || event["delta"]["type"] != "text_delta" {
        return None;
    }
    event["delta"]["text"].as_str()
}

/// Splits the arriving bytes into lines and hands out the answer text as it comes. A line (and so
/// a character) cut in two by the network is kept until its end arrives.
#[derive(Default)]
pub(crate) struct LiveText {
    pending: Vec<u8>,
}

impl LiveText {
    pub(crate) fn feed(&mut self, chunk: &[u8], on_text: &mut dyn FnMut(&str)) {
        for piece in chunk.split_inclusive(|b| *b == b'\n') {
            self.pending.extend_from_slice(piece);
            if piece.ends_with(b"\n") {
                let line = String::from_utf8_lossy(&self.pending);
                if let Some(t) = event(&line).as_ref().and_then(text_delta) {
                    on_text(t);
                }
                self.pending.clear();
            }
        }
    }
}
