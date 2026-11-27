use std::collections::VecDeque;

use plugin_sdk::public_dto::{AppEvent, EventPayload, Stamp};

pub struct EventReceiver {
    capacity: usize,
    stream_id: String,
    sequence: u64,
    events: VecDeque<AppEvent>,
}

impl EventReceiver {
    pub fn new(stream_id: String, capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            stream_id,
            sequence: 0,
            events: VecDeque::new(),
        }
    }

    pub fn stream_id(&self) -> &str {
        &self.stream_id
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn push(&mut self, stamp: Stamp, payload: EventPayload) -> AppEvent {
        self.sequence += 1;
        let event = AppEvent {
            api_version: plugin_sdk::public_dto::ApiVersion,
            stream_id: self.stream_id.clone(),
            sequence: self.sequence.to_string(),
            stamp,
            payload,
        };
        if self.events.len() == self.capacity {
            self.events.pop_front();
        }
        self.events.push_back(event);
        let bytes = serde_json::to_vec(self.events.back().expect("event was inserted"))
            .expect("event serialization is infallible");
        serde_json::from_slice(&bytes).expect("event round trip is infallible")
    }

    pub fn after(&self, sequence: u64) -> Option<&AppEvent> {
        self.events.iter().find(|event| {
            event
                .sequence
                .parse::<u64>()
                .ok()
                .is_some_and(|value| value > sequence)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(sequence: u64) -> Stamp {
        Stamp {
            instance_id: Some("test".to_owned()),
            epoch: Some(sequence.to_string()),
            config_revision: "1".to_owned(),
        }
    }

    #[test]
    fn bounded_ring_exposes_a_resync_gap() {
        let mut receiver = EventReceiver::new("stream/test".to_owned(), 2);
        receiver.push(stamp(1), EventPayload::ResyncRequired);
        receiver.push(stamp(2), EventPayload::ResyncRequired);
        receiver.push(stamp(3), EventPayload::ResyncRequired);

        assert!(receiver.after(0).is_some());
        assert_eq!(receiver.after(1).unwrap().sequence, "2");
        assert!(receiver.after(3).is_none());
    }
}
