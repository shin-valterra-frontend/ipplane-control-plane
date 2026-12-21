//! Capability badge state: PENDING is shown only after 200ms so sub-200ms flicker never reaches the UI.

use std::collections::HashMap;

use crate::ipc::UiEvent;

/// Minimum time an in-flight toggle must last before PENDING is shown (#18).
pub const PENDING_MIN_MS: u64 = 200;

/// Badge rendered next to a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Badge {
    On,
    Off,
    Pending,
}

#[derive(Default)]
struct CapView {
    confirmed_on: bool,
    pending_since: Option<u64>,
    last_gen: u64,
}

/// UI-side view of every capability.
#[derive(Default)]
pub struct UiState {
    caps: HashMap<String, CapView>,
}

impl UiState {
    /// User toggled a capability at `now_ms`.
    pub fn toggle(&mut self, capability: &str, _on: bool, now_ms: u64) {
        let v = self.caps.entry(capability.to_owned()).or_default();
        v.pending_since.get_or_insert(now_ms);
    }

    /// Apply a confirmed state; events with a generation not newer than the last are ignored.
    pub fn apply(&mut self, event: &UiEvent) {
        let UiEvent::CapabilityState {
            capability,
            on,
            gen,
        } = event;
        let v = self.caps.entry(capability.clone()).or_default();
        if *gen > v.last_gen {
            v.last_gen = *gen;
            v.confirmed_on = *on;
            v.pending_since = None;
        }
    }

    /// Badge to render at `now_ms`: PENDING only once a toggle has been in flight ≥ 200ms.
    #[must_use]
    pub fn display(&self, capability: &str, now_ms: u64) -> Badge {
        match self.caps.get(capability) {
            None => Badge::Off,
            Some(v) => match v.pending_since {
                Some(t) if now_ms.saturating_sub(t) >= PENDING_MIN_MS => Badge::Pending,
                _ if v.confirmed_on => Badge::On,
                _ => Badge::Off,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::UiEvent;

    fn ev(on: bool, gen: u64) -> UiEvent {
        UiEvent::CapabilityState {
            capability: "media".into(),
            on,
            gen,
        }
    }

    #[test]
    fn unknown_capability_is_off() {
        assert_eq!(UiState::default().display("media", 0), Badge::Off);
    }

    #[test]
    fn pending_hidden_before_200ms() {
        let mut s = UiState::default();
        s.toggle("media", true, 1_000);
        assert_eq!(s.display("media", 1_199), Badge::Off);
    }

    #[test]
    fn pending_shown_after_200ms() {
        let mut s = UiState::default();
        s.toggle("media", true, 1_000);
        assert_eq!(s.display("media", 1_200), Badge::Pending);
        s.apply(&ev(true, 1));
        assert_eq!(s.display("media", 1_300), Badge::On);
    }

    #[test]
    fn stale_gen_ignored() {
        let mut s = UiState::default();
        s.apply(&ev(true, 5));
        s.apply(&ev(false, 3));
        assert_eq!(s.display("media", 0), Badge::On);
    }
}
