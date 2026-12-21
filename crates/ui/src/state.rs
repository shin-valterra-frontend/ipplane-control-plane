//! Capability badge state: PENDING is shown only after 200ms so sub-200ms flicker never reaches
//! the UI, and once shown it stays at least 200ms.

use std::collections::HashMap;

use crate::ipc::UiEvent;

/// Minimum time an in-flight toggle must last before PENDING is shown, and the minimum
/// time PENDING stays once shown (#18).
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
    /// Last state shown as settled.
    shown_on: bool,
    /// Latest state the user asked for, while in flight.
    desired: Option<bool>,
    pending_since: Option<u64>,
    /// When a shown PENDING was resolved, keep it until this time.
    hold_until: Option<u64>,
    last_gen: u64,
}

/// UI-side view of every capability.
#[derive(Default)]
pub struct UiState {
    caps: HashMap<String, CapView>,
}

impl UiState {
    /// User toggled a capability at `now_ms`; the latest toggle is the one awaited.
    pub fn toggle(&mut self, capability: &str, on: bool, now_ms: u64) {
        let v = self.caps.entry(capability.to_owned()).or_default();
        v.desired = Some(on);
        v.pending_since.get_or_insert(now_ms);
    }

    /// Apply a confirmed state at `now_ms`. Stale generations are ignored; a confirmation of a
    /// superseded toggle is recorded but not shown.
    pub fn apply(&mut self, event: &UiEvent, now_ms: u64) {
        let UiEvent::CapabilityState {
            capability,
            on,
            gen,
        } = event;
        let v = self.caps.entry(capability.clone()).or_default();
        if *gen <= v.last_gen {
            return;
        }
        v.last_gen = *gen;
        if v.desired.is_some_and(|d| d != *on) {
            return;
        }
        if let Some(since) = v.pending_since.take() {
            let shown_at = since + PENDING_MIN_MS;
            if now_ms >= shown_at {
                v.hold_until = Some(now_ms.max(shown_at + PENDING_MIN_MS));
            }
        }
        v.desired = None;
        v.shown_on = *on;
    }

    /// Badge to render at `now_ms`.
    #[must_use]
    pub fn display(&self, capability: &str, now_ms: u64) -> Badge {
        let Some(v) = self.caps.get(capability) else {
            return Badge::Off;
        };
        let pending_visible = v
            .pending_since
            .is_some_and(|t| now_ms.saturating_sub(t) >= PENDING_MIN_MS);
        let held = v.hold_until.is_some_and(|t| now_ms < t);
        if pending_visible || held {
            Badge::Pending
        } else if v.shown_on {
            Badge::On
        } else {
            Badge::Off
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
        s.apply(&ev(true, 1), 1_250);
        assert_eq!(s.display("media", 1_399), Badge::Pending);
        assert_eq!(s.display("media", 1_400), Badge::On);
    }

    #[test]
    fn stale_gen_ignored() {
        let mut s = UiState::default();
        s.apply(&ev(true, 5), 0);
        s.apply(&ev(false, 3), 0);
        assert_eq!(s.display("media", 0), Badge::On);
    }

    #[test]
    fn pending_held_at_least_200ms() {
        let mut s = UiState::default();
        s.toggle("media", true, 0);
        s.apply(&ev(true, 1), 210);
        assert_eq!(s.display("media", 399), Badge::Pending);
        assert_eq!(s.display("media", 400), Badge::On);
    }

    #[test]
    fn fast_confirm_never_shows_pending() {
        let mut s = UiState::default();
        s.toggle("media", true, 0);
        s.apply(&ev(true, 1), 120);
        assert_eq!(s.display("media", 150), Badge::On);
    }

    #[test]
    fn superseded_confirmation_not_flashed() {
        let mut s = UiState::default();
        s.toggle("media", true, 0);
        s.toggle("media", false, 50);
        s.apply(&ev(true, 1), 100);
        assert_eq!(s.display("media", 150), Badge::Off);
        assert_eq!(s.display("media", 250), Badge::Pending);
        s.apply(&ev(false, 2), 260);
        assert_eq!(s.display("media", 450), Badge::Off);
    }
}
