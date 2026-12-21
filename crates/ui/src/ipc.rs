//! IPC messages between the UI and the control plane.

/// UI → control plane.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UiCommand {
    Toggle { capability: String, on: bool },
}

/// Control plane → UI.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UiEvent {
    CapabilityState {
        capability: String,
        on: bool,
        gen: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_serde_roundtrip() {
        let e = UiEvent::CapabilityState {
            capability: "media".into(),
            on: true,
            gen: 4,
        };
        let s = serde_json::to_string(&e).unwrap();
        assert_eq!(serde_json::from_str::<UiEvent>(&s).unwrap(), e);
        let c = UiCommand::Toggle {
            capability: "media".into(),
            on: false,
        };
        assert_eq!(
            serde_json::from_str::<UiCommand>(&serde_json::to_string(&c).unwrap()).unwrap(),
            c
        );
    }
}
