use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::db::User;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ManageUsers,
    ManageAi,
    AttachService,
    ReadMonitor,
    Scan,
    Investigate,
    ApprovePatch,
    UseMcp,
}

pub const ALL_CAPS: [Capability; 8] = [
    Capability::ManageUsers,
    Capability::ManageAi,
    Capability::AttachService,
    Capability::ReadMonitor,
    Capability::Scan,
    Capability::Investigate,
    Capability::ApprovePatch,
    Capability::UseMcp,
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthzError {
    #[error("insufficient permissions")]
    Forbidden,
    #[error("account disabled")]
    Disabled,
}

pub fn preset(name: &str) -> Option<Vec<Capability>> {
    match name {
        "admin" => Some(ALL_CAPS.to_vec()),
        "analyst" => Some(vec![
            Capability::ReadMonitor,
            Capability::Scan,
            Capability::Investigate,
            Capability::UseMcp,
        ]),
        "operator" => Some(vec![
            Capability::ReadMonitor,
            Capability::Scan,
            Capability::Investigate,
        ]),
        "viewer" => Some(vec![Capability::ReadMonitor]),
        _ => None,
    }
}

pub fn require(user: &User, cap: Capability) -> Result<(), AuthzError> {
    if !user.active {
        return Err(AuthzError::Disabled);
    }
    if user.capabilities.contains(&cap) {
        Ok(())
    } else {
        Err(AuthzError::Forbidden)
    }
}

pub fn can_write(user: &User) -> bool {
    user.active
        && user.capabilities.iter().any(|cap| {
            !matches!(cap, Capability::ReadMonitor | Capability::UseMcp)
        })
}

pub fn parse_caps(text: &str) -> Vec<Capability> {
    serde_json::from_str::<Vec<Capability>>(text).unwrap_or_default()
}

pub fn caps_json(caps: &[Capability]) -> String {
    serde_json::to_string(caps).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_with(caps: Vec<Capability>) -> User {
        User {
            id: "u".into(),
            email: "a@b.co".into(),
            name: "A".into(),
            capabilities: caps,
            active: true,
        }
    }

    #[test]
    fn viewer_cannot_scan_and_operator_can() {
        let viewer = user_with(preset("viewer").unwrap());
        assert_eq!(require(&viewer, Capability::Scan), Err(AuthzError::Forbidden));
        assert!(!can_write(&viewer));

        let operator = user_with(preset("operator").unwrap());
        assert!(require(&operator, Capability::Scan).is_ok());
        assert!(require(&operator, Capability::ApprovePatch).is_err());
        assert!(can_write(&operator));
    }
}
