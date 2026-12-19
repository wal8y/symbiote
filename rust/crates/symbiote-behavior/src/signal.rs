use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Self::Info => 2,
            Self::Low => 8,
            Self::Medium => 18,
            Self::High => 30,
            Self::Critical => 50,
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn from_risk(score: u32) -> Self {
        if score >= 80 {
            Self::Critical
        } else if score >= 60 {
            Self::High
        } else if score >= 30 {
            Self::Medium
        } else {
            Self::Low
        }
    }

    pub fn floor_risk(self) -> u32 {
        match self {
            Self::Critical => 85,
            Self::High => 70,
            Self::Medium => 40,
            Self::Low | Self::Info => 20,
        }
    }
}

impl From<symbiote_core::Severity> for Level {
    fn from(severity: symbiote_core::Severity) -> Self {
        match severity {
            symbiote_core::Severity::Low => Self::Low,
            symbiote_core::Severity::Medium => Self::Medium,
            symbiote_core::Severity::High => Self::High,
            symbiote_core::Severity::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Signal {
    #[serde(rename = "type")]
    pub kind: String,
    pub severity: Level,
    pub description: String,
    #[serde(default)]
    pub metadata: Value,
    #[serde(default)]
    pub anomaly_score: f64,
    #[serde(default)]
    pub detected_at: String,
}

impl Signal {
    pub fn new(kind: &str, severity: Level, description: impl Into<String>, metadata: Value, anomaly_score: f64) -> Self {
        Self {
            kind: kind.to_string(),
            severity,
            description: description.into(),
            metadata,
            anomaly_score: anomaly_score.clamp(0.0, 1.0),
            detected_at: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn from_finding(finding: &symbiote_core::Finding) -> Self {
        Self::new(
            &finding.kind,
            finding.severity.into(),
            finding.description.clone(),
            serde_json::json!({ "pattern": finding.kind }),
            1.0,
        )
    }
}

pub const SIGNATURE_KINDS: &[&str] = &[
    "path_traversal",
    "xss_attempt",
    "sql_injection",
    "sql_timebased",
    "sql_ddl",
    "sql_comment",
    "code_exec",
    "lfi_attempt",
    "null_byte",
    "missing_user_agent",
    "automation_ua",
    "sensitive_endpoint_bot",
];

pub fn is_signature(kind: &str) -> bool {
    SIGNATURE_KINDS.contains(&kind)
}
