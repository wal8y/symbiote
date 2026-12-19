mod actions;
mod core_link;
mod dbactions;
mod defense;
pub mod detections;
mod host;
mod hunt;
mod notify;
mod playbooks;
mod reports;
mod sampling;
mod stdio;

pub use actions::{
    apply_proposal, attach_service, create_admin, grant_capability, list_alerts, list_findings,
    investigation_input, list_services, reject_proposal, save_investigation, set_ai, setup_status, start_investigation,
    start_scan, ActionError, CreatedAdmin, InvestigationOut, ScanOut,
};
pub use dbactions::{
    apply_db_fix, attach_database, dismiss_db_finding, list_databases, list_db_findings, list_db_threats,
    remove_database, rollback_db_fix, scan_database, scan_target, set_db_protection, watch_target, DatabaseOut,
    DbScanOut,
};
pub use defense::{arcade_session_out, change_honeypot, honeypot_settings, list_arcade_sessions, load_honeypot, scan_findings, set_scan_finding, ArcadeChange, ArcadeSessionOut, HoneypotChange, HoneypotOut, ARCADE_SETTING, HONEYPOT_SETTING};
pub use hunt::{hunt_requests, inspect_request, set_ip_denied, HuntOut, InspectOut, RuleCount};
pub use stdio::{handle_line, serve_stdio, McpServer};
