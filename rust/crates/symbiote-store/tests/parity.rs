use serde_json::json;
use symbiote_store::{AiUsageBucket, NewAudit, NewEvent, Store, SuppressionRow};

fn block<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("symbiote-{tag}-{}", symbiote_store::random_secret(6)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn is_uuid(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|u| u.get_version_num() == 4)
}

#[test]
fn request_and_audit_log_ids_are_uuids() {
    block(async {
        let dir = temp_dir("uuid");
        let store = Store::open(&dir).await.unwrap();
        let event = store
            .record_event(
                NewEvent {
                    service: "api".into(),
                    method: "GET".into(),
                    path: "/api/test".into(),
                    query: None,
                    status: Some(200),
                    src_ip: Some("203.0.113.1".into()),
                    user_agent: Some("test".into()),
                    body_hash: None,
                    rule: None,
                    risk_score: 0,
                    blocked: false,
                    failure: false,
                    mark: String::new(),
                    occurred_at: None,
                },
                80,
            )
            .await
            .unwrap();
        assert!(is_uuid(&event.id), "{}", event.id);
        let audit = store
            .record_audit(&NewAudit {
                action: "test.event".into(),
                actor: "system".into(),
                actor_id: None,
                resource_type: Some("test".into()),
                resource_id: Some("1".into()),
                metadata: json!({}),
                ip_address: None,
            })
            .await
            .unwrap();
        assert!(is_uuid(&audit.id), "{}", audit.id);
        let _ = std::fs::remove_dir_all(dir);
    });
}

#[test]
fn expired_suppressions_are_not_active() {
    block(async {
        let dir = temp_dir("supp");
        let store = Store::open(&dir).await.unwrap();
        let past = (chrono::Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
        let future = (chrono::Utc::now() + chrono::Duration::minutes(1)).to_rfc3339();
        store
            .add_suppression(&SuppressionRow { service: "billing".into(), path: "/login".into(), rule: "*".into(), expires_at: Some(past), ..Default::default() })
            .await
            .unwrap();
        let live = store
            .add_suppression(&SuppressionRow { service: "billing".into(), path: "/login".into(), rule: "sql_injection".into(), expires_at: Some(future), ..Default::default() })
            .await
            .unwrap();
        let active = store.active_suppressions().await.unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, live.id);
        let _ = std::fs::remove_dir_all(dir);
    });
}

#[test]
fn ai_usage_adds_up_per_day_and_survives_a_reopen() {
    block(async {
        let dir = temp_dir("usage");
        let one = AiUsageBucket { input: 10, output: 5, requests: 1, ..Default::default() };
        {
            let store = Store::open(&dir).await.unwrap();
            store.add_ai_usage("config", "c1", "2026-12-01", &one).await.unwrap();
            store.add_ai_usage("config", "c1", "2026-12-01", &one).await.unwrap();
            store.add_ai_usage("config", "c1", "2026-12-02", &one).await.unwrap();
            store.add_ai_usage("user", "u1", "2026-12-02", &one).await.unwrap();
            store.add_ai_usage("config", "c1", "2026-11-30", &one).await.unwrap();
        }
        let store = Store::open(&dir).await.unwrap();
        let month = store.ai_usage_since("config", "c1", "2026-12-01").await.unwrap();
        assert_eq!(month.len(), 2);
        assert_eq!((month[0].0.as_str(), month[0].1.input, month[0].1.requests), ("2026-12-01", 20, 2));
        let total: u64 = month.iter().map(|(_, b)| b.input + b.output).sum();
        assert_eq!(total, 45);
        assert_eq!(store.ai_usage_since("user", "u1", "2026-12-01").await.unwrap().len(), 1);
        assert!(store.ai_usage_since("config", "other", "2026-01-01").await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    });
}
