use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::state::AppState;

#[derive(Clone)]
pub struct Shutdown {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl Shutdown {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self { tx, rx }
    }

    pub fn trigger(&self) {
        let _ = self.tx.send(true);
    }

    pub fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    pub async fn wait(&self) {
        let mut rx = self.rx.clone();
        let _ = rx.wait_for(|stopped| *stopped).await;
    }
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

pub fn spawn<F>(state: &AppState, name: &'static str, task: F) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = task => tracing::debug!("job {name} finished"),
            _ = shutdown.wait() => tracing::debug!("job {name} stopped"),
        }
    })
}

pub fn every<F, Fut>(state: &AppState, name: &'static str, period: Duration, first_delay: Duration, mut tick: F) -> JoinHandle<()>
where
    F: FnMut(AppState) -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let worker = state.clone();
    spawn(state, name, async move {
        tokio::time::sleep(first_delay).await;
        let mut interval = tokio::time::interval(period.max(Duration::from_millis(100)));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if let Err(err) = tick(worker.clone()).await {
                tracing::warn!("job {name}: {err:#}");
            }
        }
    })
}

pub fn spawn_core_jobs(state: &AppState) {
    every(state, "session-prune", Duration::from_secs(3600), Duration::from_secs(30), |state| async move {
        state.store.prune_sessions().await?;
        Ok(())
    });
    every(state, "audit-prune", Duration::from_secs(6 * 3600), Duration::from_secs(60), |state| async move {
        let keep = state.store.setting_or("audit.retention_days", 365i64).await?;
        state.store.prune_audit(keep).await?;
        Ok(())
    });
}
