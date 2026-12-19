use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use symbiote_core::{Config, ProfileBook, RateLimiter};
use symbiote_intel::Intel;
use symbiote_store::Store;

use crate::scanners::Scanners;
use crate::shield::Shield;

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub config: Arc<Config>,
    pub limiter: RateLimiter,
    pub login_limiter: RateLimiter,
    pub profiles: ProfileBook,
    pub http: reqwest::Client,
    pub jwt_secret: Arc<String>,
    pub intel: Arc<Intel>,
    pub shield: Arc<Shield>,
    pub scanners: Arc<Scanners>,
    pub host: Arc<crate::host::HostHub>,
    pub arcade: Arc<crate::arcade::ArcadeTrap>,
    pub bus: crate::bus::Bus,
    pub shutdown: crate::jobs::Shutdown,
    pub ext: crate::ext::Extensions,
    pub started: std::time::Instant,
}

const WEAK_SECRETS: &[&str] = &[
    "super-secret-key-for-dev",
    "super-secret-key-change-this-in-production",
    "change-me-use-openssl-rand-hex-32",
    "change-me-to-a-strong-password",
];

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
}

impl AppState {
    pub async fn from_config(config: Config) -> anyhow::Result<Self> {
        let data_dir = Path::new(&config.data_dir).to_path_buf();
        let store = Store::open(&data_dir).await?;
        let jwt_secret = load_jwt_secret(&data_dir, config.jwt_secret.as_deref(), config.production)?;
        seed(&store, &config).await?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::limited(4))
            .build()?;
        let shield = Shield::open(&store).await;
        Ok(Self {
            shield,
            scanners: Scanners::new(&data_dir),
            host: crate::host::HostHub::new(),
            arcade: crate::arcade::ArcadeTrap::new(),
            bus: crate::bus::Bus::default(),
            shutdown: crate::jobs::Shutdown::new(),
            ext: crate::ext::Extensions::default(),
            started: std::time::Instant::now(),
            store,
            limiter: RateLimiter::new(
                config.rate_limit_per_window,
                Duration::from_millis(config.rate_limit_window_ms),
            ),
            login_limiter: RateLimiter::new(10, Duration::from_secs(15 * 60)),
            profiles: ProfileBook::default(),
            http,
            jwt_secret: Arc::new(jwt_secret),
            intel: Intel::open(&data_dir),
            config: Arc::new(config),
        })
    }

    pub fn sign(&self, user_id: &str) -> Result<String, jsonwebtoken::errors::Error> {
        let exp = (chrono::Utc::now() + chrono::Duration::days(7)).timestamp() as usize;
        encode(
            &Header::default(),
            &Claims {
                sub: user_id.to_string(),
                exp,
            },
            &EncodingKey::from_secret(self.jwt_secret.as_bytes()),
        )
    }

    pub fn subject(&self, token: &str) -> Option<String> {
        decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.jwt_secret.as_bytes()),
            &Validation::default(),
        )
        .ok()
        .map(|data| data.claims.sub)
    }
}

async fn seed(store: &Store, config: &Config) -> anyhow::Result<()> {
    let mut assign_proxy = store.proxied_service().await?.is_none();
    for service in &config.services {
        let repo = match service.repo.as_deref() {
            Some(path) if Path::new(path).is_dir() => Some(
                Path::new(path)
                    .canonicalize()
                    .unwrap_or_else(|_| Path::new(path).to_path_buf())
                    .to_string_lossy()
                    .into_owned(),
            ),
            _ => None,
        };
        store
            .sync_service(
                &service.name,
                &service.upstream,
                repo.as_deref(),
                service.auto_apply_patches,
                assign_proxy,
            )
            .await?;
        if assign_proxy {
            assign_proxy = false;
        }
    }
    for repo in &config.watch_repos {
        let path = Path::new(repo);
        if path.is_dir() {
            let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            store.ensure_watch(&canon.to_string_lossy()).await?;
        }
    }
    Ok(())
}

fn load_jwt_secret(dir: &Path, configured: Option<&str>, production: bool) -> Result<String, anyhow::Error> {
    if let Some(secret) = configured {
        if secret.len() >= 32 && !WEAK_SECRETS.contains(&secret) {
            return Ok(secret.to_string());
        }
        if production {
            anyhow::bail!("Set JWT_SECRET to a random string of at least 32 characters");
        }
    } else if production {
        anyhow::bail!("Set JWT_SECRET to a random string of at least 32 characters");
    }

    let path = dir.join(".jwt-secret");
    if let Ok(existing) = fs::read_to_string(&path) {
        let existing = existing.trim().to_string();
        if existing.len() >= 32 {
            return Ok(existing);
        }
    }
    let generated = crate::shield::random_hex(32);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&path)?;
    file.write_all(generated.as_bytes())?;
    eprintln!("JWT_SECRET is missing or a known default. Wrote a local secret to {}", path.display());
    Ok(generated)
}
