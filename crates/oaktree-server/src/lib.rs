pub mod acme;
pub mod alerts;
pub mod api;
pub mod backing;
pub mod backup;
pub mod bucket;
pub mod buffers;
pub mod cache;
pub mod config;
pub mod egress;
pub mod gate;
pub mod guide;
pub mod health;
pub mod http3;
pub mod listen;
pub mod meta;
pub mod metrics;
pub mod node;
pub mod objects;
pub mod oci;
pub mod program;
pub mod raw_files;
pub mod routes;
pub mod seats;
pub mod sso_page;
pub mod stalls;
pub mod streams;
pub mod tls;
pub mod traces;
pub mod watch;

pub use backing::Backing;
pub use cache::{CacheConfig, CacheNode};
pub use config::Config;
pub use node::Node;

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("{0}")]
    Config(String),
    #[error("{0}: {1}")]
    File(std::path::PathBuf, std::io::Error),
    #[error("could not listen on {0}: {1}")]
    Listen(std::net::SocketAddr, std::io::Error),
    #[error(transparent)]
    Crypto(#[from] oaktree_crypto::CryptoError),
    #[error(transparent)]
    Api(#[from] oaktree_api::ApiError),
    #[error(transparent)]
    Platform(#[from] oaktree_platform::PlatformError),
    #[error(transparent)]
    Storage(#[from] oaktree_storage::StorageError),
}

const TROUBLE_CHECK: std::time::Duration = std::time::Duration::from_millis(200);

pub(crate) async fn first_trouble(look: impl Fn() -> Option<String>) -> String {
    loop {
        if let Some(reason) = look() {
            return reason;
        }
        tokio::time::sleep(TROUBLE_CHECK).await;
    }
}

pub fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_nanos()).ok())
        .unwrap_or(0)
}
