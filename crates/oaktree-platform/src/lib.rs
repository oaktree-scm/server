pub mod accounts;
pub mod admin;
pub mod apps;
pub mod archive;
pub mod backlog;
pub mod breakages;
pub mod branch_work;
pub mod browse;
pub mod checks;
pub mod closing;
pub mod comment_only;
pub mod deployments;
pub mod directory;
pub mod edits;
pub mod egress;
pub mod experiments;
pub mod explain;
pub mod fair_queue;
pub mod federation;
pub mod following;
pub mod history;
pub mod images;
pub mod issues;
pub mod landing;
pub mod job_cache;
pub mod leases;
pub mod leftovers;
pub mod maintenance;
pub mod merge_queue;
pub mod metrics;
pub mod objects;
pub mod operation;
pub mod orgs;
pub mod pipeline_spec;
pub mod pipelines;
pub mod proposals;
pub mod provenance;
pub mod readiness;
pub mod redact;
pub mod refs;
pub mod registry;
pub mod releases;
pub mod repos;
pub mod reviews;
pub mod runners;
pub mod secrets;
pub mod sso;
pub mod daily_counts;
pub mod webhooks;

use egress::{Egress, NoEgress};
use oaktree_auth::{AuthEngine, AuthError, GcraConfig, open_key_ring, refresh_key_ring};
use oaktree_crypto::{KeyRing, RootKey};
use oaktree_derive::{DerivationEngine, DeriveError};
use oaktree_merge::{LandingCoordinator, LandingPolicy, MergeError};
use oaktree_storage::{MvccCatalog, SegmentCas, StorageError};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Derive(#[from] DeriveError),
    #[error(transparent)]
    Merge(#[from] MergeError),
    #[error(transparent)]
    Core(#[from] oaktree_core::CoreError),
    #[error(transparent)]
    Crypto(#[from] oaktree_crypto::CryptoError),
    #[error("could not read stored data: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0} does not exist, or you can't see it")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Validation(String),
    #[error("not allowed: {0}")]
    Blocked(String),
    #[error("{0}")]
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Invalid,
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict,
    TooLarge,
    RateLimited,
    OutOfSpace,
    Unavailable,
    Internal,
}

impl ErrorKind {
    pub const fn status(self) -> u16 {
        match self {
            Self::Invalid => 400,
            Self::Unauthenticated => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::TooLarge => 413,
            Self::RateLimited => 429,
            Self::OutOfSpace => 507,
            Self::Unavailable => 503,
            Self::Internal => 500,
        }
    }
}

fn storage_kind(error: &StorageError) -> ErrorKind {
    match error {
        StorageError::NotFound(_) => ErrorKind::NotFound,
        StorageError::IntegrityMismatch { .. } => ErrorKind::Invalid,
        StorageError::SizeLimitExceeded { .. } | StorageError::CommitTooLarge { .. } => {
            ErrorKind::TooLarge
        }
        StorageError::InsufficientStorage { .. } => ErrorKind::OutOfSpace,
        StorageError::Conflict(_)
        | StorageError::CasMismatch { .. }
        | StorageError::WormImmutableRef(_) => ErrorKind::Conflict,
        StorageError::StoreBusy(_)
        | StorageError::StoreUnavailable(_)
        | StorageError::Unavailable(_) => ErrorKind::Unavailable,
        StorageError::Core(_) => ErrorKind::Invalid,
        _ => ErrorKind::Internal,
    }
}

fn auth_kind(error: &AuthError) -> ErrorKind {
    match error {
        AuthError::Storage(inner) => storage_kind(inner),
        AuthError::Crypto(_) | AuthError::Json(_) | AuthError::AuditTampered { .. } => {
            ErrorKind::Internal
        }
        AuthError::Core(_) | AuthError::InvalidAttenuation(_) => ErrorKind::Invalid,
        AuthError::MissingToken
        | AuthError::MalformedToken
        | AuthError::TokenExpired
        | AuthError::TokenRevoked
        | AuthError::DpopInvalid(_)
        | AuthError::OidcInvalid(_)
        | AuthError::InvalidPrincipal(_) => ErrorKind::Unauthenticated,
        AuthError::NotVisible(_) => ErrorKind::NotFound,
        AuthError::RateLimited { .. } | AuthError::Quarantined => ErrorKind::RateLimited,
        AuthError::SecretLeakBlocked(_)
        | AuthError::PermissionDenied { .. }
        | AuthError::PathScopeViolation(_)
        | AuthError::ImpersonationBlocked(_)
        | AuthError::Refused(_) => ErrorKind::Forbidden,
    }
}

fn derive_kind(error: &DeriveError) -> ErrorKind {
    match error {
        DeriveError::Storage(inner) => storage_kind(inner),
        DeriveError::PathNotFound(_) => ErrorKind::NotFound,
        DeriveError::Core(_) | DeriveError::PathCollision(_) => ErrorKind::Invalid,
        DeriveError::Json(_) => ErrorKind::Internal,
    }
}

impl PlatformError {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Auth(inner) => auth_kind(inner),
            Self::Storage(inner) => storage_kind(inner),
            Self::Derive(inner) => derive_kind(inner),
            Self::Merge(inner) => match inner {
                MergeError::Storage(inner) => storage_kind(inner),
                MergeError::Derive(inner) => derive_kind(inner),
                MergeError::Core(_) | MergeError::InvalidStack(_) => ErrorKind::Invalid,
                MergeError::Crypto(_) | MergeError::SignatureRequired | MergeError::Refused(_) => {
                    ErrorKind::Forbidden
                }
                MergeError::Coordination(_) => ErrorKind::Unavailable,
            },
            Self::Core(_) | Self::Validation(_) => ErrorKind::Invalid,
            Self::Crypto(_) | Self::Blocked(_) => ErrorKind::Forbidden,
            Self::Json(_) => ErrorKind::Internal,
            Self::NotFound(_) => ErrorKind::NotFound,
            Self::Conflict(_) => ErrorKind::Conflict,
            Self::Unavailable(_) => ErrorKind::Unavailable,
        }
    }

    pub fn is_credential_failure(&self) -> bool {
        matches!(self.kind(), ErrorKind::Unauthenticated | ErrorKind::Forbidden)
    }

    pub fn retry_after_ms(&self) -> Option<u64> {
        match self {
            Self::Auth(AuthError::RateLimited { retry_after_ms }) => Some(*retry_after_ms),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub open_sign_up: bool,
    pub sign_ups_per_address_per_day: u32,
    pub public_url: String,
    pub rates: GcraConfig,
    pub upload_bytes_per_day: u64,
    pub egress: egress::EgressRules,
    pub hosted_jobs_per_org: usize,
    pub repos_per_org: usize,
    pub bytes_per_repo: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            open_sign_up: false,
            sign_ups_per_address_per_day: 100,
            public_url: "https://localhost:8443".to_string(),
            rates: GcraConfig::default(),
            upload_bytes_per_day: 1 << 40,
            egress: egress::EgressRules::default(),
            hosted_jobs_per_org: 64,
            repos_per_org: 10_000,
            bytes_per_repo: 1 << 40,
        }
    }
}

pub struct PlatformService {
    engine: Arc<DerivationEngine>,
    landing: LandingCoordinator,
    auth: Arc<AuthEngine>,
    keys: Arc<KeyRing>,
    root: Arc<RootKey>,
    settings: Settings,
    egress: Arc<dyn Egress>,
    landings: Arc<readiness::Landings>,
    upload_counts: Arc<daily_counts::UploadCounts>,
    sending: webhooks::Sending,
}

impl PlatformService {
    pub fn new(
        engine: Arc<DerivationEngine>,
        root: Arc<RootKey>,
        settings: Settings,
        now_ns: i64,
    ) -> Result<Self, PlatformError> {
        let keys = Arc::new(open_key_ring(engine.catalog(), &root, now_ns)?);
        let auth = AuthEngine::new(
            Arc::clone(engine.catalog()),
            Arc::clone(&keys),
            Arc::new(directory::CatalogDirectory),
            settings.rates,
        );
        Ok(Self {
            landing: LandingCoordinator::new(
                Arc::clone(&engine),
                Arc::clone(&keys),
                LandingPolicy::default(),
            ),
            engine,
            auth: Arc::new(auth),
            keys,
            root,
            settings,
            egress: Arc::new(NoEgress),
            landings: Arc::default(),
            upload_counts: Arc::default(),
            sending: webhooks::Sending::default(),
        })
    }

    pub fn with_egress(self, egress: Arc<dyn Egress>) -> Self {
        Self { egress, ..self }
    }

    pub fn egress(&self) -> &dyn Egress {
        self.egress.as_ref()
    }

    pub fn cas(&self) -> &Arc<SegmentCas> {
        self.engine.cas()
    }

    pub fn catalog(&self) -> &Arc<MvccCatalog> {
        self.engine.catalog()
    }

    pub fn engine(&self) -> &Arc<DerivationEngine> {
        &self.engine
    }

    pub fn landing(&self) -> &LandingCoordinator {
        &self.landing
    }

    pub(crate) fn sending(&self) -> &webhooks::Sending {
        &self.sending
    }

    pub fn landings(&self) -> &Arc<readiness::Landings> {
        &self.landings
    }

    fn upload_counts(&self) -> &daily_counts::UploadCounts {
        &self.upload_counts
    }

    pub fn auth(&self) -> &Arc<AuthEngine> {
        &self.auth
    }

    pub fn keys(&self) -> &Arc<KeyRing> {
        &self.keys
    }

    pub fn root_key(&self) -> &RootKey {
        &self.root
    }

    pub fn refresh_keys(&self) -> Result<bool, PlatformError> {
        Ok(refresh_key_ring(self.catalog(), &self.root, &self.keys)?)
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }
}
