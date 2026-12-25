pub mod archive;
pub mod backlog;
pub mod breakages;
pub mod branch_work;
pub mod browse;
pub mod checks;
pub mod closing;
pub mod comment_only;
pub mod deployments;
pub mod edits;
pub mod experiments;
pub mod explain;
pub mod fair_queue;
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
pub mod pipeline_spec;
pub mod pipelines;
pub mod proposals;
pub mod provenance;
pub mod readiness;
pub mod refs;
pub mod registry;
pub mod releases;
pub mod repos;
pub mod reviews;
pub mod runners;
pub mod secrets;
pub mod daily_counts;
pub mod webhooks;

use egress::Egress;
use oaktree_api::ApiError;
use oaktree_auth::{AuthEngine, AuthError, GcraConfig};
use oaktree_crypto::{KeyRing, RootKey};
use oaktree_derive::{DerivationEngine, DeriveError};
use oaktree_iam::{Iam, IamError, IamSettings, auth_kind, storage_kind};
use oaktree_merge::{LandingCoordinator, LandingPolicy, MergeError};
use oaktree_storage::{MvccCatalog, SegmentCas, StorageError};
use std::sync::Arc;
pub use oaktree_api::{ErrorKind, redact};
pub use oaktree_iam::{accounts, admin, apps, directory, egress, federation, orgs, sso};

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
                MergeError::Crypto(_) | MergeError::Refused(_) => {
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

impl From<IamError> for PlatformError {
    fn from(error: IamError) -> Self {
        match error {
            IamError::Auth(inner) => Self::Auth(inner),
            IamError::Storage(inner) => Self::Storage(inner),
            IamError::Core(inner) => Self::Core(inner),
            IamError::Crypto(inner) => Self::Crypto(inner),
            IamError::Json(inner) => Self::Json(inner),
            IamError::NotFound(what) => Self::NotFound(what),
            IamError::Conflict(why) => Self::Conflict(why),
            IamError::Validation(why) => Self::Validation(why),
            IamError::Blocked(why) => Self::Blocked(why),
            IamError::Unavailable(why) => Self::Unavailable(why),
        }
    }
}

impl From<ApiError> for PlatformError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Core(inner) => Self::Core(inner),
            ApiError::Crypto(inner) => Self::Crypto(inner),
            ApiError::Json(inner) => Self::Json(inner),
            ApiError::NotFound(what) => Self::NotFound(what),
            ApiError::Conflict(why) => Self::Conflict(why),
            ApiError::Validation(why) => Self::Validation(why),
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

impl Settings {
    fn iam(&self) -> IamSettings {
        IamSettings {
            open_sign_up: self.open_sign_up,
            sign_ups_per_address_per_day: self.sign_ups_per_address_per_day,
            public_url: self.public_url.clone(),
            rates: self.rates,
            egress: self.egress,
        }
    }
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
    iam: Iam,
    settings: Settings,
    landings: Arc<readiness::Landings>,
    upload_counts: Arc<daily_counts::UploadCounts>,
    sending: webhooks::Sending,
}

impl PlatformService {
    pub fn iam(&self) -> &Iam {
        &self.iam
    }

    pub fn new(
        engine: Arc<DerivationEngine>,
        root: Arc<RootKey>,
        settings: Settings,
        now_ns: i64,
    ) -> Result<Self, PlatformError> {
        let iam = Iam::new(
            Arc::clone(engine.catalog()),
            root,
            settings.iam(),
            Arc::new(repos::Repositories),
            now_ns,
        )?;
        Ok(Self {
            landing: LandingCoordinator::new(
                Arc::clone(&engine),
                Arc::clone(iam.keys()),
                LandingPolicy::default(),
            ),
            engine,
            iam,
            settings,
            landings: Arc::default(),
            upload_counts: Arc::default(),
            sending: webhooks::Sending::default(),
        })
    }

    pub fn with_egress(self, egress: Arc<dyn Egress>) -> Self {
        Self { iam: self.iam.with_egress(egress), ..self }
    }

    pub fn egress(&self) -> &dyn Egress {
        self.iam.egress()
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
        self.iam.auth()
    }

    pub fn keys(&self) -> &Arc<KeyRing> {
        self.iam.keys()
    }

    pub fn root_key(&self) -> &RootKey {
        self.iam.root_key()
    }

    pub fn refresh_keys(&self) -> Result<bool, PlatformError> {
        Ok(self.iam.refresh_keys()?)
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }
}
