use crate::ServerError;
use crate::buffers::usual_limit;
use oaktree_auth::GcraConfig;
use oaktree_platform::Settings;
use oaktree_platform::egress::EgressRules;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub root_key_file: Option<PathBuf>,
    #[serde(default = "default_listen")]
    pub listen: Vec<SocketAddr>,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    #[serde(default = "yes")]
    pub http3: bool,
    #[serde(default)]
    pub tls: Option<Tls>,
    #[serde(default)]
    pub open_sign_up: bool,
    #[serde(default = "yes")]
    pub anonymous_reads: bool,
    #[serde(default)]
    pub allow_private_networks: bool,
    #[serde(default)]
    pub trusted_proxies: Vec<IpAddr>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub cluster: Option<Clustered>,
    #[serde(default)]
    pub objects: Option<Bucketed>,
    #[serde(default)]
    pub backup: Option<Backups>,
    #[serde(default)]
    pub traces: Option<Traced>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Traced {
    pub endpoint: String,
    #[serde(default = "one_in_a_hundred")]
    pub share: f64,
}

fn one_in_a_hundred() -> f64 {
    0.01
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backups {
    #[serde(default)]
    pub dir: Option<PathBuf>,
    #[serde(default)]
    pub bucket: Option<Bucketed>,
    #[serde(default = "quarter_of_an_hour")]
    pub every_minutes: u32,
    #[serde(default = "two_days")]
    pub keep_hours: u32,
    #[serde(default = "a_month")]
    pub keep_days: u32,
}

fn quarter_of_an_hour() -> u32 {
    15
}

fn two_days() -> u32 {
    48
}

fn a_month() -> u32 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clustered {
    pub listen: SocketAddr,
    #[serde(default)]
    pub advertise: Option<String>,
    #[serde(default)]
    pub join: Vec<String>,
    #[serde(default = "sixteen")]
    pub shards: u32,
    #[serde(default = "three")]
    pub copies: usize,
}

impl Clustered {
    pub fn address(&self) -> Result<String, ServerError> {
        match &self.advertise {
            Some(address) => Ok(address.clone()),
            None if self.listen.ip().is_unspecified() => Err(ServerError::Config(
                "set cluster.advertise to the address other nodes use to reach this one".to_string(),
            )),
            None => Ok(self.listen.to_string()),
        }
    }
}

fn sixteen() -> u32 {
    16
}

fn three() -> usize {
    3
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bucketed {
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key_file: Option<PathBuf>,
    #[serde(default)]
    pub trust: Option<PathBuf>,
    #[serde(default)]
    pub allow_http: bool,
}

fn default_region() -> String {
    "us-east-1".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum Tls {
    Files {
        certificate: PathBuf,
        key: PathBuf,
    },
    Acme(Acme),
    Development,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    #[serde(default = "default_authority")]
    pub directory: String,
    #[serde(default)]
    pub agree_to_terms: bool,
    #[serde(default)]
    pub contact: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub trust: Option<PathBuf>,
}

fn default_authority() -> String {
    instant_acme::LetsEncrypt::Production.url().to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub connections: usize,
    pub connections_per_address: usize,
    pub requests: usize,
    pub requests_per_caller: usize,
    pub requests_per_address: usize,
    pub stalled_seconds: u64,
    pub watches_per_caller: usize,
    pub json_bytes: usize,
    pub buffer_bytes: usize,
    pub archive_bytes: u64,
    pub requests_per_second: u64,
    pub burst: u64,
    pub upload_bytes_per_day: u64,
    pub sign_ups_per_address_per_day: u32,
    pub hosted_jobs_per_org: usize,
    pub repos_per_org: usize,
    pub bytes_per_repo: u64,
    pub idle_seconds: u64,
    pub drain_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        let rates = GcraConfig::default();
        let settings = Settings::default();
        Self {
            connections: 65_536,
            connections_per_address: 512,
            requests: 4_096,
            requests_per_caller: 128,
            requests_per_address: 512,
            stalled_seconds: 60,
            watches_per_caller: 64,
            json_bytes: 32 << 20,
            buffer_bytes: usual_limit(),
            archive_bytes: 256 << 30,
            requests_per_second: rates.requests_per_second,
            burst: rates.burst_capacity,
            upload_bytes_per_day: settings.upload_bytes_per_day,
            sign_ups_per_address_per_day: settings.sign_ups_per_address_per_day,
            hosted_jobs_per_org: settings.hosted_jobs_per_org,
            repos_per_org: settings.repos_per_org,
            bytes_per_repo: settings.bytes_per_repo,
            idle_seconds: 300,
            drain_seconds: 30,
        }
    }
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/oak")
}

fn default_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 8443))]
}

fn yes() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            root_key_file: None,
            listen: default_listen(),
            public_url: None,
            metrics_listen: None,
            http3: true,
            tls: None,
            open_sign_up: false,
            anonymous_reads: true,
            allow_private_networks: false,
            trusted_proxies: Vec::new(),
            limits: Limits::default(),
            cluster: None,
            objects: None,
            backup: None,
            traces: None,
        }
    }
}

pub fn read_settings<T: DeserializeOwned>(path: &Path) -> Result<T, ServerError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| ServerError::File(path.to_path_buf(), e))?;
    toml::from_str(&text).map_err(|e| ServerError::Config(format!("{}: {e}", path.display())))
}

impl Config {
    pub fn is_development(&self) -> bool {
        matches!(self.tls, Some(Tls::Development))
    }

    pub fn checked_public_url(&self) -> Result<Url, ServerError> {
        let port = self.listen.first().map_or(8443, SocketAddr::port);
        let text = match &self.public_url {
            Some(text) => text.clone(),
            None if self.is_development() => format!("https://localhost:{port}"),
            None => {
                return Err(ServerError::Config(
                    "set public_url to the https:// address people will use".to_string(),
                ));
            }
        };
        let bad = |reason: &str| ServerError::Config(format!("public_url '{text}': {reason}"));
        let url = Url::parse(&text).map_err(|e| bad(&e.to_string()))?;
        if url.scheme() != "https" {
            return Err(bad("it must start with https://"));
        }
        if url.host_str().is_none() || url.path() != "/" || url.query().is_some() {
            return Err(bad("it must be only a host and an optional port"));
        }
        Ok(url)
    }

    pub fn settings(&self) -> Result<Settings, ServerError> {
        Ok(Settings {
            open_sign_up: self.open_sign_up,
            public_url: self.checked_public_url()?.as_str().trim_end_matches('/').to_string(),
            rates: GcraConfig {
                requests_per_second: self.limits.requests_per_second,
                burst_capacity: self.limits.burst,
                ..GcraConfig::default()
            },
            upload_bytes_per_day: self.limits.upload_bytes_per_day,
            sign_ups_per_address_per_day: self.limits.sign_ups_per_address_per_day,
            egress: EgressRules {
                allow_private_networks: self.allow_private_networks,
            },
            hosted_jobs_per_org: self.limits.hosted_jobs_per_org,
            repos_per_org: self.limits.repos_per_org,
            bytes_per_repo: self.limits.bytes_per_repo,
        })
    }
}
