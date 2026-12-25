use std::time::Duration;
use url::Url;
pub use oaktree_api::egress::*;

pub const LARGEST_RESPONSE: usize = 1024 * 1024;

pub struct Outbound {
    pub asked_by: String,
    pub url: Url,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
}

pub struct Inbound {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub trait Egress: Send + Sync {
    fn send(&self, request: Outbound) -> Result<Inbound, String>;
}

pub struct NoEgress;

impl Egress for NoEgress {
    fn send(&self, _: Outbound) -> Result<Inbound, String> {
        Err("this installation makes no outbound calls".to_string())
    }
}
