use crate::PlatformError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use url::{Host, Url};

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EgressRules {
    pub allow_private_networks: bool,
}

impl EgressRules {
    pub fn check_url(self, text: &str) -> Result<Url, PlatformError> {
        let refuse = |reason: &str| PlatformError::Validation(format!("'{text}': {reason}"));
        let url = Url::parse(text).map_err(|e| refuse(&e.to_string()))?;
        let secure = url.scheme() == "https";
        if !secure && !(self.allow_private_networks && url.scheme() == "http") {
            return Err(refuse("the address must start with https://"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(refuse("the address must not contain a password"));
        }
        let internal = match url.host() {
            None => return Err(refuse("the address has no host")),
            Some(Host::Domain(name)) => is_internal_name(name),
            Some(Host::Ipv4(ip)) => is_internal_address(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => is_internal_address(IpAddr::V6(ip)),
        };
        if internal && !self.allow_private_networks {
            return Err(refuse("the address is on a private network"));
        }
        Ok(url)
    }

    pub fn allows(self, address: IpAddr) -> bool {
        self.allow_private_networks || !is_internal_address(address)
    }
}

fn is_internal_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    !name.contains('.')
        || ["localhost", "internal", "local", "lan", "home", "corp"]
            .iter()
            .any(|suffix| name.rsplit('.').next() == Some(suffix))
        || name.ends_with(".home.arpa")
}

pub fn is_internal_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_internal_v4(v4),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => is_internal_v4(v4),
            None => {
                let first = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || first & 0xfe00 == 0xfc00
                    || first & 0xffc0 == 0xfe80
                    || first & 0xffc0 == 0xfec0
                    || (first == 0x2001 && v6.segments()[1] == 0x0db8)
            }
        },
    }
}

fn is_internal_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && b & 0xc0 == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && b & 0xfe == 18)
}

fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let last = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    if v6.is_loopback() || v6.is_unspecified() {
        return None;
    }
    if s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0) {
        return Some(last(s[6], s[7]));
    }
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return Some(last(s[6], s[7]));
    }
    (s[0] == 0x2002).then(|| last(s[1], s[2]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_https_addresses_are_allowed() {
        let rules = EgressRules::default();
        for bad in [
            "http://example.com/",
            "https://localhost/",
            "https://intranet/",
            "https://db.internal./",
            "https://127.0.0.1/",
            "https://2130706433/",
            "https://0x7f.1/",
            "https://10.1.2.3/",
            "https://169.254.169.254/latest",
            "https://100.64.0.1/",
            "https://[::1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://[64:ff9b::a00:1]/",
            "https://[2002:7f00:1::]/",
            "https://[fd00::1]/",
            "https://user:pw@example.com/",
            "ftp://example.com/",
        ] {
            assert!(rules.check_url(bad).is_err(), "{bad} was allowed");
        }
        for good in ["https://example.com/hook?x=1", "https://93.184.216.34/", "https://[2606:4700::1]/"] {
            assert!(rules.check_url(good).is_ok(), "{good} was refused");
        }
    }
}
