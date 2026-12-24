use crate::ServerError;
use crate::config::Tls;
use oaktree_crypto::{certified_key, lifetime_of, self_signed};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const LOOK_AGAIN_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct Certificates {
    held: RwLock<Option<Arc<CertifiedKey>>>,
}

impl Certificates {
    pub fn show(&self, fresh: Arc<CertifiedKey>) {
        *self.held.write().unwrap_or_else(|e| e.into_inner()) = Some(fresh);
    }

    pub fn ends_at(&self) -> Option<i64> {
        let held = self.held.read().unwrap_or_else(|e| e.into_inner()).clone()?;
        lifetime_of(held.cert.first()?).ok().map(|(_, ends_at)| ends_at)
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.held.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

pub struct CertificateFiles {
    certificate: PathBuf,
    key: PathBuf,
    seen: (Vec<u8>, Vec<u8>),
}

fn read(path: &Path) -> Result<Vec<u8>, ServerError> {
    fs::read(path).map_err(|e| ServerError::File(path.to_path_buf(), e))
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), ServerError> {
    let failed = |e| ServerError::File(path.to_path_buf(), e);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(failed)?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(failed)
}

fn development_files(data_dir: &Path, name: &str) -> Result<(PathBuf, PathBuf), ServerError> {
    let dir = data_dir.join("development-tls");
    let (certificate, key) = (dir.join("certificate.pem"), dir.join("key.pem"));
    if !key.exists() {
        fs::create_dir_all(&dir).map_err(|e| ServerError::File(dir.clone(), e))?;
        let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()];
        if !names.iter().any(|held| held == name) {
            names.push(name.to_string());
        }
        let made = self_signed(names)?;
        fs::write(&certificate, made.certificate_pem)
            .map_err(|e| ServerError::File(certificate.clone(), e))?;
        write_private(&key, made.key_pem.as_bytes())?;
    }
    Ok((certificate, key))
}

impl CertificateFiles {
    pub fn open(
        tls: Option<&Tls>,
        data_dir: &Path,
        name: &str,
    ) -> Result<(Self, Arc<Certificates>), ServerError> {
        let (certificate, key) = match tls {
            Some(Tls::Files { certificate, key }) => (certificate.clone(), key.clone()),
            Some(Tls::Development) => development_files(data_dir, name)?,
            Some(Tls::Acme(_)) => {
                return Err(ServerError::Config(
                    "only the main server can get its own certificates; give certificate files here"
                        .to_string(),
                ));
            }
            None => {
                return Err(ServerError::Config(
                    "choose where TLS certificates come from in the [tls] section, \
                     or start with --development"
                        .to_string(),
                ));
            }
        };
        let seen = (read(&certificate)?, read(&key)?);
        let certificates = Arc::new(Certificates::default());
        certificates.show(certified_key(&seen.0, &seen.1)?);
        let files = Self {
            certificate,
            key,
            seen,
        };
        Ok((files, certificates))
    }

    fn reload(&mut self, certificates: &Certificates) -> Result<bool, ServerError> {
        let now = (read(&self.certificate)?, read(&self.key)?);
        if now == self.seen {
            return Ok(false);
        }
        certificates.show(certified_key(&now.0, &now.1)?);
        self.seen = now;
        Ok(true)
    }

    pub async fn keep_fresh(mut self, certificates: Arc<Certificates>) {
        loop {
            tokio::time::sleep(LOOK_AGAIN_EVERY).await;
            match self.reload(&certificates) {
                Ok(true) => tracing::info!("the new TLS certificate is in use"),
                Ok(false) => {}
                Err(error) => tracing::warn!(%error, "kept the old TLS certificate"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_certificate_is_picked_up_and_a_broken_one_is_not() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let (certificate, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let put = |made: &oaktree_crypto::SelfSigned| {
            fs::write(&certificate, &made.certificate_pem)?;
            fs::write(&key, &made.key_pem)
        };
        put(&self_signed(vec!["one.test".to_string()])?)?;
        let tls = Tls::Files {
            certificate: certificate.clone(),
            key: key.clone(),
        };
        let (mut files, certificates) = CertificateFiles::open(Some(&tls), dir.path(), "one.test")?;
        let shown = |held: &Certificates| {
            held.held.read().ok().and_then(|key| Some(key.as_ref()?.cert.clone()))
        };
        let first = shown(&certificates);
        assert!(!files.reload(&certificates)?);
        put(&self_signed(vec!["two.test".to_string()])?)?;
        assert!(files.reload(&certificates)?);
        let second = shown(&certificates);
        assert_ne!(first, second);
        fs::write(&key, "nonsense")?;
        assert!(files.reload(&certificates).is_err());
        assert_eq!(shown(&certificates), second);
        Ok(())
    }
}
