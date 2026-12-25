use crate::config::{Acme, Config};
use crate::egress::Outside;
use crate::tls::Certificates;
use crate::{ServerError, now_ns};
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use oaktree_crypto::{KeyRing, SealedEnvelope, TrustedRoots, certificate_lifetime, certified_key};
use oaktree_platform::egress::{EgressRules, Outbound};
use oaktree_storage::{MvccCatalog, StorageError};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;
use url::Url;
use zeroize::Zeroizing;

const SPACE: &str = "sys.tls";
const ACCOUNT: &str = "account";
const CERTIFICATE: &str = "certificate";
const TURN: &str = "turn";
const LOOK_EVERY: Duration = Duration::from_secs(30);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const PATIENCE: Duration = Duration::from_secs(300);
const TURN_NS: i64 = 900 * 1_000_000_000;
const FIRST_PAUSE_NS: i64 = 60 * 1_000_000_000;
const LONGEST_PAUSE_NS: i64 = 6 * 3600 * 1_000_000_000;

type Failure = Box<dyn Error + Send + Sync>;

#[derive(Serialize, Deserialize)]
struct HeldAccount {
    directory: String,
    credentials: SealedEnvelope,
}

#[derive(Clone, Serialize, Deserialize)]
struct HeldCertificate {
    directory: String,
    names: Vec<String>,
    chain: String,
    key: SealedEnvelope,
    from_ns: i64,
    until_ns: i64,
}

#[derive(Default, Serialize, Deserialize)]
struct Turn {
    not_before_ns: i64,
    failures: u32,
}

#[derive(Serialize, Deserialize)]
struct HeldChallenge {
    #[serde(with = "oaktree_crypto::encoding")]
    digest: Vec<u8>,
}

fn challenge_key(name: &str) -> String {
    format!("challenge/{}", name.to_ascii_lowercase())
}

pub struct Challenges {
    catalog: Arc<MvccCatalog>,
    names: Vec<String>,
}

impl Challenges {
    pub async fn answer(self: Arc<Self>, name: String) -> Option<Arc<ServerConfig>> {
        if !self.names.iter().any(|own| own.eq_ignore_ascii_case(&name)) {
            return None;
        }
        let found = tokio::task::spawn_blocking(move || -> Result<_, ServerError> {
            let (held, _) = self.catalog.transact(|tx| {
                tx.get::<HeldChallenge>(SPACE, &challenge_key(&name))
            })?;
            held.map(|held| Ok(oaktree_crypto::challenge_config(&name, &held.digest)?))
                .transpose()
        });
        match found.await {
            Ok(Ok(config)) => config,
            Ok(Err(error)) => {
                tracing::warn!(%error, "could not answer a certificate challenge");
                None
            }
            Err(_) => None,
        }
    }
}

struct Http(Arc<Outside>);

impl HttpClient for Http {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let outside = Arc::clone(&self.0);
        Box::pin(async move { fetch(&outside, request).await.map_err(instant_acme::Error::Other) })
    }
}

async fn fetch(
    outside: &Outside,
    request: Request<BodyWrapper<Bytes>>,
) -> Result<BytesResponse, Failure> {
    let (head, body) = request.into_parts();
    let answer = outside
        .fetch(Outbound {
            asked_by: "certificates".to_string(),
            url: Url::parse(&head.uri.to_string())?,
            method: head.method.to_string(),
            headers: head
                .headers
                .iter()
                .filter_map(|(name, value)| {
                    Some((name.to_string(), value.to_str().ok()?.to_string()))
                })
                .collect(),
            body: body.collect().await?.to_bytes().to_vec(),
            timeout: CALL_TIMEOUT,
        })
        .await?;
    let mut response = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        response = response.header(name, value);
    }
    Ok(BytesResponse::from(response.body(Full::new(Bytes::from(answer.body)))?))
}

pub struct Keeper {
    settings: Acme,
    names: Vec<String>,
    catalog: Arc<MvccCatalog>,
    keys: Arc<KeyRing>,
    outside: Arc<Outside>,
    shown: Option<i64>,
}

impl Keeper {
    pub fn new(
        settings: &Acme,
        config: &Config,
        catalog: Arc<MvccCatalog>,
        keys: Arc<KeyRing>,
    ) -> Result<Self, ServerError> {
        if !settings.agree_to_terms {
            return Err(ServerError::Config(format!(
                "read the terms of the certificate authority at {} and set agree_to_terms = true \
                 in [tls]",
                settings.directory
            )));
        }
        let mut names = settings.names.clone();
        if names.is_empty() {
            let url = config.checked_public_url()?;
            names.extend(url.host_str().map(str::to_string));
        }
        if let Some(name) = names.iter().find(|name| name.parse::<std::net::IpAddr>().is_ok()) {
            return Err(ServerError::Config(format!(
                "automatic certificates need a name, not the address {name}"
            )));
        }
        let roots = match &settings.trust {
            Some(path) => TrustedRoots::from_pem(
                &std::fs::read(path).map_err(|e| ServerError::File(path.clone(), e))?,
            )?,
            None => TrustedRoots::System,
        };
        let rules = EgressRules {
            allow_private_networks: config.allow_private_networks,
        };
        rules.check_url(&settings.directory)?;
        Ok(Self {
            settings: settings.clone(),
            names,
            catalog,
            keys,
            outside: Arc::new(Outside::new(rules, &roots, Handle::current())?),
            shown: None,
        })
    }

    pub fn challenges(&self) -> Arc<Challenges> {
        Arc::new(Challenges {
            catalog: Arc::clone(&self.catalog),
            names: self.names.clone(),
        })
    }

    fn seal(&self, what: &str, value: &[u8]) -> Result<SealedEnvelope, ServerError> {
        let context = format!("oaktree.tls.v1:{what}");
        Ok(self.keys.current().vault.public_key().seal(context.as_bytes(), value)?)
    }

    fn unseal(&self, what: &str, sealed: &SealedEnvelope) -> Option<Zeroizing<Vec<u8>>> {
        let context = format!("oaktree.tls.v1:{what}");
        let set = self.keys.vault_by_id(&sealed.recipient_key_id)?;
        set.vault.open(context.as_bytes(), sealed).ok().map(Zeroizing::new)
    }

    fn read<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>, ServerError> {
        Ok(self.catalog.transact(|tx| tx.get::<T>(SPACE, key))?.0)
    }

    fn write<T: Serialize>(&self, key: &str, value: Option<&T>) -> Result<(), ServerError> {
        self.catalog.transact(|tx| match value {
            Some(value) => tx.put(SPACE, key, value),
            None => tx.delete(SPACE, key),
        })?;
        Ok(())
    }

    fn show(
        &mut self,
        certificates: &Certificates,
        held: &HeldCertificate,
    ) -> Result<bool, ServerError> {
        if self.shown == Some(held.from_ns) {
            return Ok(true);
        }
        let Some(key) = self.unseal(CERTIFICATE, &held.key) else {
            return Ok(false);
        };
        certificates.show(certified_key(held.chain.as_bytes(), &key)?);
        self.shown = Some(held.from_ns);
        tracing::info!(names = ?held.names, "the TLS certificate is in use");
        Ok(true)
    }

    fn take_turn(&self, now_ns: i64) -> Result<Option<u32>, ServerError> {
        let (taken, _) = self.catalog.transact(|tx| -> Result<_, StorageError> {
            let turn: Turn = tx.get(SPACE, TURN)?.unwrap_or_default();
            let is_believable = turn.not_before_ns <= now_ns.saturating_add(LONGEST_PAUSE_NS);
            if turn.not_before_ns > now_ns && is_believable {
                return Ok(None);
            }
            let failures = turn.failures.saturating_add(1);
            let next = Turn {
                not_before_ns: now_ns + TURN_NS,
                failures,
            };
            tx.put(SPACE, TURN, &next)?;
            Ok(Some(failures))
        })?;
        Ok(taken)
    }

    async fn look(&mut self, certificates: &Certificates) -> Result<(), ServerError> {
        let now = now_ns();
        let held: Option<HeldCertificate> = self.read(CERTIFICATE)?;
        let held = held.filter(|held| {
            held.directory == self.settings.directory
                && held.names == self.names
                && held.until_ns > now
        });
        if let Some(held) = held
            && self.show(certificates, &held)?
            && now < held.until_ns - (held.until_ns - held.from_ns) / 3
        {
            return Ok(());
        }
        let Some(attempt) = self.take_turn(now)? else {
            return Ok(());
        };
        match self.order().await {
            Ok(fresh) => {
                self.write(CERTIFICATE, Some(&fresh))?;
                self.write::<Turn>(TURN, None)?;
                self.show(certificates, &fresh)?;
            }
            Err(error) => {
                let pause = FIRST_PAUSE_NS
                    .saturating_mul(1 << (attempt - 1).min(16))
                    .min(LONGEST_PAUSE_NS);
                let minutes = pause / FIRST_PAUSE_NS;
                tracing::error!(error, minutes, "no new certificate; trying again later");
                self.write(
                    TURN,
                    Some(&Turn {
                        not_before_ns: now_ns() + pause,
                        failures: attempt,
                    }),
                )?;
            }
        }
        Ok(())
    }

    async fn account(&self) -> Result<Account, Failure> {
        let builder = || Account::builder_with_http(Box::new(Http(Arc::clone(&self.outside))));
        let held: Option<HeldAccount> = self.read(ACCOUNT)?;
        let opened = held
            .filter(|held| held.directory == self.settings.directory)
            .and_then(|held| self.unseal(ACCOUNT, &held.credentials));
        if let Some(opened) = opened {
            let credentials: AccountCredentials = serde_json::from_slice(&opened)?;
            return Ok(builder().from_credentials(credentials).await?);
        }
        let contact: Vec<&str> = self.settings.contact.iter().map(String::as_str).collect();
        let wanted = NewAccount {
            contact: &contact,
            terms_of_service_agreed: self.settings.agree_to_terms,
            only_return_existing: false,
        };
        let directory = self.settings.directory.clone();
        let (account, credentials) = builder().create(&wanted, directory.clone(), None).await?;
        let raw = Zeroizing::new(serde_json::to_vec(&credentials)?);
        let held = HeldAccount {
            directory,
            credentials: self.seal(ACCOUNT, &raw)?,
        };
        self.write(ACCOUNT, Some(&held))?;
        Ok(account)
    }

    async fn order(&self) -> Result<HeldCertificate, String> {
        let outcome = self.order_with_challenges().await;
        for name in &self.names {
            if let Err(error) = self.write::<HeldChallenge>(&challenge_key(name), None) {
                tracing::warn!(%error, "could not remove a finished certificate challenge");
            }
        }
        outcome.map_err(|e| e.to_string())
    }

    async fn order_with_challenges(&self) -> Result<HeldCertificate, Failure> {
        let account = self.account().await?;
        let identifiers: Vec<Identifier> =
            self.names.iter().cloned().map(Identifier::Dns).collect();
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        let mut waiting = order.authorizations();
        while let Some(authorization) = waiting.next().await {
            let mut authorization = authorization?;
            if authorization.status == AuthorizationStatus::Valid {
                continue;
            }
            let mut challenge = authorization
                .challenge(ChallengeType::TlsAlpn01)
                .ok_or("the certificate authority does not offer the tls-alpn-01 challenge")?;
            let name = challenge.identifier().to_string();
            let digest = challenge.key_authorization().digest().as_ref().to_vec();
            self.write(&challenge_key(&name), Some(&HeldChallenge { digest }))?;
            challenge.set_ready().await?;
        }
        let policy = RetryPolicy::new().timeout(PATIENCE);
        if order.poll_ready(&policy).await? != OrderStatus::Ready {
            return Err(format!(
                "the certificate authority could not reach this server as {} on port 443",
                self.names.join(", ")
            )
            .into());
        }
        let key = Zeroizing::new(order.finalize().await?);
        let chain = order.poll_certificate(&policy).await?;
        certified_key(chain.as_bytes(), key.as_bytes())?;
        let (from_ns, until_ns) = certificate_lifetime(chain.as_bytes())?;
        Ok(HeldCertificate {
            directory: self.settings.directory.clone(),
            names: self.names.clone(),
            chain,
            key: self.seal(CERTIFICATE, key.as_bytes())?,
            from_ns,
            until_ns,
        })
    }

    pub async fn keep_fresh(mut self, certificates: Arc<Certificates>) {
        loop {
            if let Err(error) = self.look(&certificates).await {
                tracing::error!(%error, "could not look after the TLS certificate");
            }
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }
}
