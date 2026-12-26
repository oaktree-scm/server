use oaktree_client::{Client, ClientError, Identity, Transport, now_ns};
use oaktree_core::{
    Changeset, ChunkerParams, FileMode, FileMutation, ObjectKind, RawCasWireFrame, RepoPath,
};
use oaktree_crypto::{HybridKeypair, ObjectId, TrustedRoots};
use oaktree_server::config::{Config, Tls};
use oaktree_server::Node;
use oaktree_storage::encode_blob;
use serde_json::{Value, json};
use smallvec::SmallVec;
use std::collections::{BTreeMap, HashMap};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixAddress, UnixListener};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

pub mod bucket;
pub mod disk;
pub mod processes;
pub mod provider;
pub mod safekeeping;
pub mod together;
pub mod scrape;
pub mod workload;

pub type Any<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub struct Server {
    pub node: Node,
    pub url: String,
    pub roots: TrustedRoots,
    dir: tempfile::TempDir,
}

pub struct Person {
    pub name: String,
    pub key: Arc<HybridKeypair>,
    pub client: Client,
}

pub struct Made {
    pub id: ObjectId,
    pub frames: Vec<RawCasWireFrame>,
}

const PORTS: std::ops::Range<u16> = 12_000..32_000;

static RESERVED: Mutex<Vec<UnixListener>> = Mutex::new(Vec::new());

fn reserve(port: u16) -> bool {
    let name = UnixAddress::from_abstract_name(format!("oak-test-port-{port}"));
    let Ok(held) = name.and_then(|name| UnixListener::bind_addr(&name)) else {
        return false;
    };
    RESERVED.lock().unwrap_or_else(|e| e.into_inner()).push(held);
    true
}

pub fn free_address() -> Any<SocketAddr> {
    for _ in 0..1000 {
        let mut raw = [0; 2];
        oaktree_crypto::fill_random(&mut raw)?;
        let port = PORTS.start + u16::from_le_bytes(raw) % (PORTS.end - PORTS.start);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let is_free = TcpListener::bind(address).is_ok() && UdpSocket::bind(address).is_ok();
        if is_free && reserve(port) {
            return Ok(address);
        }
    }
    Err("there is no free port".into())
}

#[derive(Default)]
pub struct Bench {
    depths: Mutex<HashMap<ObjectId, u64>>,
}

impl Bench {
    fn depths(&self) -> MutexGuard<'_, HashMap<ObjectId, u64>> {
        self.depths.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn know(&self, change: ObjectId, depth: u64) {
        self.depths().insert(change, depth);
    }

    pub fn change(
        &self,
        author: &str,
        key: &HybridKeypair,
        parent: Option<ObjectId>,
        files: &[(&str, Option<&[u8]>)],
        message: &str,
    ) -> Any<Made> {
        let files: Vec<_> =
            files.iter().map(|(path, content)| (*path, *content, FileMode::Regular)).collect();
        self.change_of(author, key, parent, &files, message)
    }

    pub fn change_of(
        &self,
        author: &str,
        key: &HybridKeypair,
        parent: Option<ObjectId>,
        files: &[(&str, Option<&[u8]>, FileMode)],
        message: &str,
    ) -> Any<Made> {
        let mut frames = Vec::new();
        let mut mutations = BTreeMap::new();
        for (path, content, mode) in files {
            let mutation = match content {
                Some(content) => {
                    let (blob_id, parts) = encode_blob(ChunkerParams::default(), content);
                    frames.extend(parts.into_iter().map(|(kind, raw)| RawCasWireFrame::plain(kind, raw)));
                    FileMutation::Upsert {
                        blob_id,
                        mode: *mode,
                        size: content.len() as u64,
                    }
                }
                None => FileMutation::Delete,
            };
            mutations.insert(RepoPath::new(path)?, mutation);
        }
        let mut change = Changeset {
            depth: match parent {
                Some(id) => self.depths().get(&id).ok_or("an unknown parent")? + 1,
                None => 0,
            },
            parents: parent.into_iter().collect::<SmallVec<_>>(),
            author: author.to_string(),
            author_key_id: key.public_key().key_id,
            timestamp_ns: now_ns(),
            message: message.to_string(),
            metadata: BTreeMap::new(),
            mutations,
            signature: None,
        };
        change.sign(key);
        self.depths().insert(change.changeset_id(), change.depth);
        frames.push(RawCasWireFrame::plain(ObjectKind::Changeset, change.encode_canonical()));
        Ok(Made {
            id: change.changeset_id(),
            frames,
        })
    }
}

impl Server {
    pub async fn start() -> Any<Self> {
        Self::start_with(|_| {}).await
    }

    pub async fn start_with(adjust: impl FnOnce(&mut Config)) -> Any<Self> {
        Self::open(tempfile::tempdir()?, adjust).await
    }

    async fn open(dir: tempfile::TempDir, adjust: impl FnOnce(&mut Config)) -> Any<Self> {
        let address = free_address()?;
        let mut config = Config {
            data_dir: dir.path().join("server"),
            listen: vec![address],
            public_url: Some(format!("https://localhost:{}", address.port())),
            tls: Some(Tls::Development),
            open_sign_up: true,
            ..Config::default()
        };
        config.limits.drain_seconds = 3;
        adjust(&mut config);
        Self::open_in(dir, config).await
    }

    pub async fn open_in(dir: tempfile::TempDir, config: Config) -> Any<Self> {
        let port = config.listen.first().ok_or("no address")?.port();
        let certificate = config.data_dir.join("development-tls/certificate.pem");
        let node = Node::start(config).await?;
        Ok(Self {
            url: format!("https://127.0.0.1:{}", port),
            roots: TrustedRoots::from_pem(&std::fs::read(certificate)?)?,
            node,
            dir,
        })
    }

    pub async fn restart(self) -> Any<Self> {
        let (dir, config) = self.stop().await;
        Self::open_in(dir, config).await
    }

    pub async fn stop(self) -> (tempfile::TempDir, Config) {
        let Self { node, dir, .. } = self;
        let config = node.app.config.clone();
        node.stop().await;
        (dir, config)
    }

    pub fn data_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("server")
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn visitor(&self, transport: Transport) -> Result<Client, ClientError> {
        Client::new(&self.url, &self.roots, transport, Identity::Nobody)
    }

    pub fn client(&self, name: &str, key: &Arc<HybridKeypair>, transport: Transport) -> Result<Client, ClientError> {
        let identity = Identity::Account {
            name: name.to_string(),
            key: Arc::clone(key),
        };
        Client::new(&self.url, &self.roots, transport, identity)
    }

    pub async fn person(&self, name: &str) -> Any<Person> {
        self.person_with(name, None).await
    }

    pub async fn operator(&self, name: &str) -> Any<Person> {
        let code = std::fs::read_to_string(self.data_dir().join("operator.code"))?;
        self.person_with(name, Some(code.trim())).await
    }

    async fn person_with(&self, name: &str, code: Option<&str>) -> Any<Person> {
        let key = Arc::new(HybridKeypair::generate()?);
        let input = json!({ "account": name, "public_key": key.public_key(), "code": code });
        self.visitor(Transport::Http2)?.ask::<Value>("account.register", input).await?;
        Ok(Person {
            name: name.to_string(),
            client: self.client(name, &key, Transport::Http2)?,
            key,
        })
    }
}

impl Person {
    pub async fn ask(&self, name: &str, input: Value) -> Result<Value, ClientError> {
        self.client.ask(name, input).await
    }

    pub async fn land(&self, org: &str, repo: &str, made: Made) -> Result<ObjectId, ClientError> {
        self.land_all(org, repo, vec![made]).await
    }

    pub async fn land_all(
        &self,
        org: &str,
        repo: &str,
        all: Vec<Made>,
    ) -> Result<ObjectId, ClientError> {
        let ids: Vec<ObjectId> = all.iter().map(|made| made.id).collect();
        let frames = all.into_iter().flat_map(|made| made.frames);
        self.client.upload_objects(org, repo, frames.map(Ok)).await?;
        let input = json!({ "org": org, "repo": repo, "branch": "main", "changes": ids });
        let landed: Value = self.ask("change.land", input).await?;
        let id = match landed["changes"].as_array().and_then(|changes| changes.last()) {
            Some(already) => &already["landed_id"],
            None => &landed["receipt"]["landed_changeset_id"],
        };
        Ok(serde_json::from_value(id.clone())?)
    }
}
