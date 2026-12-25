#![allow(dead_code)]

use oaktree_auth::{Caller, KeyProof};
use oaktree_core::{Changeset, FileMode, FileMutation, RepoPath};
use oaktree_cluster::{Cluster, ClusterConfig, ClusterStore};
use oaktree_crypto::{HybridKeypair, LinkKey, ObjectId, RootKey, hash_domain};
use oaktree_derive::DerivationEngine;
use oaktree_platform::accounts::{SignIn, open_account};
use oaktree_platform::egress::{Egress, NoEgress};
use oaktree_platform::operation::{Options, Requester};
use oaktree_platform::{ErrorKind, PlatformError, PlatformService, Settings, registry};
use counted::{Counted, Reads, Writes};
use oaktree_storage::{
    MetaStore, MvccCatalog, ObjectKind, RawCasWireFrame, RedbStore, SegmentCas, SegmentCasConfig,
};
use serde_json::{Map, Value};
use smallvec::SmallVec;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use tokio::runtime::Runtime;

const FIRST_MOMENT: i64 = 1_800_000_000_000_000_000;

pub mod counted;
pub mod office;
pub mod runner;

pub type Any<T> = Result<T, Box<dyn std::error::Error>>;
pub type TestResult = Result<(), Box<dyn std::error::Error>>;

type Signed = (ObjectId, Vec<(ObjectKind, Vec<u8>)>);

pub struct World {
    pub service: Arc<PlatformService>,
    clock: AtomicI64,
    pub reads: Reads,
    pub writes: Writes,
    root: Arc<RootKey>,
    _sharded: Option<Sharded>,
    _dir: tempfile::TempDir,
}

pub struct Person {
    pub name: String,
    pub key: HybridKeypair,
    pub caller: Caller,
    pub token: String,
}

type Sharded = (Runtime, Arc<Cluster>);

fn sharded(dir: &std::path::Path) -> Any<Sharded> {
    let runtime = Runtime::new()?;
    let listen = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let config = ClusterConfig {
        dir: dir.join("cluster"),
        listen,
        address: listen.to_string(),
        join: Vec::new(),
        shards: 5,
        copies: 1,
    };
    let key = LinkKey::derive(&RootKey::generate()?);
    let cluster = runtime.block_on(Cluster::start(config, key))?;
    Ok((runtime, cluster))
}

impl World {
    pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Self::with(Settings::default())
    }

    pub fn with(settings: Settings) -> Any<Self> {
        Self::with_egress(settings, Arc::new(NoEgress))
    }

    pub fn with_egress(settings: Settings, egress: Arc<dyn Egress>) -> Any<Self> {
        let dir = tempfile::tempdir()?;
        let cas = Arc::new(SegmentCas::open(
            dir.path().join("cas"),
            SegmentCasConfig::default(),
        )?);
        let sharded = std::env::var_os("OAK_TEST_SHARDED").map(|_| sharded(dir.path())).transpose()?;
        let store: Arc<dyn MetaStore> = match &sharded {
            Some((_, cluster)) => Arc::new(ClusterStore(Arc::clone(cluster))),
            None => Arc::new(RedbStore::open(dir.path().join("catalog.redb"))?),
        };
        let (reads, writes) = (Reads::default(), Writes::default());
        let counted = Counted {
            store,
            reads: reads.clone(),
            writes: writes.clone(),
        };
        let catalog = Arc::new(MvccCatalog::with_store(Arc::new(counted)));
        let engine = Arc::new(DerivationEngine::new(cas, catalog));
        let root = Arc::new(RootKey::generate()?);
        let service = PlatformService::new(engine, Arc::clone(&root), settings, FIRST_MOMENT)?;
        Ok(Self {
            service: Arc::new(service.with_egress(egress)),
            clock: AtomicI64::new(FIRST_MOMENT),
            reads,
            writes,
            root,
            _sharded: sharded,
            _dir: dir,
        })
    }

    pub fn restart(&mut self) -> TestResult {
        let (engine, settings) = (self.service.engine(), self.service.settings().clone());
        let (cas, catalog) = (Arc::clone(engine.cas()), Arc::clone(engine.catalog()));
        let engine = Arc::new(DerivationEngine::new(cas, catalog));
        let service = PlatformService::new(engine, Arc::clone(&self.root), settings, self.now())?;
        self.service = Arc::new(service);
        Ok(())
    }


    pub fn now(&self) -> i64 {
        self.clock.fetch_add(1_000_000_000, Ordering::Relaxed)
    }

    pub fn advance(&self, seconds: i64) {
        self.clock.fetch_add(seconds * 1_000_000_000, Ordering::Relaxed);
    }

    pub fn person(&self, name: &str) -> Result<Person, Box<dyn std::error::Error>> {
        self.open(name, false)
    }

    pub fn admin(&self, name: &str) -> Result<Person, Box<dyn std::error::Error>> {
        self.open(name, true)
    }

    fn open(&self, name: &str, admin: bool) -> Result<Person, Box<dyn std::error::Error>> {
        let key = HybridKeypair::generate()?;
        let now = self.now();
        self.service.catalog().transact(|tx| {
            open_account(tx, name, name.to_string(), key.public_key(), admin, now)
        })?;
        self.sign_in(name, key)
    }

    pub fn sign_in(
        &self,
        name: &str,
        key: HybridKeypair,
    ) -> Result<Person, Box<dyn std::error::Error>> {
        let now = self.now();
        let proof = KeyProof::sign_in(name, &key, now)?;
        let input: SignIn = serde_json::from_value(serde_json::json!({ "proof": proof }))?;
        let (issued, _) = self.service.invoke_public("test", &input, false, now)?;
        Ok(Person {
            name: name.to_string(),
            caller: self.caller(&issued.token)?,
            token: issued.token,
            key,
        })
    }

    pub fn renew(&self, who: &mut Person) -> TestResult {
        let now = self.now();
        let proof = KeyProof::sign_in(&who.name, &who.key, now)?;
        let input: SignIn = serde_json::from_value(serde_json::json!({ "proof": proof }))?;
        let (issued, _) = self.service.invoke_public("test", &input, false, now)?;
        who.caller = self.caller(&issued.token)?;
        who.token = issued.token;
        Ok(())
    }

    pub fn caller(&self, token: &str) -> Result<Caller, PlatformError> {
        let token = self.service.auth().verify_token(token, self.now())?;
        Ok(Caller {
            token,
            peer: "test".to_string(),
        })
    }

    pub fn call(&self, who: &Person, name: &str, input: Value) -> Result<Value, PlatformError> {
        self.call_as(&who.caller, name, input)
    }

    pub fn call_as(
        &self,
        caller: &Caller,
        name: &str,
        input: Value,
    ) -> Result<Value, PlatformError> {
        self.call_with(caller, name, input, &Options::default())
    }

    pub fn call_with(
        &self,
        caller: &Caller,
        name: &str,
        input: Value,
        options: &Options,
    ) -> Result<Value, PlatformError> {
        let entry = registry::find(name)
            .ok_or_else(|| PlatformError::NotFound(format!("operation {name}")))?;
        let Value::Object(input) = input else {
            return Err(PlatformError::Validation("input must be an object".to_string()));
        };
        let who = Requester::SignedIn(caller);
        Ok(entry
            .invoke(&self.service, who, input, options, self.now())?
            .value)
    }

    pub fn call_public(&self, name: &str, input: Map<String, Value>) -> Result<Value, PlatformError> {
        let entry = registry::find(name)
            .ok_or_else(|| PlatformError::NotFound(format!("operation {name}")))?;
        let who = Requester::Anyone("test");
        Ok(entry
            .invoke(&self.service, who, input, &Options::default(), self.now())?
            .value)
    }

    pub fn upload(
        &self,
        who: &Person,
        org: &str,
        repo: &str,
        objects: Vec<(ObjectKind, Vec<u8>)>,
    ) -> Result<(), PlatformError> {
        self.upload_as(&who.caller, org, repo, objects)
    }

    pub fn upload_as(
        &self,
        caller: &Caller,
        org: &str,
        repo: &str,
        objects: Vec<(ObjectKind, Vec<u8>)>,
    ) -> Result<(), PlatformError> {
        let frames: Vec<RawCasWireFrame> = objects
            .into_iter()
            .map(|(kind, payload)| RawCasWireFrame {
                id: hash_domain(kind.hash_domain(), &payload),
                kind,
                raw_len: payload.len() as u32,
                compressed: false,
                payload,
            })
            .collect();
        let now = self.now();
        let mut tx = self.service.catalog().begin()?;
        let name = oaktree_auth::RepoName { org, repo };
        let permit = self
            .service
            .auth()
            .authorize::<oaktree_auth::Upload, _>(&mut tx, caller, name, now)?;
        self.service.store_upload(&permit, &frames, now)?;
        Ok(())
    }

    pub fn change(
        &self,
        who: &Person,
        org: &str,
        repo: &str,
        parents: impl IntoIterator<Item = ObjectId>,
        files: &[(&str, Option<&str>)],
    ) -> Result<ObjectId, PlatformError> {
        let message = format!("change by {}", who.name);
        self.change_saying(who, org, repo, parents, files, &message)
    }

    pub fn upload_blob(
        &self,
        caller: &Caller,
        org: &str,
        repo: &str,
        content: &[u8],
    ) -> Result<ObjectId, PlatformError> {
        let (id, parts) = self.service.cas().encode_blob(content);
        self.upload_as(caller, org, repo, parts)?;
        Ok(id)
    }

    pub fn change_saying(
        &self,
        who: &Person,
        org: &str,
        repo: &str,
        parents: impl IntoIterator<Item = ObjectId>,
        files: &[(&str, Option<&str>)],
        message: &str,
    ) -> Result<ObjectId, PlatformError> {
        let parents: SmallVec<_> = parents.into_iter().collect();
        let depth = self.service.engine().depth_above(&parents)?;
        let (id, objects) = self.signed(who, self.now(), parents, depth, files, message)?;
        self.upload(who, org, repo, objects)?;
        Ok(id)
    }

    pub fn chain(
        &self,
        who: &Person,
        [org, repo, path]: [&str; 3],
        parent: ObjectId,
        count: usize,
    ) -> Result<Vec<ObjectId>, PlatformError> {
        let mut last = parent;
        let depth = self.service.engine().depth_above(&[parent])?;
        let now = self.now();
        let (mut ids, mut all) = (Vec::new(), Vec::new());
        for index in 0..count {
            let text = format!("{index}\n");
            let above = depth + index as u64;
            let parents = [last].into_iter().collect();
            let (id, objects) = self.signed(who, now, parents, above, &[(path, Some(&text))], "more")?;
            all.extend(objects);
            ids.push(id);
            last = id;
        }
        self.upload(who, org, repo, all)?;
        Ok(ids)
    }

    fn signed(
        &self,
        who: &Person,
        timestamp_ns: i64,
        parents: SmallVec<[ObjectId; 2]>,
        depth: u64,
        files: &[(&str, Option<&str>)],
        message: &str,
    ) -> Result<Signed, PlatformError> {
        let mut objects = Vec::new();
        let mut mutations = BTreeMap::new();
        for (path, content) in files {
            let mutation = match content {
                Some(content) => {
                    let (blob_id, parts) = self.service.cas().encode_blob(content.as_bytes());
                    objects.extend(parts);
                    FileMutation::Upsert {
                        blob_id,
                        mode: FileMode::Regular,
                        size: content.len() as u64,
                    }
                }
                None => FileMutation::Delete,
            };
            mutations.insert(RepoPath::new(path)?, mutation);
        }
        let mut change = Changeset {
            depth,
            parents,
            author: who.name.clone(),
            author_key_id: who.key.public_key().key_id,
            timestamp_ns,
            message: message.to_string(),
            metadata: BTreeMap::new(),
            mutations,
            signature: None,
        };
        change.sign(&who.key);
        let id = change.changeset_id();
        objects.push((ObjectKind::Changeset, change.encode_canonical()));
        Ok((id, objects))
    }
}

pub fn kind_of<T: std::fmt::Debug>(result: Result<T, PlatformError>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

