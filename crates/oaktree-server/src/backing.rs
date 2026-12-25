use crate::bucket::Bucket;
use crate::config::{Clustered, Config};
use crate::egress::Outside;
use crate::{ServerError, now_ns};
use oaktree_cluster::{Cluster, ClusterConfig, ClusterStore, Operator, PeerBlobs};
use oaktree_crypto::{LinkKey, RootKey, TrustedRoots};
use oaktree_derive::DerivationEngine;
use oaktree_platform::PlatformService;
use oaktree_storage::{
    Copies, MvccCatalog, RedbStore, SegmentCas, SegmentCasConfig, make_dir, sync_dir, write_private_file,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::runtime::Handle;

const CATALOG: &str = "catalog.redb";
const BEFORE_CLUSTER: &str = "catalog.before-cluster.redb";
const CLUSTER: &str = "cluster";
const UNFINISHED: &str = "cluster.unfinished";
const STORAGE: &str = "sys.storage";
const CONTENTS: &str = "contents";
const ON_DISK: &str = "disk";
const SENT_AT_ONCE: usize = 256;
const ROOM_FOR_OBJECTS: u64 = 8 << 20;
const KEPT_FOR_RECORDS: u64 = 512 << 20;

pub struct Backing {
    pub service: Arc<PlatformService>,
    pub cluster: Option<Arc<Cluster>>,
    pub bucket: Option<Arc<Bucket>>,
}

fn file<T>(path: &Path, result: std::io::Result<T>) -> Result<T, ServerError> {
    result.map_err(|e| ServerError::File(path.to_path_buf(), e))
}

fn told(text: impl Into<String>) -> ServerError {
    ServerError::Config(text.into())
}

async fn apart<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ServerError> + Send + 'static,
) -> Result<T, ServerError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| told(format!("opening the store crashed: {e}")))?
}

fn root_key_path(config: &Config) -> PathBuf {
    config.root_key_file.clone().unwrap_or_else(|| config.data_dir.join("root.key"))
}

pub fn read_root_key(path: &Path) -> Result<RootKey, ServerError> {
    Ok(RootKey::from_hex(&file(path, fs::read_to_string(path))?)?)
}

fn known_root_key(config: &Config) -> Result<Option<RootKey>, ServerError> {
    let path = root_key_path(config);
    path.exists().then(|| read_root_key(&path)).transpose()
}

pub fn root_key(config: &Config, is_new: bool) -> Result<RootKey, ServerError> {
    let path = root_key_path(config);
    match known_root_key(config)? {
        Some(key) => Ok(key),
        None if is_new => {
            let key = RootKey::generate()?;
            if let Some(dir) = path.parent() {
                file(dir, make_dir(dir))?;
            }
            write_private_file(&path, key.to_hex().as_bytes())?;
            Ok(key)
        }
        None => Err(told(format!(
            "{} is missing. Without it nothing sealed in this installation can be opened. Put \
             back the copy you kept, or copy it from another node of the cluster",
            path.display()
        ))),
    }
}

pub fn open_objects(config: &Config) -> Result<SegmentCas, ServerError> {
    file(&config.data_dir, make_dir(&config.data_dir))?;
    let sizes = SegmentCasConfig {
        room_bytes: ROOM_FOR_OBJECTS,
        min_free_bytes: KEPT_FOR_RECORDS,
        ..SegmentCasConfig::default()
    };
    Ok(SegmentCas::open(config.data_dir.join("objects"), sizes)?)
}

fn cluster_config(settings: &Clustered, dir: PathBuf) -> Result<ClusterConfig, ServerError> {
    Ok(ClusterConfig {
        dir,
        listen: settings.listen,
        address: settings.address()?,
        join: settings.join.clone(),
        shards: settings.shards,
        copies: settings.copies,
    })
}

fn contents_place(config: &Config) -> String {
    match &config.objects {
        Some(objects) => format!("bucket {}/{}", objects.bucket, objects.prefix),
        None => ON_DISK.to_string(),
    }
}

fn check_contents_place(
    catalog: &MvccCatalog,
    cas: &SegmentCas,
    wanted: &str,
) -> Result<(), ServerError> {
    let (held, _) = catalog.transact(|tx| -> Result<_, oaktree_storage::StorageError> {
        if let Some(held) = tx.get::<String>(STORAGE, CONTENTS)? {
            return Ok(held);
        }
        let held = if cas.object_count() > 0 { ON_DISK } else { wanted };
        tx.put(STORAGE, CONTENTS, &held)?;
        Ok(held.to_string())
    })?;
    if held == wanted {
        return Ok(());
    }
    Err(told(format!(
        "this installation keeps its contents in: {held}. The settings say: {wanted}. \
         'oak-server move-to-bucket' moves them from disk to a bucket"
    )))
}

async fn open_cluster(
    config: &Config,
    settings: &Clustered,
    key: LinkKey,
) -> Result<Arc<Cluster>, ServerError> {
    let dir = config.data_dir.join(CLUSTER);
    if !Cluster::is_founded(&dir) {
        if settings.join.is_empty() {
            return Err(told(
                "there is no cluster here yet. Start one with 'oak-server cluster init', or set \
                 cluster.join to the address of a running node",
            ));
        }
        if config.data_dir.join(CATALOG).exists() {
            return Err(told(
                "this server already has its own repositories, so it can't join a cluster. Use an \
                 empty data_dir",
            ));
        }
    }
    Ok(Cluster::start(cluster_config(settings, dir)?, key).await?)
}

impl Backing {
    pub async fn open(config: &Config) -> Result<Self, ServerError> {
        let settings = config.settings()?;
        let own = config.clone();
        let cas = Arc::new(apart(move || open_objects(&own)).await?);
        let catalog_path = config.data_dir.join(CATALOG);
        let is_founded = Cluster::is_founded(&config.data_dir.join(CLUSTER));
        if config.cluster.is_none() && is_founded {
            return Err(told("this server belongs to a cluster, but [cluster] is not set"));
        }
        let is_new = config.cluster.is_none() && !catalog_path.exists();
        let root = root_key(config, is_new)?;
        let cluster = match &config.cluster {
            Some(own) => Some(open_cluster(config, own, LinkKey::derive(&root)).await?),
            None => None,
        };
        let bucket = match &config.objects {
            Some(own) => Some(Bucket::open(own).await?),
            None => None,
        };
        match (&bucket, &cluster) {
            (Some(bucket), cluster) => {
                if let Some(cluster) = cluster {
                    cluster.leave_objects_to_a_bucket();
                }
                cas.copy_to(Arc::clone(bucket) as Arc<dyn Copies>);
                cas.upstream().install(Arc::clone(bucket) as _);
            }
            (None, Some(cluster)) => drop(PeerBlobs::install(cluster, &cas)),
            (None, None) => {}
        }
        let (held, place) = (cluster.clone(), contents_place(config));
        let outside = Outside::new(settings.egress, &TrustedRoots::System, Handle::current())?;
        let service = apart(move || {
            let catalog = match held {
                Some(cluster) => MvccCatalog::with_store(Arc::new(ClusterStore(cluster))),
                None => MvccCatalog::open(catalog_path)?,
            };
            check_contents_place(&catalog, &cas, &place)?;
            let engine = Arc::new(DerivationEngine::new(cas, Arc::new(catalog)));
            let service = PlatformService::new(engine, Arc::new(root), settings, now_ns())?;
            Ok(service.with_egress(Arc::new(outside)))
        })
        .await?;
        Ok(Self {
            service: Arc::new(service),
            cluster,
            bucket,
        })
    }
}

fn clustered(config: &Config) -> Result<&Clustered, ServerError> {
    config.cluster.as_ref().ok_or_else(|| told("add a [cluster] section to the settings first"))
}

pub async fn found_cluster(config: &Config) -> Result<usize, ServerError> {
    let settings = clustered(config)?;
    let (dir, unfinished) = (config.data_dir.join(CLUSTER), config.data_dir.join(UNFINISHED));
    if Cluster::is_founded(&dir) {
        return Err(told("this server already belongs to a cluster"));
    }
    file(&config.data_dir, make_dir(&config.data_dir))?;
    if unfinished.exists() {
        file(&unfinished, fs::remove_dir_all(&unfinished))?;
    }
    let catalog = config.data_dir.join(CATALOG);
    let has_catalog = catalog.exists();
    let key = LinkKey::derive(&root_key(config, !has_catalog)?);
    let old = match has_catalog {
        true => Some(Arc::new(RedbStore::open(&catalog)?)),
        false => None,
    };
    let founding = ClusterConfig {
        join: Vec::new(),
        ..cluster_config(settings, unfinished.clone())?
    };
    let cluster = Cluster::start(founding, key).await?;
    let loaded = match old {
        Some(old) => cluster.load(old).await,
        None => Ok(0),
    };
    cluster.stop().await;
    let loaded = loaded?;
    file(&unfinished, fs::rename(&unfinished, &dir))?;
    if has_catalog {
        file(&catalog, fs::rename(&catalog, config.data_dir.join(BEFORE_CLUSTER)))?;
    }
    sync_dir(&config.data_dir)?;
    Ok(loaded)
}

pub fn cluster_operator(config: &Config) -> Result<Operator, ServerError> {
    let key = LinkKey::derive(&root_key(config, false)?);
    Ok(Operator::new(clustered(config)?.address()?, key)?)
}

pub async fn move_to_bucket(config: &Config) -> Result<usize, ServerError> {
    let settings =
        config.objects.as_ref().ok_or_else(|| told("add an [objects] section to the settings"))?;
    if config.cluster.is_some() {
        return Err(told("move the contents to a bucket before starting a cluster"));
    }
    let catalog = config.data_dir.join(CATALOG);
    if !catalog.exists() {
        return Err(told(format!("there is nothing to move in {}", config.data_dir.display())));
    }
    let bucket = Bucket::open(settings).await?;
    let (own, place) = (config.clone(), contents_place(config));
    apart(move || {
        let (cas, catalog) = (open_objects(&own)?, MvccCatalog::open(catalog)?);
        let ids = cas.ids();
        for part in ids.chunks(SENT_AT_ONCE) {
            let frames =
                part.iter().map(|id| cas.frame_here(id)).collect::<Result<Vec<_>, _>>()?;
            bucket.keep(&frames)?;
        }
        catalog.transact(|tx| tx.put(STORAGE, CONTENTS, &place))?;
        Ok(ids.len())
    })
    .await
}
