use crate::{ServerError, now_ns};
use crate::config::Bucketed;
use futures_util::{StreamExt, TryStreamExt, stream};
use oaktree_cluster::{Found, Lately, pass_along};
use oaktree_core::RawCasWireFrame;
use oaktree_crypto::ObjectId;
use oaktree_protocol::{PackReader, begin_pack, end_pack, write_frame};
use oaktree_storage::{Copies, ObjectSource, Past, StorageError};
use object_store::aws::AmazonS3Builder;
use object_store::path::Path;
use object_store::{
    BackoffConfig, Certificate, ClientOptions, ObjectMeta, ObjectStore, ObjectStoreExt, RetryConfig,
};
use std::collections::HashSet;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::Handle;

const AT_ONCE: usize = 64;
const CONSIDERED_AT_ONCE: usize = 4 << 20;
const FORMAT: &[u8] = b"{\"format\":\"oak objects\",\"version\":1}\n";
const YOUNG: Duration = Duration::from_secs(24 * 3600);
const KEEP_TRASH: Duration = Duration::from_secs(7 * 24 * 3600);

pub struct Bucket {
    store: Arc<dyn ObjectStore>,
    prefix: Path,
    lately: Mutex<Lately>,
    runtime: Handle,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tidied {
    pub trashed: usize,
    pub restored: usize,
    pub purged: usize,
}

fn failed(error: impl std::fmt::Display) -> StorageError {
    StorageError::StoreUnavailable(format!("the bucket did not answer as expected: {error}"))
}

fn is_missing(error: &object_store::Error) -> bool {
    matches!(error, object_store::Error::NotFound { .. })
}

fn pack(frame: &RawCasWireFrame) -> Result<Vec<u8>, StorageError> {
    let mut out = begin_pack();
    write_frame(&mut out, frame).map_err(failed)?;
    end_pack(&mut out, 1);
    Ok(out)
}

fn unpack(id: &ObjectId, bytes: &[u8]) -> Result<RawCasWireFrame, StorageError> {
    let mut reader = PackReader::default();
    let mut frames = reader.push(bytes).map_err(failed)?;
    reader.finish().map_err(failed)?;
    match (frames.pop(), frames.is_empty()) {
        (Some(frame), true) if frame.id == *id => Ok(frame),
        _ => Err(failed(format!("{id} holds something else"))),
    }
}

fn id_at(path: &Path) -> Option<ObjectId> {
    path.filename()?.parse().ok()
}

fn is_older(meta: &ObjectMeta, age: Duration, now_ns: i64) -> bool {
    let age = i64::try_from(age.as_nanos()).unwrap_or(i64::MAX);
    meta.last_modified
        .timestamp_nanos_opt()
        .is_some_and(|modified| now_ns.saturating_sub(modified) > age)
}

impl Bucket {
    pub async fn open(settings: &Bucketed) -> Result<Arc<Self>, ServerError> {
        let bad = |error: object_store::Error| {
            ServerError::Config(format!("the bucket '{}' can't be used: {error}", settings.bucket))
        };
        let mut client = ClientOptions::new()
            .with_allow_http(settings.allow_http)
            .with_connect_timeout(Duration::from_secs(5))
            .with_timeout(Duration::from_secs(60));
        if let Some(path) = &settings.trust {
            let pem = std::fs::read(path).map_err(|e| ServerError::File(path.clone(), e))?;
            let certificates = Certificate::from_pem_bundle(&pem).map_err(bad)?;
            if certificates.is_empty() {
                return Err(ServerError::Config(format!("{} holds no certificate", path.display())));
            }
            for certificate in certificates {
                client = client.with_root_certificate(certificate);
            }
        }
        let mut builder = AmazonS3Builder::from_env()
            .with_bucket_name(&settings.bucket)
            .with_region(&settings.region)
            .with_client_options(client)
            .with_disable_bulk_delete(true)
            .with_retry(RetryConfig {
                backoff: BackoffConfig::default(),
                max_retries: 5,
                retry_timeout: Duration::from_secs(30),
            });
        if let Some(endpoint) = &settings.endpoint {
            builder = builder.with_endpoint(endpoint).with_virtual_hosted_style_request(false);
        }
        if let Some(key) = &settings.access_key_id {
            builder = builder.with_access_key_id(key);
        }
        if let Some(path) = &settings.secret_access_key_file {
            let secret = std::fs::read_to_string(path)
                .map_err(|e| ServerError::File(path.clone(), e))?;
            builder = builder.with_secret_access_key(secret.trim());
        }
        let store = Arc::new(builder.build().map_err(bad)?);
        Self::over(store, &settings.prefix).await
    }

    pub async fn over(store: Arc<dyn ObjectStore>, prefix: &str) -> Result<Arc<Self>, ServerError> {
        let bucket = Self {
            store,
            prefix: Path::parse(prefix).map_err(|e| ServerError::Config(e.to_string()))?,
            lately: Mutex::default(),
            runtime: Handle::current(),
        };
        let marker = bucket.prefix.clone().join("oak.json");
        match bucket.read(&marker).await? {
            Some(found) if found == FORMAT => {}
            Some(_) => {
                return Err(ServerError::Config(
                    "the bucket was written by a version of Oak this one does not know".to_string(),
                ));
            }
            None => {
                bucket.store.put(&marker, FORMAT.into()).await.map_err(failed)?;
            }
        }
        Ok(Arc::new(bucket))
    }

    fn place(&self, kind: &str, id: &ObjectId) -> Path {
        let hex = id.to_hex();
        self.prefix.clone().join(kind).join(&hex[..2]).join(hex.as_str())
    }

    fn object(&self, id: &ObjectId) -> Path {
        self.place("objects", id)
    }

    fn trash(&self, id: &ObjectId) -> Path {
        self.place("trash", id)
    }

    fn lately(&self) -> std::sync::MutexGuard<'_, Lately> {
        self.lately.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn read(&self, path: &Path) -> Result<Option<Vec<u8>>, StorageError> {
        match self.store.get(path).await {
            Ok(found) => Ok(Some(found.bytes().await.map_err(failed)?.to_vec())),
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(failed(error)),
        }
    }

    async fn give(&self, frames: &[RawCasWireFrame]) -> Result<(), StorageError> {
        let packs: Vec<(Path, Vec<u8>)> = frames
            .iter()
            .map(|frame| Ok((self.object(&frame.id), pack(frame)?)))
            .collect::<Result<_, StorageError>>()?;
        stream::iter(packs)
            .map(Ok)
            .try_for_each_concurrent(AT_ONCE, |(path, pack)| async move {
                self.store.put(&path, pack.into()).await.map(drop).map_err(failed)
            })
            .await?;
        self.lately().add(frames.iter().map(|frame| frame.id));
        Ok(())
    }

    async fn find_one(&self, id: ObjectId) -> Result<RawCasWireFrame, StorageError> {
        for path in [self.object(&id), self.trash(&id), self.object(&id)] {
            if let Some(bytes) = self.read(&path).await? {
                return unpack(&id, &bytes);
            }
        }
        Err(StorageError::NotFound(id))
    }

    async fn find(&self, wanted: &[ObjectId], out: Found) -> Result<(), StorageError> {
        let mut found = stream::iter(wanted.to_vec())
            .map(|id| self.find_one(id))
            .buffer_unordered(AT_ONCE);
        while let Some(frame) = found.next().await {
            if out.send(vec![frame?]).await.is_err() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn all(&self, kind: &str) -> impl futures_util::Stream<Item = object_store::Result<ObjectMeta>> {
        self.store.list(Some(&self.prefix.clone().join(kind)))
    }

    async fn drop_one(&self, id: ObjectId, now_ns: i64) -> Result<bool, StorageError> {
        let own = self.object(&id);
        let is_old = match self.store.head(&own).await {
            Ok(meta) => is_older(&meta, YOUNG, now_ns),
            Err(error) if is_missing(&error) => false,
            Err(error) => return Err(failed(error)),
        };
        if is_old {
            self.store.copy(&own, &self.trash(&id)).await.map_err(failed)?;
            self.store.delete(&own).await.map_err(failed)?;
        }
        Ok(is_old)
    }

    async fn restore(&self, id: ObjectId) -> Result<(), StorageError> {
        self.store.copy(&self.trash(&id), &self.object(&id)).await.map_err(failed)?;
        self.store.delete(&self.trash(&id)).await.map_err(failed)
    }

    pub async fn tidy<E, F>(
        &self,
        now_ns: i64,
        unreferenced: impl Fn(HashSet<ObjectId>) -> F,
    ) -> Result<Tidied, E>
    where
        E: From<StorageError>,
        F: Future<Output = Result<HashSet<ObjectId>, E>>,
    {
        let mut tidied = Tidied::default();
        for kind in ["trash", "objects"] {
            let is_trash = kind == "trash";
            let parts = self
                .all(kind)
                .map_err(failed)
                .try_filter_map(|meta| async move { Ok(id_at(&meta.location).map(|id| (id, meta))) })
                .try_filter(|(_, meta)| std::future::ready(is_trash || is_older(meta, YOUNG, now_ns)))
                .map_ok(|(id, meta)| (id, is_older(&meta, KEEP_TRASH, now_ns)))
                .try_chunks(CONSIDERED_AT_ONCE);
            let mut parts = std::pin::pin!(parts);
            while let Some(part) = parts.next().await {
                let part = part.map_err(|error| error.1)?;
                let unwanted =
                    unreferenced(part.iter().map(|(id, _)| *id).collect()).await?;
                let mut steps = stream::iter(part)
                    .map(|(id, is_old)| {
                        let is_unwanted = unwanted.contains(&id);
                        async move {
                            let mut done = Tidied::default();
                            match (is_trash, is_unwanted) {
                                (true, true) if is_old => {
                                    self.store.delete(&self.trash(&id)).await.map_err(failed)?;
                                    done.purged = 1;
                                }
                                (true, false) => {
                                    self.restore(id).await?;
                                    done.restored = 1;
                                }
                                (false, true) => {
                                    done.trashed = usize::from(self.drop_one(id, now_ns).await?);
                                }
                                _ => {}
                            }
                            Ok::<_, StorageError>(done)
                        }
                    })
                    .buffer_unordered(AT_ONCE);
                while let Some(done) = steps.next().await {
                    let done = done?;
                    tidied.trashed += done.trashed;
                    tidied.restored += done.restored;
                    tidied.purged += done.purged;
                }
            }
        }
        Ok(tidied)
    }
}

impl Bucket {
    fn note(&self, name: &str) -> Path {
        self.prefix.clone().join("notes").join(format!("{name}.json"))
    }

    pub fn notes(&self) -> Result<Vec<String>, StorageError> {
        let listed: Vec<ObjectMeta> =
            self.runtime.block_on(self.all("notes").try_collect()).map_err(failed)?;
        let name = |meta: &ObjectMeta| {
            Some(meta.location.filename()?.strip_suffix(".json")?.to_string())
        };
        let mut names: Vec<String> = listed.iter().filter_map(name).collect();
        names.sort();
        Ok(names)
    }

    pub fn read_note(&self, name: &str) -> Result<Vec<u8>, StorageError> {
        let found = self.runtime.block_on(self.read(&self.note(name)))?;
        found.ok_or_else(|| failed(format!("there is no note '{name}'")))
    }

    pub fn write_note(&self, name: &str, bytes: Vec<u8>) -> Result<(), StorageError> {
        let put = self.runtime.block_on(self.store.put(&self.note(name), bytes.into()));
        put.map(drop).map_err(failed)
    }

    pub fn drop_note(&self, name: &str) -> Result<(), StorageError> {
        self.runtime.block_on(self.store.delete(&self.note(name))).map_err(failed)
    }

    pub fn absent(&self, ids: Vec<ObjectId>) -> Result<Vec<ObjectId>, StorageError> {
        let look = |id: ObjectId| async move {
            if self.lately().has(&id) {
                return Ok(None);
            }
            match self.store.head(&self.object(&id)).await {
                Ok(_) => Ok(None),
                Err(error) if is_missing(&error) => Ok(Some(id)),
                Err(error) => Err(failed(error)),
            }
        };
        let found = stream::iter(ids).map(look).buffer_unordered(AT_ONCE);
        self.runtime.block_on(found.try_filter_map(|id| std::future::ready(Ok(id))).try_collect())
    }

    pub fn drop_unlisted(
        &self,
        wanted: &HashSet<ObjectId>,
        still_ours: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<usize, StorageError> {
        let unwanted = self.all("objects").map_err(failed).try_filter_map(|meta| {
            let id = id_at(&meta.location)
                .filter(|id| !wanted.contains(id) && is_older(&meta, YOUNG, now_ns()));
            std::future::ready(Ok(id))
        });
        let dropped = unwanted.map_ok(|id| async move {
            self.store.delete(&self.object(&id)).await.map(|()| 1).map_err(failed)
        });
        self.runtime.block_on(async {
            let mut dropped = pin!(dropped.try_buffer_unordered(AT_ONCE));
            let mut all = 0;
            while let Some(one) = dropped.try_next().await? {
                all += one;
                if all % AT_ONCE == 0 {
                    tokio::task::block_in_place(&mut *still_ours)?;
                }
            }
            Ok(all)
        })
    }
}

impl Copies for Bucket {
    fn keep(&self, frames: &[RawCasWireFrame]) -> Result<(), StorageError> {
        self.runtime.block_on(self.give(frames))
    }

    fn kept_lately(&self, id: &ObjectId) -> bool {
        self.lately().has(id)
    }

    fn spares(&self, held: &[ObjectId]) -> Result<Vec<ObjectId>, StorageError> {
        Ok(held.to_vec())
    }
}

impl ObjectSource for Bucket {
    fn fetch(
        &self,
        wanted: &[ObjectId],
        keep: &mut dyn FnMut(&[RawCasWireFrame]) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        pass_along(|out| self.runtime.block_on(self.find(wanted, out)), keep)
    }

    fn past(&self, _: &ObjectId, _: usize) -> Result<Option<Past>, StorageError> {
        Ok(None)
    }

    fn is_peer(&self) -> bool {
        true
    }
}
