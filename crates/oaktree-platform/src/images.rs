use crate::operation::{Cx, Page, Run, emit_event, list_page};
use crate::repos::require_repo;
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{
    Action, Caller, Permit, ReadArtifacts, RepoName, RepoRef, Ttl, WriteArtifacts, random_id,
};
use oaktree_crypto::{ContentHasher, ObjectId, sha256_hex};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

const BLOBS: &str = "repo.image_blobs";
const MANIFESTS: &str = "repo.image_manifests";
const TAGS: &str = "repo.image_tags";
const REFERRERS: &str = "repo.image_referrers";
const UPLOADS: &str = "repo.image_uploads";
const UPLOAD_WINDOW: Ttl = Ttl::hours(24);
pub const LARGEST_MANIFEST: usize = 4 * 1024 * 1024;
const LARGEST_BLOB: u64 = 1 << 38;
const MOST_PARTS: usize = 100_000;
const PARTS_AT_ONCE: usize = 32;
const LONGEST_TYPE: usize = 255;
const LARGEST_ANNOTATIONS: usize = 16 * 1024;
pub const DEFAULT_IMAGE: &str = "main";
pub const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_INDEX: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER_IMAGE: &str = "application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageName<'a> {
    pub org: &'a str,
    pub repo: &'a str,
    pub image: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImageBlob {
    pub digest: String,
    pub size: u64,
    pub parts: Vec<ObjectId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Upload {
    by: String,
    parts: Vec<ObjectId>,
    size: u64,
    expires_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImageManifest {
    pub digest: String,
    pub media_type: String,
    pub artifact_type: Option<String>,
    pub size: u64,
    pub blob: ObjectId,
    pub subject: Option<String>,
    pub pushed_by: String,
    pub pushed_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImageTag {
    pub tag: String,
    pub digest: String,
    pub moved_by: String,
    pub moved_at_ns: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    #[serde(default)]
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Parsed {
    schema_version: u32,
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    artifact_type: Option<String>,
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
    #[serde(default)]
    manifests: Vec<Descriptor>,
    #[serde(default)]
    subject: Option<Descriptor>,
    #[serde(default)]
    annotations: Map<String, Value>,
}

fn check_digest(digest: &str) -> Result<&str, PlatformError> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .ok_or_else(|| PlatformError::Validation(format!("'{digest}' is not a sha256 digest")))
}

fn check_image(name: &str) -> Result<(), PlatformError> {
    let fine = name.len() <= 200
        && name.split('/').all(|part| {
            part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        });
    if fine {
        Ok(())
    } else {
        Err(PlatformError::Validation(format!("'{name}' can't be an image name")))
    }
}

fn check_tag(tag: &str) -> Result<(), PlatformError> {
    let fine = tag.len() <= 128
        && tag.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if fine {
        Ok(())
    } else {
        Err(PlatformError::Validation(format!("'{tag}' can't be an image tag")))
    }
}

fn blob_place(repo_id: &str, digest: &str) -> Result<String, PlatformError> {
    Ok(format!("{repo_id}/{}", check_digest(digest)?))
}

fn image_place(repo_id: &str, image: &str, rest: &str) -> String {
    format!("{repo_id}/{}/{rest}", image.replace('/', ":"))
}

fn load_blob(
    tx: &mut Transaction,
    repo_id: &str,
    digest: &str,
) -> Result<Option<ImageBlob>, PlatformError> {
    Ok(tx.get(BLOBS, &blob_place(repo_id, digest)?)?)
}

fn load_manifest(
    tx: &mut Transaction,
    repo_id: &str,
    image: &str,
    digest: &str,
) -> Result<Option<ImageManifest>, PlatformError> {
    let place = image_place(repo_id, image, check_digest(digest)?);
    Ok(tx.get(MANIFESTS, &place)?)
}

impl PlatformService {
    pub fn image_permit<A: Action>(
        &self,
        tx: &mut Transaction,
        caller: &Caller,
        name: ImageName<'_>,
        now_ns: i64,
    ) -> Result<Permit<A, RepoRef>, PlatformError> {
        check_image(name.image)?;
        let repo = RepoName {
            org: name.org,
            repo: name.repo,
        };
        Ok(self.auth().authorize::<A, RepoRef>(tx, caller, repo, now_ns)?)
    }

    pub fn start_image_upload(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        now_ns: i64,
    ) -> Result<String, PlatformError> {
        let (id, _) = self.catalog().transact(|tx| -> Result<_, PlatformError> {
            let permit = self.image_permit::<WriteArtifacts>(tx, caller, name, now_ns)?;
            let id = random_id()?;
            let upload = Upload {
                by: permit.actor().to_string(),
                parts: Vec::new(),
                size: 0,
                expires_at_ns: UPLOAD_WINDOW.after(now_ns),
            };
            tx.put(UPLOADS, &format!("{}/{id}", permit.target().id), &upload)?;
            Ok(id)
        })?;
        Ok(id)
    }

    fn with_upload<T>(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        id: &str,
        now_ns: i64,
        work: impl Fn(
            &mut Transaction,
            &Permit<WriteArtifacts, RepoRef>,
            &str,
            Upload,
        ) -> Result<T, PlatformError>,
    ) -> Result<T, PlatformError> {
        let (done, _) = self.catalog().transact(|tx| -> Result<T, PlatformError> {
            let permit = self.image_permit::<WriteArtifacts>(tx, caller, name, now_ns)?;
            let place = format!("{}/{id}", permit.target().id);
            let upload = tx
                .get::<Upload>(UPLOADS, &place)?
                .filter(|held| held.by == permit.actor() && held.expires_at_ns > now_ns)
                .ok_or_else(|| PlatformError::NotFound("that upload".to_string()))?;
            work(tx, &permit, &place, upload)
        })?;
        Ok(done)
    }

    pub fn image_upload_size(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        id: &str,
        now_ns: i64,
    ) -> Result<u64, PlatformError> {
        self.with_upload(caller, name, id, now_ns, |_, _, _, upload| Ok(upload.size))
    }

    pub fn append_image_upload(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        id: &str,
        from: u64,
        bytes: &[u8],
        now_ns: i64,
    ) -> Result<u64, PlatformError> {
        let sponsor =
            self.with_upload(caller, name, id, now_ns, |_, permit, _, _| Ok(permit.sponsor()))?;
        self.count_upload(&sponsor, bytes.len() as u64, now_ns)?;
        let part = self.cas().put_blob_bytes(bytes)?;
        self.with_upload(caller, name, id, now_ns, |tx, _, place, mut upload| {
            if upload.size != from {
                return Err(PlatformError::Conflict(format!(
                    "{} bytes have arrived; continue from there",
                    upload.size
                )));
            }
            if bytes.is_empty() {
                return Ok(upload.size);
            }
            upload.size += bytes.len() as u64;
            if upload.size > LARGEST_BLOB || upload.parts.len() >= MOST_PARTS {
                return Err(PlatformError::Validation("this layer is too large".to_string()));
            }
            upload.parts.push(part);
            tx.put(UPLOADS, place, &upload)?;
            Ok(upload.size)
        })
    }

    pub fn finish_image_upload(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        id: &str,
        digest: &str,
        now_ns: i64,
    ) -> Result<ImageBlob, PlatformError> {
        check_digest(digest)?;
        let parts = self.with_upload(caller, name, id, now_ns, |_, _, _, held| Ok(held.parts))?;
        let mut hasher = ContentHasher::default();
        let mut size = 0;
        for part in &parts {
            size += self.cas().read_blob(part, &mut |bytes| hasher.update(bytes))?;
        }
        let found = format!("sha256:{}", hasher.finish().sha256);
        if found != digest {
            return Err(PlatformError::Validation(format!(
                "what arrived has digest {found}, not {digest}"
            )));
        }
        let repo_id =
            self.with_upload(caller, name, id, now_ns, |_, permit, _, _| Ok(permit.target().id.clone()))?;
        self.keep_parts(&repo_id, &parts, now_ns)?;
        self.with_upload(caller, name, id, now_ns, |tx, permit, place, upload| {
            if upload.parts != parts {
                return Err(PlatformError::Conflict("the upload is still changing".to_string()));
            }
            let blob = ImageBlob {
                digest: found.clone(),
                size,
                parts: parts.clone(),
            };
            self.keep_layer(tx, &permit.target().id, &blob)?;
            tx.delete(UPLOADS, place)?;
            Ok(blob)
        })
    }

    fn keep_parts(
        &self,
        repo_id: &str,
        parts: &[ObjectId],
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        for some in parts.chunks(PARTS_AT_ONCE) {
            self.catalog().transact(|tx| self.keep_blobs(tx, repo_id, some, now_ns))?;
        }
        Ok(())
    }

    fn keep_layer(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        blob: &ImageBlob,
    ) -> Result<(), PlatformError> {
        if load_blob(tx, repo_id, &blob.digest)?.is_none() {
            let repo = require_repo(tx, repo_id)?;
            self.count_stored(tx, &repo, blob.size)?;
        }
        Ok(tx.put(BLOBS, &blob_place(repo_id, &blob.digest)?, blob)?)
    }

    pub fn cancel_image_upload(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        id: &str,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        self.with_upload(caller, name, id, now_ns, |tx, _, place, _| Ok(tx.delete(UPLOADS, place)?))
    }

    pub fn mount_image_blob(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        from: ImageName<'_>,
        digest: &str,
        now_ns: i64,
    ) -> Result<bool, PlatformError> {
        let find = |tx: &mut Transaction| -> Result<Option<(String, ImageBlob)>, PlatformError> {
            let permit = self.image_permit::<WriteArtifacts>(tx, caller, name, now_ns)?;
            let Ok(source) = self.image_permit::<ReadArtifacts>(tx, caller, from, now_ns) else {
                return Ok(None);
            };
            let blob = load_blob(tx, &source.target().id, digest)?;
            Ok(blob.map(|blob| (permit.target().id.clone(), blob)))
        };
        let Some((repo_id, blob)) = self.catalog().look(find)? else {
            return Ok(false);
        };
        self.keep_parts(&repo_id, &blob.parts, now_ns)?;
        let (mounted, _) = self.catalog().transact(|tx| -> Result<_, PlatformError> {
            let Some((repo_id, blob)) = find(tx)? else {
                return Ok(false);
            };
            self.keep_layer(tx, &repo_id, &blob)?;
            Ok(true)
        })?;
        Ok(mounted)
    }

    pub fn image_blob(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        digest: &str,
        now_ns: i64,
    ) -> Result<ImageBlob, PlatformError> {
        self.catalog().look(|tx| {
            let permit = self.image_permit::<ReadArtifacts>(tx, caller, name, now_ns)?;
            load_blob(tx, &permit.target().id, digest)?
                .ok_or_else(|| PlatformError::NotFound(format!("layer {digest}")))
        })
    }

    pub fn put_image_manifest(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        reference: &str,
        media_type: Option<&str>,
        raw: &[u8],
        now_ns: i64,
    ) -> Result<ImageManifest, PlatformError> {
        let refuse = |reason: String| PlatformError::Validation(format!("manifest: {reason}"));
        if raw.len() > LARGEST_MANIFEST {
            return Err(refuse(format!("it is larger than {LARGEST_MANIFEST} bytes")));
        }
        let parsed: Parsed = serde_json::from_slice(raw).map_err(|e| refuse(e.to_string()))?;
        if parsed.schema_version != 2 {
            return Err(refuse("only schema version 2 is supported".to_string()));
        }
        let media_type = match (media_type, &parsed.media_type) {
            (Some(sent), Some(own)) if sent != own => {
                return Err(refuse(format!("it was sent as {sent} but says it is {own}")));
            }
            (Some(one), _) => one.to_string(),
            (None, Some(one)) => one.clone(),
            (None, None) => IMAGE.to_string(),
        };
        let is_index = [INDEX, DOCKER_INDEX].contains(&media_type.as_str());
        if !is_index && ![IMAGE, DOCKER_IMAGE].contains(&media_type.as_str()) {
            return Err(refuse(format!("{media_type} is not supported")));
        }
        if is_index == parsed.config.is_some() {
            return Err(refuse(format!("its contents don't fit {media_type}")));
        }
        let digest = format!("sha256:{}", sha256_hex(raw));
        let by_digest = reference.contains(':');
        if by_digest && reference != digest {
            return Err(refuse(format!("its digest is {digest}, not {reference}")));
        }
        if !by_digest {
            check_tag(reference)?;
        }
        if let Some(subject) = &parsed.subject {
            check_digest(&subject.digest)?;
        }
        let artifact_type = parsed
            .artifact_type
            .clone()
            .or_else(|| parsed.config.as_ref().map(|config| config.media_type.clone()));
        if artifact_type.as_ref().is_some_and(|text| text.len() > LONGEST_TYPE) {
            return Err(refuse(format!("its type is longer than {LONGEST_TYPE} characters")));
        }
        if parsed.subject.is_some()
            && serde_json::to_vec(&parsed.annotations)?.len() > LARGEST_ANNOTATIONS
        {
            return Err(refuse(format!(
                "annotations of what belongs to another image may take {LARGEST_ANNOTATIONS} bytes"
            )));
        }
        let sponsor = self.catalog().look(|tx| -> Result<_, PlatformError> {
            Ok(self.image_permit::<WriteArtifacts>(tx, caller, name, now_ns)?.sponsor())
        })?;
        self.count_upload(&sponsor, raw.len() as u64, now_ns)?;
        let blob = self.cas().put_blob_bytes(raw)?;
        let (manifest, _) = self.catalog().transact(|tx| -> Result<_, PlatformError> {
            let permit = self.image_permit::<WriteArtifacts>(tx, caller, name, now_ns)?;
            let repo_id = &permit.target().id;
            for part in parsed.config.iter().chain(&parsed.layers) {
                match load_blob(tx, repo_id, &part.digest)? {
                    Some(held) if held.size == part.size => {}
                    Some(_) => return Err(refuse(format!("{} has another size", part.digest))),
                    None => return Err(refuse(format!("{} was not uploaded", part.digest))),
                }
            }
            for part in &parsed.manifests {
                if load_manifest(tx, repo_id, name.image, &part.digest)?.is_none() {
                    return Err(refuse(format!("{} was not uploaded", part.digest)));
                }
            }
            let manifest = ImageManifest {
                digest: digest.clone(),
                media_type: media_type.clone(),
                artifact_type: artifact_type.clone(),
                size: raw.len() as u64,
                blob,
                subject: parsed.subject.as_ref().map(|subject| subject.digest.clone()),
                pushed_by: permit.actor().to_string(),
                pushed_at_ns: now_ns,
            };
            self.keep_blobs(tx, repo_id, &[blob], now_ns)?;
            let own = image_place(repo_id, name.image, check_digest(&digest)?);
            if tx.version_of(MANIFESTS, &own)?.is_none() {
                let repo = require_repo(tx, repo_id)?;
                self.count_stored(tx, &repo, manifest.size)?;
            }
            tx.put(MANIFESTS, &own, &manifest)?;
            if let Some(subject) = &manifest.subject {
                let listing = format!("{}/{}", check_digest(subject)?, check_digest(&digest)?);
                let entry = json!({
                    "mediaType": manifest.media_type,
                    "digest": manifest.digest,
                    "size": manifest.size,
                    "artifactType": manifest.artifact_type,
                    "annotations": parsed.annotations,
                });
                tx.put(REFERRERS, &image_place(repo_id, name.image, &listing), &entry)?;
            }
            if !by_digest {
                let tag = ImageTag {
                    tag: reference.to_string(),
                    digest: digest.clone(),
                    moved_by: permit.actor().to_string(),
                    moved_at_ns: now_ns,
                };
                tx.put(TAGS, &image_place(repo_id, name.image, reference), &tag)?;
            }
            let detail = json!({
                "image": name.image,
                "digest": digest,
                "tag": (!by_digest).then_some(reference),
            });
            emit_event(tx, &permit, "image.pushed", detail, now_ns)?;
            Ok(manifest)
        })?;
        Ok(manifest)
    }

    pub fn image_manifest(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        reference: &str,
        now_ns: i64,
    ) -> Result<(ImageManifest, Vec<u8>), PlatformError> {
        let missing = || PlatformError::NotFound(format!("image '{}:{reference}'", name.image));
        let manifest = self.catalog().look(|tx| {
            let permit = self.image_permit::<ReadArtifacts>(tx, caller, name, now_ns)?;
            let repo_id = &permit.target().id;
            let digest = if reference.contains(':') {
                reference.to_string()
            } else {
                check_tag(reference)?;
                let place = image_place(repo_id, name.image, reference);
                tx.get::<ImageTag>(TAGS, &place)?.ok_or_else(missing)?.digest
            };
            load_manifest(tx, repo_id, name.image, &digest)?.ok_or_else(missing)
        })?;
        let raw = self.cas().get_blob_bytes(&manifest.blob)?;
        Ok((manifest, raw))
    }

    pub fn image_referrers(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        subject: &str,
        artifact_type: Option<&str>,
        after: Option<&str>,
        now_ns: i64,
    ) -> Result<Page<Value>, PlatformError> {
        let listing = format!("{}/", check_digest(subject)?);
        let after = after.map(check_digest).transpose()?;
        self.catalog().look(|tx| -> Result<_, PlatformError> {
            let permit = self.image_permit::<ReadArtifacts>(tx, caller, name, now_ns)?;
            let prefix = image_place(&permit.target().id, name.image, &listing);
            list_page(tx, REFERRERS, &prefix, after, None, |entry: &Value| {
                artifact_type.is_none_or(|wanted| entry["artifactType"] == wanted)
            })
        })
    }

    pub fn image_tags(
        &self,
        caller: &Caller,
        name: ImageName<'_>,
        after: Option<&str>,
        limit: usize,
        now_ns: i64,
    ) -> Result<Vec<String>, PlatformError> {
        self.catalog().look(|tx| {
            let permit = self.image_permit::<ReadArtifacts>(tx, caller, name, now_ns)?;
            let prefix = image_place(&permit.target().id, name.image, "");
            let after = after.map(|tag| format!("{prefix}{tag}"));
            let page: Vec<(String, ImageTag)> = tx.list(TAGS, &prefix, after.as_deref(), limit)?;
            Ok(page.into_iter().map(|(_, tag)| tag.tag).collect())
        })
    }

    pub fn forget_stale_image_uploads(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let over = |_: &str, upload: &Upload| upload.expires_at_ns <= now_ns;
        Ok(self.catalog().sweep(UPLOADS, over)?)
    }
}

fn main_image() -> String {
    DEFAULT_IMAGE.to_string()
}

operation! {
    "image.list" Get "/v1/repos/{org}/{repo}/images" "List image tags and what they point to"
    struct ListImages {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadArtifacts => Page<TaggedImage>
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TaggedImage {
    pub image: String,
    #[serde(flatten)]
    pub tag: ImageTag,
}

impl Run for ListImages {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<TaggedImage>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        let after = self.after.as_ref().map(|key| format!("{prefix}{key}"));
        let size = Page::<TaggedImage>::size(self.limit);
        let found: Vec<(String, ImageTag)> = cx.tx.list(TAGS, &prefix, after.as_deref(), size + 1)?;
        let found = found.into_iter().map(|(key, tag)| {
            let place = key[prefix.len()..].to_string();
            let image = place.split('/').next().unwrap_or_default().replace(':', "/");
            (place, TaggedImage { image, tag })
        });
        Ok(Page::from_keyed(found.collect(), size))
    }
}

operation! {
    "image.manifests" Get "/v1/repos/{org}/{repo}/image-manifests"
    "List every version of an image, tagged or not"
    struct ListImageManifests {
        #[serde(default = "main_image")]
        image: String,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadArtifacts => Page<ImageManifest>
}

impl Run for ListImageManifests {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<ImageManifest>, PlatformError> {
        check_image(&self.image)?;
        let prefix = image_place(&cx.target().id, &self.image, "");
        list_page(cx.tx, MANIFESTS, &prefix, self.after.as_deref(), self.limit, |_| true)
    }
}

operation! {
    "image.delete" Delete "/v1/repos/{org}/{repo}/image-manifests/{reference}"
    "Delete an image tag, or a version by its digest"
    struct DeleteImage {
        reference: String,
        #[serde(default = "main_image")]
        image: String,
    }
    repo WriteArtifacts => ()
}

impl Run for DeleteImage {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        check_image(&self.image)?;
        let repo_id = cx.target().id.clone();
        let missing = || PlatformError::NotFound(format!("image '{}:{}'", self.image, self.reference));
        if !self.reference.contains(':') {
            let place = image_place(&repo_id, &self.image, &self.reference);
            if cx.tx.version_of(TAGS, &place)?.is_none() {
                return Err(missing());
            }
            cx.tx.delete(TAGS, &place)?;
        } else {
            let manifest = load_manifest(cx.tx, &repo_id, &self.image, &self.reference)?
                .ok_or_else(missing)?;
            let prefix = image_place(&repo_id, &self.image, "");
            let tags: Vec<(String, ImageTag)> = cx.tx.list(TAGS, &prefix, None, usize::MAX)?;
            if let Some((_, tag)) = tags.iter().find(|(_, tag)| tag.digest == self.reference) {
                return Err(PlatformError::Conflict(format!("tag '{}' still uses it", tag.tag)));
            }
            let own = check_digest(&self.reference)?;
            if let Some(subject) = &manifest.subject {
                let listing = format!("{}/{own}", check_digest(subject)?);
                cx.tx.delete(REFERRERS, &image_place(&repo_id, &self.image, &listing))?;
            }
            cx.tx.delete(MANIFESTS, &image_place(&repo_id, &self.image, own))?;
        }
        cx.emit(
            "image.deleted",
            json!({ "image": self.image, "reference": self.reference }),
        )
    }
}
