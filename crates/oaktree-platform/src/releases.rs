use crate::issues::{check_body, check_title, closing_references};
use crate::objects::{in_pool, is_vouched, require_admitted};
use crate::operation::{Cx, Page, Run, list_page};
use crate::pipelines::load_job;
use crate::provenance::{SignedStatement, builder_of};
use crate::refs::resolve;
use crate::repos::require_repo;
use crate::reviews::review_of_change;
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::{Action, Permit, RepoRef};
use oaktree_core::{Changeset, RepoPath, validate_clean_text, validate_ref_name};
use oaktree_crypto::{ContentDigests, HybridSignature, ObjectId};
use oaktree_storage::{RefCasRequest, Transaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::ops::ControlFlow;

const RELEASES: &str = "repo.releases";
const PUBLISHED: &str = "repo.published_releases";
pub const RELEASE_MANIFEST: &[u8] = b"oaktree.release.v1";
pub const YANK_NOTICE: &[u8] = b"oaktree.release.yank.v1";
const MOST_ASSETS: usize = 1000;
const RELEASES_AT_ONCE: usize = 4;
const MOST_CHANGES_LISTED: usize = 1000;
const LONGEST_REASON: usize = 4096;
const RESERVED_NAMES: [&str; 3] = ["latest", "assets", "publish"];

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Asset {
    pub blob: ObjectId,
    pub size: u64,
    pub digests: ContentDigests,
    pub content_type: String,
    pub added_by: String,
    pub added_at_ns: i64,
    #[schemars(description = "The run and job that built it, if a trusted one did")]
    pub provenance: Option<SignedStatement>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Manifest {
    pub repo_id: String,
    pub repo: String,
    pub tag: String,
    pub change: ObjectId,
    pub prerelease: bool,
    pub published_by: String,
    pub published_at_ns: i64,
    pub assets: BTreeMap<String, ManifestAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManifestAsset {
    pub size: u64,
    #[serde(flatten)]
    pub digests: ContentDigests,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Yank {
    pub repo_id: String,
    pub tag: String,
    pub change: ObjectId,
    pub reason: String,
    pub advisory: Option<String>,
    pub replacement: Option<String>,
    pub by: String,
    pub at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Signed<T> {
    #[serde(flatten)]
    pub content: T,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Release {
    pub tag: String,
    pub title: String,
    pub notes: String,
    pub change: ObjectId,
    pub prerelease: bool,
    pub assets: BTreeMap<String, Asset>,
    pub created_by: String,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
    #[schemars(description = "Signed list of files; present once published")]
    pub published: Option<Signed<Manifest>>,
    #[schemars(description = "Signed notice that nobody should use this any more")]
    pub yanked: Option<Signed<Yank>>,
}

fn place(repo_id: &str, tag: &str) -> String {
    format!("{repo_id}/{tag}")
}

fn load(tx: &mut Transaction, repo_id: &str, tag: &str) -> Result<Release, PlatformError> {
    tx.get(RELEASES, &place(repo_id, tag))?
        .ok_or_else(|| PlatformError::NotFound(format!("release '{tag}'")))
}

fn save(tx: &mut Transaction, repo_id: &str, release: &Release) -> Result<(), PlatformError> {
    if let Some(signed) = &release.published {
        let newest_first = i64::MAX - signed.content.published_at_ns;
        let moment = format!("{newest_first:020}/{}", release.tag);
        let latest = format!("{}{moment}", latest_lane(repo_id));
        if release.prerelease || release.yanked.is_some() {
            tx.delete(PUBLISHED, &latest)?;
        } else {
            tx.put(PUBLISHED, &latest, &release.tag)?;
        }
        let version = format!("{}{moment}", versions_lane(repo_id, &release.tag));
        tx.put(PUBLISHED, &version, &(&release.tag, release.change))?;
    }
    Ok(tx.put(RELEASES, &place(repo_id, &release.tag), release)?)
}

fn latest_lane(repo_id: &str) -> String {
    format!("{repo_id}/latest/")
}

fn versions_lane(repo_id: &str, tag: &str) -> String {
    let component = component_of(tag).map(|path| path.to_string()).unwrap_or_default();
    format!("{repo_id}/versions/{component}:/")
}

fn draft(tx: &mut Transaction, repo_id: &str, tag: &str) -> Result<Release, PlatformError> {
    let release = load(tx, repo_id, tag)?;
    if release.published.is_some() {
        return Err(PlatformError::Conflict(format!(
            "release '{tag}' is published, so its files can't change"
        )));
    }
    Ok(release)
}

fn check_tag(tag: &str) -> Result<(), PlatformError> {
    validate_ref_name(&format!("tags/{tag}"))?;
    let simple = tag
        .split('/')
        .all(|part| part.starts_with(|c: char| c.is_ascii_alphanumeric()))
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+/".contains(&b));
    let last = tag.rsplit('/').next().unwrap_or(tag);
    if simple && !RESERVED_NAMES.contains(&last) {
        Ok(())
    } else {
        Err(PlatformError::Validation(format!(
            "'{tag}' can't be a release name: start with a letter or digit and use only letters, \
             digits and ._-+/"
        )))
    }
}

fn check_asset_name(name: &str) -> Result<(), PlatformError> {
    let fine = name.len() <= 255
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b));
    if fine {
        Ok(())
    } else {
        Err(PlatformError::Validation(format!(
            "'{name}' can't be a file name here: start with a letter or digit and use only \
             letters, digits and ._-+"
        )))
    }
}

pub fn component_of(tag: &str) -> Option<RepoPath> {
    let (component, version) = tag.rsplit_once('/')?;
    let numbered = version
        .trim_start_matches(['v', 'V'])
        .starts_with(|c: char| c.is_ascii_digit());
    numbered.then(|| RepoPath::new(component).ok()).flatten()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    Features,
    Fixes,
    Performance,
    Other,
}

impl Section {
    fn of(summary: &str) -> Self {
        let first = summary
            .split(|c: char| !c.is_ascii_alphabetic())
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match first.as_str() {
            "feat" | "feature" | "add" | "adds" => Self::Features,
            "fix" | "fixes" | "bug" | "bugfix" | "security" => Self::Fixes,
            "perf" | "performance" => Self::Performance,
            _ => Self::Other,
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Features => "Features",
            Self::Fixes => "Fixes",
            Self::Performance => "Performance",
            Self::Other => "Other changes",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NoteEntry {
    pub change: ObjectId,
    pub summary: String,
    pub author: String,
    pub review: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Contributor {
    pub changes: usize,
    pub sponsor: Option<String>,
    pub models: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Notes {
    pub since: Option<String>,
    pub path: Option<RepoPath>,
    pub sections: BTreeMap<Section, Vec<NoteEntry>>,
    pub closed_issues: BTreeSet<u64>,
    pub contributors: BTreeMap<String, Contributor>,
    #[schemars(description = "Whether there were more changes than are listed")]
    pub shortened: bool,
    pub text: String,
}

struct Range<'a> {
    change: ObjectId,
    since: Option<(String, ObjectId)>,
    path: Option<&'a RepoPath>,
}

fn count_contributors(into: &mut BTreeMap<String, Contributor>, change: &Changeset) {
    into.entry(change.author.clone()).or_default().changes += 1;
    for helper in change.decode_contributors().unwrap_or_default() {
        let helper = helper.contribution;
        let held = into.entry(helper.contributor_id.clone()).or_default();
        held.changes += usize::from(helper.contributor_id != change.author);
        held.sponsor.get_or_insert(helper.root_sponsor);
        held.models.extend(helper.model_id);
    }
}

fn render(notes: &Notes) -> String {
    let mut text = String::new();
    if let Some(since) = &notes.since {
        let _ = writeln!(text, "Changes since {since}.\n");
    }
    for (section, entries) in &notes.sections {
        let _ = writeln!(text, "## {}\n", section.title());
        for entry in entries {
            let review = entry.review.map_or(String::new(), |n| format!(", review {n}"));
            let id = entry.change.short_hex();
            let _ = writeln!(text, "- {} ({id} by {}{review})", entry.summary, entry.author);
        }
        text.push('\n');
    }
    if !notes.closed_issues.is_empty() {
        let list: Vec<String> = notes.closed_issues.iter().map(|n| format!("#{n}")).collect();
        let _ = writeln!(text, "Closes {}.\n", list.join(", "));
    }
    if !notes.contributors.is_empty() {
        text.push_str("## Contributors\n\n");
        for (name, held) in &notes.contributors {
            let sponsor = held.sponsor.as_ref().map_or(String::new(), |s| format!(", for {s}"));
            let _ = writeln!(text, "- {name} ({} changes{sponsor})", held.changes);
        }
    }
    text.truncate(text.trim_end().len());
    text
}

impl PlatformService {
    fn release_notes<A: Action>(
        &self,
        tx: &mut Transaction,
        permit: &Permit<A, RepoRef>,
        range: Range<'_>,
    ) -> Result<Notes, PlatformError> {
        let repo_id = &permit.target().id;
        let mut notes = Notes {
            since: range.since.as_ref().map(|(tag, _)| tag.clone()),
            path: range.path.cloned(),
            sections: BTreeMap::new(),
            closed_issues: BTreeSet::new(),
            contributors: BTreeMap::new(),
            shortened: false,
            text: String::new(),
        };
        let mut listed = 0usize;
        let mut walk = self.engine().newest_first(&[range.change])?;
        while let Some(id) = match &range.since {
            Some((_, since)) => walk.advance_past(since)?,
            None => walk.advance()?,
        } {
            if listed >= MOST_CHANGES_LISTED {
                notes.shortened = true;
                break;
            }
            let change = self.cas().get_changeset(&id)?;
            let visible = change.mutations.is_empty()
                || change.mutations.keys().any(|path| {
                    permit.can_read(path)
                        && range.path.is_none_or(|prefix| path.matches_prefix(prefix))
                });
            if !visible {
                continue;
            }
            listed += 1;
            count_contributors(&mut notes.contributors, &change);
            notes.closed_issues.extend(closing_references(&change.message));
            let summary = change.message.lines().next().unwrap_or_default().trim().to_string();
            let entry = NoteEntry {
                change: id,
                review: review_of_change(tx, repo_id, &id)?,
                author: change.author,
                summary,
            };
            let section = Section::of(&entry.summary);
            notes.sections.entry(section).or_default().push(entry);
        }
        notes.text = render(&notes);
        Ok(notes)
    }

    fn previous_release(
        &self,
        tx: &mut Transaction,
        repo_id: &str,
        tag: &str,
        change: &ObjectId,
    ) -> Result<Option<(String, ObjectId)>, PlatformError> {
        let mut found = Ok(None);
        let versions = versions_lane(repo_id, tag);
        tx.each(PUBLISHED, &versions, None, RELEASES_AT_ONCE, |_, one: (String, ObjectId), _| {
            if one.0 == tag || one.1 == *change {
                return ControlFlow::Continue(());
            }
            match self.engine().is_ancestor(&one.1, change) {
                Ok(false) => return ControlFlow::Continue(()),
                Ok(true) => found = Ok(Some(one)),
                Err(error) => found = Err(error.into()),
            }
            ControlFlow::Break(())
        })?;
        found
    }
}

operation! {
    "release.notes" Get "/v1/repos/{org}/{repo}/release-notes"
    "List what changed between two versions, grouped, with the people and agents involved"
    struct WriteNotes {
        revision: String,
        #[serde(default)]
        #[schemars(description = "Tag to compare with; the release before it if left out")]
        since: Option<String>,
        #[serde(default)]
        #[schemars(description = "Only changes under this path")]
        path: Option<RepoPath>,
    }
    repo ReadRepo => Notes
}

impl Run for WriteNotes {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Notes, PlatformError> {
        let repo_id = cx.target().id.clone();
        let change = resolve(cx.tx, &repo_id, &self.revision)?;
        let since = match &self.since {
            Some(tag) => Some((tag.clone(), resolve(cx.tx, &repo_id, tag)?)),
            None => cx.service.previous_release(cx.tx, &repo_id, &self.revision, &change)?,
        };
        let component = component_of(&self.revision);
        let range = Range {
            change,
            since,
            path: self.path.as_ref().or(component.as_ref()),
        };
        cx.service.release_notes(cx.tx, cx.permit, range)
    }
}

operation! {
    "release.create" Post "/v1/repos/{org}/{repo}/releases"
    "Start a draft release; nothing is public until it is published"
    struct CreateRelease {
        #[schemars(description = "Such as 'v1.2.0', or 'tools/cli/v1.2.0' for one part of a repository")]
        tag: String,
        #[serde(default)]
        #[schemars(description = "A branch, tag or change; the default branch if left out")]
        revision: Option<String>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        #[schemars(description = "Written from the changes if left out")]
        notes: Option<String>,
        #[serde(default)]
        prerelease: bool,
    }
    repo ManageReleases => Release
}

impl Run for CreateRelease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Release, PlatformError> {
        check_tag(&self.tag)?;
        let title = self.title.clone().unwrap_or_else(|| self.tag.clone());
        check_title(&title)?;
        let repo = require_repo(cx.tx, &cx.permit.target().id)?;
        if cx.tx.version_of(RELEASES, &place(&repo.id, &self.tag))?.is_some() {
            return Err(PlatformError::Conflict(format!("release '{}' already exists", self.tag)));
        }
        let tagged = cx.tx.ref_target(&repo.id, &format!("tags/{}", self.tag))?;
        let change = match (&self.revision, tagged) {
            (Some(revision), _) => resolve(cx.tx, &repo.id, revision)?,
            (None, Some(tagged)) => tagged,
            (None, None) => resolve(cx.tx, &repo.id, &repo.default_branch)?,
        };
        if tagged.is_some_and(|tagged| tagged != change) {
            return Err(PlatformError::Conflict(format!(
                "tag '{}' already points to another change",
                self.tag
            )));
        }
        require_admitted(cx.tx, &repo.id, &change)?;
        if !is_vouched(cx.tx, &repo.id, &change)? {
            return Err(PlatformError::Blocked(
                "this change comes from outside and nobody vouched for it".to_string(),
            ));
        }
        let notes = match &self.notes {
            Some(notes) => notes.clone(),
            None => {
                let since = cx.service.previous_release(cx.tx, &repo.id, &self.tag, &change)?;
                let component = component_of(&self.tag);
                let range = Range {
                    change,
                    since,
                    path: component.as_ref(),
                };
                cx.service.release_notes(cx.tx, cx.permit, range)?.text
            }
        };
        check_body(&notes)?;
        let release = Release {
            tag: self.tag.clone(),
            title,
            notes,
            change,
            prerelease: self.prerelease,
            assets: BTreeMap::new(),
            created_by: cx.actor().to_string(),
            created_at_ns: cx.now_ns,
            updated_at_ns: cx.now_ns,
            published: None,
            yanked: None,
        };
        save(cx.tx, &repo.id, &release)?;
        Ok(release)
    }
}

operation! {
    "release.update" Patch "/v1/repos/{org}/{repo}/releases/{tag}"
    "Edit a release's title or notes"
    struct UpdateRelease {
        tag: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        notes: Option<String>,
        #[serde(default)]
        #[schemars(description = "Only while it is a draft")]
        prerelease: Option<bool>,
    }
    repo ManageReleases => Release
}

impl Run for UpdateRelease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Release, PlatformError> {
        let repo_id = cx.target().id.clone();
        let mut release = match self.prerelease {
            Some(_) => draft(cx.tx, &repo_id, &self.tag)?,
            None => load(cx.tx, &repo_id, &self.tag)?,
        };
        if let Some(title) = &self.title {
            check_title(title)?;
            release.title.clone_from(title);
        }
        if let Some(notes) = &self.notes {
            check_body(notes)?;
            release.notes.clone_from(notes);
        }
        release.prerelease = self.prerelease.unwrap_or(release.prerelease);
        release.updated_at_ns = cx.now_ns;
        save(cx.tx, &repo_id, &release)?;
        Ok(release)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
pub enum AssetSource {
    Uploaded { blob: ObjectId },
    Built { run: u64, job: String, path: RepoPath },
}

operation! {
    "release.add_asset" Put "/v1/repos/{org}/{repo}/release-assets/{name}"
    "Add a file to a draft release: one you uploaded, or one a job built"
    struct AddAsset {
        name: String,
        tag: String,
        from: AssetSource,
        #[serde(default = "plain_bytes")]
        content_type: String,
    }
    repo ManageReleases => Asset
}

fn plain_bytes() -> String {
    "application/octet-stream".to_string()
}

impl Run for AddAsset {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Asset, PlatformError> {
        check_asset_name(&self.name)?;
        let plain = self.content_type.contains('/')
            && self.content_type.bytes().all(|b| b.is_ascii_graphic() || b == b' ');
        if !plain || self.content_type.len() > 255 {
            return Err(PlatformError::Validation(format!(
                "'{}' is not a content type",
                self.content_type
            )));
        }
        let repo = cx.permit.target();
        let mut release = draft(cx.tx, &repo.id, &self.tag)?;
        if release.assets.len() >= MOST_ASSETS {
            return Err(PlatformError::Conflict(format!(
                "a release holds at most {MOST_ASSETS} files"
            )));
        }
        let blob = match &self.from {
            AssetSource::Uploaded { blob } => {
                if !in_pool(cx.tx, &repo.id, blob)? {
                    return Err(PlatformError::NotFound(format!("uploaded file {blob}")));
                }
                *blob
            }
            AssetSource::Built { run, job, path } => {
                let built = load_job(cx.tx, &repo.id, *run, job)?;
                if built.change != release.change {
                    return Err(PlatformError::Conflict(format!(
                        "run {run} built a different change"
                    )));
                }
                let output = built
                    .result
                    .into_iter()
                    .flat_map(|result| result.report.outputs)
                    .find(|output| output.path == *path)
                    .ok_or_else(|| PlatformError::NotFound(format!("output '{path}'")))?;
                output.blob
            }
        };
        let (digests, size) = cx.service.digests_of(&blob)?;
        let from_this_change = match builder_of(cx.tx, &repo.id, &blob)? {
            Some(by) => load_job(cx.tx, &repo.id, by.run, &by.job)?.change == release.change,
            None => false,
        };
        let provenance = if from_this_change {
            cx.service.build_statement(cx.tx, repo, &self.name, &blob, &digests)?
        } else {
            None
        };
        let asset = Asset {
            blob,
            size,
            digests,
            content_type: self.content_type.clone(),
            added_by: cx.actor().to_string(),
            added_at_ns: cx.now_ns,
            provenance,
        };
        release.assets.insert(self.name.clone(), asset.clone());
        release.updated_at_ns = cx.now_ns;
        save(cx.tx, &repo.id, &release)?;
        Ok(asset)
    }
}

operation! {
    "release.remove_asset" Delete "/v1/repos/{org}/{repo}/release-assets/{name}"
    "Take a file out of a draft release"
    struct RemoveAsset {
        name: String,
        tag: String,
    }
    repo ManageReleases => ()
}

impl Run for RemoveAsset {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let repo_id = cx.target().id.clone();
        let mut release = draft(cx.tx, &repo_id, &self.tag)?;
        if release.assets.remove(&self.name).is_none() {
            return Err(PlatformError::NotFound(format!("file '{}'", self.name)));
        }
        save(cx.tx, &repo_id, &release)
    }
}

operation! {
    "release.publish" Post "/v1/repos/{org}/{repo}/releases/{tag}/publish"
    "Publish a draft: tags the change for good and signs the list of files"
    struct PublishRelease { tag: String }
    repo ManageReleases => Release
}

impl Run for PublishRelease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Release, PlatformError> {
        let repo = cx.permit.target();
        let mut release = draft(cx.tx, &repo.id, &self.tag)?;
        for (name, asset) in &release.assets {
            if let Some(proof) = &asset.provenance {
                cx.service.check_statement(proof, name, &asset.digests)?;
            }
        }
        let tag_ref = format!("tags/{}", self.tag);
        match cx.tx.ref_target(&repo.id, &tag_ref)? {
            Some(target) if target == release.change => {}
            Some(_) => {
                return Err(PlatformError::Conflict(format!(
                    "tag '{}' already points to another change",
                    self.tag
                )));
            }
            None => {
                cx.tx.move_ref(RefCasRequest {
                    repo_ns: &repo.id,
                    ref_name: &tag_ref,
                    expected: None,
                    new_target: Some(release.change),
                    principal: cx.permit.actor(),
                    timestamp_ns: cx.now_ns,
                    reason: "release",
                })?;
            }
        }
        cx.tx.lock_ref(&repo.id, &tag_ref, "release")?;
        let content = Manifest {
            repo_id: repo.id.clone(),
            repo: repo.full_name(),
            tag: release.tag.clone(),
            change: release.change,
            prerelease: release.prerelease,
            published_by: cx.actor().to_string(),
            published_at_ns: cx.now_ns,
            assets: release
                .assets
                .iter()
                .map(|(name, asset)| {
                    let listed = ManifestAsset {
                        size: asset.size,
                        digests: asset.digests.clone(),
                    };
                    (name.clone(), listed)
                })
                .collect(),
        };
        let signature = cx.service.keys().sign(RELEASE_MANIFEST, &serde_json::to_vec(&content)?);
        release.published = Some(Signed { content, signature });
        release.updated_at_ns = cx.now_ns;
        save(cx.tx, &repo.id, &release)?;
        cx.emit(
            "release.published",
            json!({ "tag": release.tag, "change": release.change, "prerelease": release.prerelease }),
        )?;
        Ok(release)
    }
}

operation! {
    "release.yank" Post "/v1/repos/{org}/{repo}/releases/{tag}/yank"
    "Warn everyone not to use a published release; its files stay available"
    struct YankRelease {
        tag: String,
        reason: String,
        #[serde(default)]
        #[schemars(description = "Id of a security advisory")]
        advisory: Option<String>,
        #[serde(default)]
        #[schemars(description = "Tag of the release to use instead")]
        replacement: Option<String>,
    }
    repo ManageReleases => Release
}

impl Run for YankRelease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Release, PlatformError> {
        for text in [Some(&self.reason), self.advisory.as_ref()].into_iter().flatten() {
            validate_clean_text(text, LONGEST_REASON)?;
        }
        let repo_id = cx.target().id.clone();
        let mut release = load(cx.tx, &repo_id, &self.tag)?;
        if release.published.is_none() || release.yanked.is_some() {
            return Err(PlatformError::Conflict(
                "only a published release can be withdrawn, and only once".to_string(),
            ));
        }
        if let Some(other) = &self.replacement {
            let other = load(cx.tx, &repo_id, other)?;
            if other.published.is_none() || other.yanked.is_some() || other.tag == self.tag {
                return Err(PlatformError::Conflict(format!(
                    "'{}' is not a release people can use instead",
                    other.tag
                )));
            }
        }
        let content = Yank {
            repo_id: repo_id.clone(),
            tag: self.tag.clone(),
            change: release.change,
            reason: self.reason.clone(),
            advisory: self.advisory.clone(),
            replacement: self.replacement.clone(),
            by: cx.actor().to_string(),
            at_ns: cx.now_ns,
        };
        let signature = cx.service.keys().sign(YANK_NOTICE, &serde_json::to_vec(&content)?);
        release.yanked = Some(Signed { content, signature });
        save(cx.tx, &repo_id, &release)?;
        cx.emit("release.yanked", json!({ "tag": self.tag, "reason": self.reason }))?;
        Ok(release)
    }
}

fn may_see_drafts<A: Action>(permit: &Permit<A, RepoRef>) -> bool {
    permit.may(oaktree_auth::Permissions::RELEASES)
}

operation! {
    "release.get" Get "/v1/repos/{org}/{repo}/releases/{tag}"
    "Show a release; 'latest' is the newest one that isn't a prerelease or withdrawn"
    struct GetRelease { tag: String }
    repo ReadRepo => Release
}

impl Run for GetRelease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Release, PlatformError> {
        let repo_id = cx.target().id.clone();
        let missing = || PlatformError::NotFound(format!("release '{}'", self.tag));
        if self.tag == "latest" {
            let newest = cx.tx.list(PUBLISHED, &latest_lane(&repo_id), None, 1)?.pop();
            let (_, tag): (String, String) = newest.ok_or_else(missing)?;
            return load(cx.tx, &repo_id, &tag);
        }
        let release = load(cx.tx, &repo_id, &self.tag)?;
        if release.published.is_none() && !may_see_drafts(cx.permit) {
            return Err(missing());
        }
        Ok(release)
    }
}

operation! {
    "release.list" Get "/v1/repos/{org}/{repo}/releases" "List releases"
    struct ListReleases {
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
    }
    repo ReadRepo => Page<Release>
}

impl Run for ListReleases {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<Release>, PlatformError> {
        let prefix = format!("{}/", cx.target().id);
        let drafts = may_see_drafts(cx.permit);
        list_page(
            cx.tx,
            RELEASES,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |one: &Release| drafts || one.published.is_some(),
        )
    }
}

operation! {
    "release.delete" Delete "/v1/repos/{org}/{repo}/releases/{tag}" "Throw a draft release away"
    struct DeleteRelease { tag: String }
    repo ManageReleases => ()
}

impl Run for DeleteRelease {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let repo_id = cx.target().id.clone();
        draft(cx.tx, &repo_id, &self.tag)?;
        Ok(cx.tx.delete(RELEASES, &place(&repo_id, &self.tag))?)
    }
}

impl PlatformService {
    pub fn released_file(
        &self,
        tx: &mut Transaction,
        permit: &Permit<oaktree_auth::ReadRepo, RepoRef>,
        tag: &str,
        name: &str,
    ) -> Result<(Release, Asset), PlatformError> {
        let release = load(tx, &permit.target().id, tag)?;
        let missing = || PlatformError::NotFound(format!("file '{name}' of release '{tag}'"));
        if release.published.is_none() && !may_see_drafts(permit) {
            return Err(missing());
        }
        let asset = release.assets.get(name).cloned().ok_or_else(missing)?;
        Ok((release, asset))
    }
}
