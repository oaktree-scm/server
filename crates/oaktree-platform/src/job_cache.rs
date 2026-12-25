use crate::PlatformError;
use crate::pipeline_spec::JobSpec;
use crate::runners::OutputFile;
use oaktree_core::RepoPath;
use oaktree_crypto::{HashDomain, ObjectId, hash_chunks};
use oaktree_derive::{DirEntry, TreeStager};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const RESULTS: &str = "repo.job_results";
const MOST_REMEMBERED: usize = 8;
const MOST_REMEMBERED_BYTES: usize = 32 << 20;
pub const MOST_OBSERVED: usize = 200_000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Observed {
    #[schemars(description = "Every path the job looked for, including ones that did not exist")]
    pub files: BTreeSet<RepoPath>,
    #[schemars(description = "Every directory the job listed; an empty string is the top")]
    pub directories: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobPlace {
    pub run: u64,
    pub job: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Remembered {
    source: JobPlace,
    tree: ObjectId,
    observed: Option<Fingerprints>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Fingerprints {
    files: BTreeMap<RepoPath, Option<ObjectId>>,
    directories: BTreeMap<String, Option<ObjectId>>,
}

fn file_print(
    stager: &TreeStager<'_>,
    tree: &ObjectId,
    path: &RepoPath,
) -> Result<Option<ObjectId>, PlatformError> {
    Ok(stager.entry_at(Some(tree), path.as_str())?.map(|entry| match entry {
        DirEntry::File(file) => hash_chunks(
            HashDomain::ActionCache,
            &[file.blob_id.as_bytes(), &[file.mode.to_tag()]],
        ),
        DirEntry::Subdir { .. } => hash_chunks(HashDomain::ActionCache, &[b"directory"]),
    }))
}

fn listing_print(
    stager: &TreeStager<'_>,
    tree: &ObjectId,
    directory: &str,
) -> Result<Option<ObjectId>, PlatformError> {
    let id = if directory.is_empty() {
        *tree
    } else {
        match stager.entry_at(Some(tree), directory)? {
            Some(DirEntry::Subdir { tree_id }) => tree_id,
            _ => return Ok(None),
        }
    };
    let mut listing = Vec::new();
    for (name, entry) in &stager.directory(&id)?.entries {
        listing.extend_from_slice(name.as_bytes());
        listing.push(0);
        listing.push(match entry {
            DirEntry::File(file) => file.mode.to_tag(),
            DirEntry::Subdir { .. } => u8::MAX,
        });
    }
    Ok(Some(hash_chunks(HashDomain::ActionCache, &[&listing])))
}

impl Fingerprints {
    fn take(
        stager: &TreeStager<'_>,
        tree: &ObjectId,
        observed: &Observed,
    ) -> Result<Self, PlatformError> {
        let files = observed
            .files
            .iter()
            .map(|path| Ok((path.clone(), file_print(stager, tree, path)?)))
            .collect::<Result<_, PlatformError>>()?;
        let directories = observed
            .directories
            .iter()
            .map(|path| Ok((path.clone(), listing_print(stager, tree, path)?)))
            .collect::<Result<_, PlatformError>>()?;
        Ok(Self { files, directories })
    }

    fn still_hold(&self, stager: &TreeStager<'_>, tree: &ObjectId) -> Result<bool, PlatformError> {
        for (path, print) in &self.directories {
            if listing_print(stager, tree, path)? != *print {
                return Ok(false);
            }
        }
        for (path, print) in &self.files {
            if file_print(stager, tree, path)? != *print {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub struct JobShape<'a> {
    pub repo_id: &'a str,
    pub pipeline: &'a str,
    pub job: &'a str,
    pub spec: &'a JobSpec,
    pub inputs: &'a [OutputFile],
    pub trusted: bool,
}

impl JobShape<'_> {
    fn place(&self) -> Result<String, PlatformError> {
        let digest = hash_chunks(
            HashDomain::ActionCache,
            &[
                &serde_json::to_vec(self.spec)?,
                &serde_json::to_vec(self.inputs)?,
                &[u8::from(self.trusted)],
            ],
        );
        Ok(format!(
            "{}/{}/{}/{}",
            self.repo_id,
            self.pipeline,
            self.job,
            digest.to_hex()
        ))
    }
}

pub fn find_identical(
    tx: &mut Transaction,
    stager: &TreeStager<'_>,
    shape: &JobShape<'_>,
    tree: &ObjectId,
) -> Result<Option<JobPlace>, PlatformError> {
    if !shape.spec.is_repeatable() {
        return Ok(None);
    }
    let known: Vec<Remembered> = tx.get(RESULTS, &shape.place()?)?.unwrap_or_default();
    for earlier in known {
        let same = earlier.tree == *tree
            || match &earlier.observed {
                Some(prints) => prints.still_hold(stager, tree)?,
                None => false,
            };
        if same {
            return Ok(Some(earlier.source));
        }
    }
    Ok(None)
}

pub fn remember(
    tx: &mut Transaction,
    stager: &TreeStager<'_>,
    shape: &JobShape<'_>,
    tree: &ObjectId,
    source: JobPlace,
    observed: Option<&Observed>,
) -> Result<(), PlatformError> {
    if !shape.spec.is_repeatable() {
        return Ok(());
    }
    let place = shape.place()?;
    let mut known: Vec<Remembered> = tx.get(RESULTS, &place)?.unwrap_or_default();
    let prints = observed.map(|observed| Fingerprints::take(stager, tree, observed)).transpose()?;
    let mut observed = None;
    if let Some(prints) = prints
        && serde_json::to_vec(&prints)?.len() <= MOST_REMEMBERED_BYTES
    {
        observed = Some(prints);
    }
    known.retain(|earlier| {
        earlier.tree != *tree && (observed.is_none() || earlier.observed != observed)
    });
    known.insert(
        0,
        Remembered {
            source,
            tree: *tree,
            observed,
        },
    );
    known.truncate(MOST_REMEMBERED);
    while known.len() > 1 && serde_json::to_vec(&known)?.len() > MOST_REMEMBERED_BYTES {
        known.pop();
    }
    Ok(tx.put(RESULTS, &place, &known)?)
}
