use crate::job_cache::JobPlace;
use crate::operation::{Cx, Run};
use crate::pipelines::{Job, JobResult, load_job, load_run};
use crate::{PlatformError, PlatformService, operation};
use oaktree_auth::RepoRef;
use oaktree_crypto::{ContentDigests, ContentHasher, HybridSignature, ObjectId};
use oaktree_storage::Transaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const BUILT_BY: &str = "repo.built_by";
pub const BUILD_STATEMENT: &[u8] = b"oaktree.build.statement.v1";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SignedStatement {
    #[schemars(description = "An in-toto statement with a SLSA v1 build record")]
    pub statement: Value,
    pub signature: HybridSignature,
}

fn place(repo_id: &str, blob: &ObjectId) -> String {
    format!("{repo_id}/{}", blob.to_hex())
}

pub fn record_outputs(
    tx: &mut Transaction,
    repo_id: &str,
    job: &Job,
    result: &JobResult,
) -> Result<(), PlatformError> {
    if !job.trusted {
        return Ok(());
    }
    let built_by = JobPlace {
        run: job.run,
        job: job.name.clone(),
    };
    for output in &result.report.outputs {
        tx.put(BUILT_BY, &place(repo_id, &output.blob), &built_by)?;
    }
    Ok(())
}

pub fn builder_of(
    tx: &mut Transaction,
    repo_id: &str,
    blob: &ObjectId,
) -> Result<Option<JobPlace>, PlatformError> {
    Ok(tx.get(BUILT_BY, &place(repo_id, blob))?)
}

impl PlatformService {
    pub fn check_statement(
        &self,
        proof: &SignedStatement,
        name: &str,
        digests: &ContentDigests,
    ) -> Result<(), PlatformError> {
        let bad = |why: &str| {
            PlatformError::Conflict(format!(
                "the proof of who built '{name}' {why}; remove the file and add it again"
            ))
        };
        let bytes = serde_json::to_vec(&proof.statement)?;
        self.keys()
            .verify(BUILD_STATEMENT, &bytes, &proof.signature)
            .map_err(|_| bad("has no signature this server trusts"))?;
        if proof.statement["subject"] == json!([{ "name": name, "digest": digests }]) {
            Ok(())
        } else {
            Err(bad("is about another file"))
        }
    }

    pub fn digests_of(&self, blob: &ObjectId) -> Result<(ContentDigests, u64), PlatformError> {
        let mut hasher = ContentHasher::default();
        let size = self.cas().read_blob(blob, &mut |part| hasher.update(part))?;
        Ok((hasher.finish(), size))
    }

    pub fn build_statement(
        &self,
        tx: &mut Transaction,
        repo: &RepoRef,
        name: &str,
        blob: &ObjectId,
        digests: &ContentDigests,
    ) -> Result<Option<SignedStatement>, PlatformError> {
        let Some(built_by) = builder_of(tx, &repo.id, blob)? else {
            return Ok(None);
        };
        let run = load_run(tx, &repo.id, built_by.run)?;
        let job = load_job(tx, &repo.id, built_by.run, &built_by.job)?;
        let Some(result) = &job.result else {
            return Ok(None);
        };
        let server = &self.settings().public_url;
        let source = format!("{server}/{}", repo.full_name());
        let statement = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{ "name": name, "digest": digests }],
            "predicate": {
                "buildDefinition": {
                    "buildType": format!("{server}/build-types/pipeline/v1"),
                    "externalParameters": {
                        "source": source,
                        "branch": run.branch,
                        "pipeline": run.pipeline,
                        "job": job.name,
                    },
                    "internalParameters": { "steps": job.spec },
                    "resolvedDependencies": [{
                        "uri": source,
                        "digest": { "oakChange": job.change, "oakTree": job.tree },
                    }],
                },
                "runDetails": {
                    "builder": { "id": format!("{server}/runners/{}", result.runner) },
                    "metadata": {
                        "invocationId": format!("{source}/runs/{}/{}/{}", job.run, job.name, job.attempt),
                        "finishedOn": result.finished_at_ns,
                    },
                },
            },
        });
        let signature = self.keys().sign(BUILD_STATEMENT, &serde_json::to_vec(&statement)?);
        Ok(Some(SignedStatement {
            statement,
            signature,
        }))
    }
}

operation! {
    "provenance.get" Get "/v1/repos/{org}/{repo}/provenance/{blob}"
    "Get signed proof of which job built a file, from which change"
    struct GetProvenance {
        blob: ObjectId,
        #[serde(default)]
        #[schemars(description = "The file name to put in the statement")]
        name: Option<String>,
    }
    repo ReadRepo => SignedStatement
}

impl Run for GetProvenance {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<SignedStatement, PlatformError> {
        let missing = || PlatformError::NotFound(format!("a trusted build of {}", self.blob));
        let repo = cx.permit.target();
        if builder_of(cx.tx, &repo.id, &self.blob)?.is_none() {
            return Err(missing());
        }
        let name = self.name.clone().unwrap_or_else(|| self.blob.to_hex());
        let (digests, _) = cx.service.digests_of(&self.blob)?;
        cx.service
            .build_statement(cx.tx, repo, &name, &self.blob, &digests)?
            .ok_or_else(missing)
    }
}
