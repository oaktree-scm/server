use super::{Any, Person, World};
use oaktree_auth::KeyProof;
use oaktree_crypto::{HybridKemKeypair, HybridKeypair};
use oaktree_platform::PlatformError;
use oaktree_platform::runners::{JOB_RECEIPT, JobReceipt, JobReport, LeasedJob, RUNNER_SIGN_IN};
use serde_json::{Map, Value, json};

pub struct TestRunner {
    pub who: Person,
    pub seal: HybridKemKeypair,
}

pub fn runner(world: &World, owner: &Person, name: &str, accepts_untrusted: bool) -> Any<TestRunner> {
    let more = json!({ "org": "acme", "accepts_untrusted": accepts_untrusted });
    set_up(world, owner, "runner.set", name, more)
}

pub fn hosted(world: &World, operator: &Person, name: &str) -> Any<TestRunner> {
    set_up(world, operator, "hosted_runner.set", name, json!({ "accepts_untrusted": true }))
}

fn set_up(world: &World, owner: &Person, how: &str, name: &str, more: Value) -> Any<TestRunner> {
    let key = HybridKeypair::generate()?;
    let mut input = more;
    input["name"] = json!(name);
    input["public_key"] = json!(key.public_key());
    let runner = world.call(owner, how, input)?;
    let id = runner["id"].as_str().unwrap_or_default();
    let proof = KeyProof::sign(RUNNER_SIGN_IN, id, &key, world.now())?;
    let mut input = Map::new();
    input.insert("proof".to_string(), serde_json::to_value(proof)?);
    let issued = world.call_public("runner.sign_in", input)?;
    let token = issued["token"].as_str().unwrap_or_default().to_string();
    Ok(TestRunner {
        who: Person {
            name: id.to_string(),
            caller: world.caller(&token)?,
            token,
            key,
        },
        seal: HybridKemKeypair::generate()?,
    })
}

impl TestRunner {
    pub fn lease(&self, world: &World) -> Any<Option<LeasedJob>> {
        let offer = json!({ "cpus": 8, "memory_mb": 8192, "isolates": true, "seal_to": self.seal.public_key() });
        Ok(serde_json::from_value(world.call(&self.who, "runner.lease", offer)?)?)
    }

    pub fn need(&self, world: &World) -> Any<LeasedJob> {
        self.lease(world)?.ok_or_else(|| "no job was waiting".into())
    }

    pub fn place(&self, leased: &LeasedJob) -> Value {
        json!({
            "repo_id": leased.repo_id, "run": leased.job.run,
            "job": leased.job.name, "lease": leased.lease,
        })
    }

    pub fn finish(
        &self,
        world: &World,
        leased: &LeasedJob,
        report: &JobReport,
        key: &HybridKeypair,
    ) -> Result<Value, PlatformError> {
        let receipt = JobReceipt {
            repo_id: &leased.repo_id,
            run: leased.job.run,
            job: &leased.job.name,
            attempt: leased.job.attempt,
            lease: &leased.lease,
            change: leased.job.change,
            tree: leased.job.tree,
            report,
        };
        let signature = key.sign(JOB_RECEIPT, &receipt.signing_bytes()?);
        world.call(
            &self.who,
            "runner.finish",
            json!({ "place": self.place(leased), "report": report, "signature": signature }),
        )
    }

    pub fn end(&self, world: &World, leased: &LeasedJob, exit_code: i32) -> Result<Value, PlatformError> {
        self.finish(world, leased, &report(exit_code), &self.who.key)
    }
}

pub fn report(exit_code: i32) -> JobReport {
    JobReport {
        exit_code,
        failure: None,
        duration_ms: 1200,
        cpu_ms: 900,
        highest_memory_mb: 64,
        outputs: Vec::new(),
        observed: None,
    }
}
