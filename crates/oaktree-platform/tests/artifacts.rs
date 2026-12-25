mod support;

use oaktree_crypto::{ObjectId, sha256_hex};
use oaktree_platform::ErrorKind;
use oaktree_platform::images::ImageName;
use oaktree_platform::provenance::{BUILD_STATEMENT, SignedStatement};
use oaktree_platform::releases::{RELEASE_MANIFEST, Release};
use serde_json::{Value, json};
use support::runner::{report, runner};
use support::{Any, Person, TestResult, World, kind_of};

const PROJECT: &str = "[pipelines.build.jobs.pack]\nrun = ['make']\noutputs = ['app']\n";

fn at(extra: Value) -> Value {
    let mut all = json!({ "org": "acme", "repo": "app" });
    if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
        all.extend(extra);
    }
    all
}

fn start(visibility: &str) -> Any<(World, Person, Person)> {
    let world = World::new()?;
    let ana = world.person("ana")?;
    let eve = world.person("eve")?;
    world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
    let repo = json!({ "org": "acme", "name": "app", "visibility": visibility });
    world.call(&ana, "repo.create", repo)?;
    Ok((world, ana, eve))
}

fn landed(world: &World, who: &Person, parent: Option<ObjectId>, message: &str) -> Any<ObjectId> {
    let files = [("oak.toml", Some(PROJECT)), ("src/a.txt", Some(message))];
    let change = world.change_saying(who, "acme", "app", parent, &files, message)?;
    world.call(who, "change.land", at(json!({ "branch": "main", "changes": [change] })))?;
    Ok(change)
}

#[test]
fn a_release_is_signed_locked_and_shows_who_built_it() -> TestResult {
    let (world, ana, eve) = start("public")?;
    let one = landed(&world, &ana, None, "Add the app")?;
    let worker = runner(&world, &ana, "w", false)?;
    let job = worker.need(&world)?;
    let blob = world.upload_blob(&world.caller(&job.token.token)?, "acme", "app", b"binary")?;
    let mut done = report(0);
    let output = json!({ "path": "app", "blob": blob, "size": 6 });
    done.outputs.push(serde_json::from_value(output)?);
    worker.finish(&world, &job, &done, &worker.who.key)?;

    world.call(&ana, "release.create", at(json!({ "tag": "v1.0.0" })))?;
    let tag = at(json!({ "tag": "v1.0.0" }));
    let hidden = world.call(&eve, "release.get", tag.clone());
    assert_eq!(kind_of(hidden), Some(ErrorKind::NotFound));
    let built = json!({ "run": 1, "job": "pack", "path": "app" });
    let add = at(json!({ "tag": "v1.0.0", "name": "app-linux", "from": built }));
    let asset = world.call(&ana, "release.add_asset", add.clone())?;
    assert_eq!(asset["digests"]["sha256"], sha256_hex(b"binary"));
    let proof: SignedStatement = serde_json::from_value(asset["provenance"].clone())?;
    let bytes = serde_json::to_vec(&proof.statement)?;
    world.service.keys().verify(BUILD_STATEMENT, &bytes, &proof.signature)?;
    let taken = at(json!({
        "tag": "v1.0.0", "name": "x", "from": { "blob": ObjectId::ZERO },
    }));
    assert_eq!(kind_of(world.call(&ana, "release.add_asset", taken)), Some(ErrorKind::NotFound));
    assert!(world.call(&eve, "release.publish", tag.clone()).is_err());

    let held: Vec<(String, Value)> =
        world.service.catalog().look(|tx| tx.list("repo.releases", "", None, 10))?;
    let (place, draft) = held.into_iter().next().ok_or("no draft")?;
    let keep = |release: &Value| {
        world.service.catalog().transact(|tx| tx.put("repo.releases", &place, release))
    };
    for (field, value) in [
        ("/assets/app-linux/provenance/statement/subject/0/name", json!("other")),
        ("/assets/app-linux/digests/sha256", json!(sha256_hex(b"swapped"))),
    ] {
        let mut forged = draft.clone();
        *forged.pointer_mut(field).ok_or(field)? = value;
        keep(&forged)?;
        let refused = world.call(&ana, "release.publish", tag.clone());
        assert_eq!(kind_of(refused), Some(ErrorKind::Conflict), "{field}");
    }
    keep(&draft)?;

    let published = world.call(&ana, "release.publish", tag.clone())?;
    let release: Release = serde_json::from_value(published)?;
    let signed = release.published.ok_or("not signed")?;
    let bytes = serde_json::to_vec(&signed.content)?;
    world.service.keys().verify(RELEASE_MANIFEST, &bytes, &signed.signature)?;
    assert_eq!(kind_of(world.call(&ana, "release.add_asset", add)), Some(ErrorKind::Conflict));

    let two = landed(&world, &ana, Some(one), "Fix a crash\n\nFixes #1")?;
    let moved = at(json!({ "name": "tags/v1.0.0", "target": two, "expected": one }));
    assert_eq!(kind_of(world.call(&ana, "ref.set", moved)), Some(ErrorKind::Forbidden));
    let next = world.call(&ana, "release.create", at(json!({ "tag": "v1.1.0" })))?;
    let notes = next["notes"].as_str().unwrap_or_default();
    assert!(notes.contains("since v1.0.0") && notes.contains("## Fixes"), "{notes}");
    assert!(!notes.contains("Add the app"), "{notes}");
    world.call(&ana, "release.publish", at(json!({ "tag": "v1.1.0" })))?;

    let latest = at(json!({ "tag": "latest" }));
    assert_eq!(world.call(&eve, "release.get", latest.clone())?["tag"], "v1.1.0");
    let yank = at(json!({ "tag": "v1.1.0", "reason": "broken", "replacement": "v1.0.0" }));
    world.call(&ana, "release.yank", yank)?;
    assert_eq!(world.call(&eve, "release.get", latest)?["tag"], "v1.0.0");
    Ok(())
}

struct Registry<'a> {
    world: &'a World,
    who: &'a Person,
}

const NAME: ImageName<'_> = ImageName {
    org: "acme",
    repo: "app",
    image: "main",
};

impl Registry<'_> {
    fn push(&self, parts: &[&[u8]]) -> Any<String> {
        let service = &self.world.service;
        let caller = &self.who.caller;
        let id = service.start_image_upload(caller, NAME, self.world.now())?;
        let mut size = 0;
        for part in parts {
            size = service.append_image_upload(caller, NAME, &id, size, part, self.world.now())?;
        }
        let digest = format!("sha256:{}", sha256_hex(&parts.concat()));
        let now = self.world.now();
        Ok(service.finish_image_upload(caller, NAME, &id, &digest, now)?.digest)
    }
}

#[test]
fn images_are_checked_before_they_are_accepted() -> TestResult {
    let (world, ana, eve) = start("private")?;
    let service = &world.service;
    let registry = Registry { world: &world, who: &ana };
    let layer = registry.push(&[b"layer one ", b"and the rest"])?;
    let config = registry.push(&[b"{}"])?;
    let manifest = |layer: &str, size: usize| {
        json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "x/config", "digest": config, "size": 2 },
            "layers": [{ "mediaType": "x/layer", "digest": layer, "size": size }],
        })
        .to_string()
    };
    let absent = format!("sha256:{}", "0".repeat(64));
    let push = |tag: &str, raw: &str| {
        service.put_image_manifest(&ana.caller, NAME, tag, None, raw.as_bytes(), world.now())
    };
    assert_eq!(kind_of(push("v1", &manifest(&absent, 5))), Some(ErrorKind::Invalid));
    assert_eq!(kind_of(push("v1", &manifest(&layer, 5))), Some(ErrorKind::Invalid));
    let good = manifest(&layer, 22);
    let image = push("v1", &good)?;
    assert_eq!(kind_of(push(&absent, &good)), Some(ErrorKind::Invalid));

    let (found, raw) = service.image_manifest(&ana.caller, NAME, "v1", world.now())?;
    assert_eq!((found.digest, raw), (image.digest.clone(), good.into_bytes()));
    let blob = service.image_blob(&ana.caller, NAME, &layer, world.now())?;
    assert_eq!((blob.size, blob.parts.len()), (22, 2));
    let stranger = service.image_manifest(&eve.caller, NAME, "v1", world.now());
    assert_eq!(kind_of(stranger.map(|_| ())), Some(ErrorKind::NotFound));
    let stranger = service.start_image_upload(&eve.caller, NAME, world.now());
    assert_eq!(kind_of(stranger), Some(ErrorKind::NotFound));

    let id = service.start_image_upload(&ana.caller, NAME, world.now())?;
    service.append_image_upload(&ana.caller, NAME, &id, 0, b"abc", world.now())?;
    let skipped = service.append_image_upload(&ana.caller, NAME, &id, 9, b"def", world.now());
    assert_eq!(kind_of(skipped), Some(ErrorKind::Conflict));
    let wrong = service.finish_image_upload(&ana.caller, NAME, &id, &layer, world.now());
    assert_eq!(kind_of(wrong), Some(ErrorKind::Invalid));

    let note = json!({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "x/sbom",
        "config": { "mediaType": "x/config", "digest": config, "size": 2 }, "layers": [],
        "subject": { "mediaType": "x", "digest": image.digest, "size": image.size },
    });
    push("sbom", &note.to_string())?;
    let about =
        service.image_referrers(&ana.caller, NAME, &image.digest, Some("x/sbom"), world.now())?;
    assert_eq!(about["manifests"].as_array().map(Vec::len), Some(1));

    let used = at(json!({ "reference": image.digest }));
    let refused = world.call(&ana, "image.delete", used.clone());
    assert_eq!(kind_of(refused), Some(ErrorKind::Conflict));
    world.call(&ana, "image.delete", at(json!({ "reference": "v1" })))?;
    world.call(&ana, "image.delete", used)?;
    Ok(())
}

#[test]
fn a_layer_is_shared_with_another_image_only_by_who_may_read_it() -> TestResult {
    let (world, ana, eve) = start("private")?;
    let (world, ana, eve) = (&world, &ana, &eve);
    let (service, now) = (&world.service, world.now());
    let registry = Registry { world, who: ana };
    let layer = registry.push(&[b"layer one"])?;
    world.call(ana, "repo.create", json!({ "org": "ana", "name": "other" }))?;
    let other = ImageName { org: "ana", repo: "other", image: "web" };
    assert!(!service.mount_image_blob(&ana.caller, other, NAME, &sha256_hex(b"absent"), now).unwrap_or(false));
    assert!(service.image_blob(&ana.caller, other, &layer, now).is_err());
    assert!(service.mount_image_blob(&ana.caller, other, NAME, &layer, now)?);
    assert_eq!(service.image_blob(&ana.caller, other, &layer, now)?.size, 9);

    world.call(eve, "repo.create", json!({ "org": "eve", "name": "own" }))?;
    let own = ImageName { org: "eve", repo: "own", image: "web" };
    assert!(!service.mount_image_blob(&eve.caller, own, NAME, &layer, now)?);
    assert!(service.image_blob(&eve.caller, own, &layer, now).is_err(), "a private layer was taken");
    assert!(service.mount_image_blob(&eve.caller, NAME, own, &layer, now).is_err());

    let id = service.start_image_upload(&ana.caller, NAME, now)?;
    service.append_image_upload(&ana.caller, NAME, &id, 0, b"abc", now)?;
    assert!(service.cancel_image_upload(&eve.caller, NAME, &id, now).is_err());
    assert_eq!(service.image_upload_size(&ana.caller, NAME, &id, now)?, 3);
    service.cancel_image_upload(&ana.caller, NAME, &id, now)?;
    assert!(service.image_upload_size(&ana.caller, NAME, &id, now).is_err());
    Ok(())
}
