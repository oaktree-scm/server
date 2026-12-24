mod support;

use oaktree_auth::{Caller, Permissions};
use oaktree_crypto::HybridKeypair;
use oaktree_platform::operation::{Options, Requester};
use oaktree_platform::orgs::Role;
use oaktree_platform::{ErrorKind, registry};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use support::{Any, TestResult, World};

fn sample(root: &Value, schema: &Value, name: &str, depth: usize) -> Value {
    if depth > 12 {
        return Value::Null;
    }
    if name == "public_key" {
        return HybridKeypair::generate().map_or(Value::Null, |key| json!(key.public_key()));
    }
    if let Some(target) = schema.get("$ref").and_then(Value::as_str) {
        let held = target.strip_prefix('#').and_then(|place| root.pointer(place));
        return held.map_or(Value::Null, |held| sample(root, held, name, depth + 1));
    }
    if let Some(value) = schema.get("const") {
        return value.clone();
    }
    if let Some(first) = schema.pointer("/enum/0") {
        return first.clone();
    }
    for choice in ["anyOf", "oneOf", "allOf"] {
        if let Some(first) = schema.pointer(&format!("/{choice}/0")) {
            return sample(root, first, name, depth + 1);
        }
    }
    let kind = match schema.get("type") {
        Some(Value::Array(kinds)) => kinds.first().and_then(Value::as_str),
        Some(kind) => kind.as_str(),
        None => None,
    };
    match kind {
        Some("object") => {
            let mut made = Map::new();
            let needed = schema.get("required").and_then(Value::as_array);
            for field in needed.into_iter().flatten().filter_map(Value::as_str) {
                let own = schema.pointer("/properties").and_then(|all| all.get(field));
                made.insert(field.to_string(), sample(root, own.unwrap_or(&Value::Null), field, depth + 1));
            }
            Value::Object(made)
        }
        Some("array") => {
            let least = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0) as usize;
            let item = schema.get("items").or(schema.pointer("/prefixItems/0"));
            let item = item.map_or(Value::Null, |item| sample(root, item, name, depth + 1));
            Value::Array(vec![item; least])
        }
        Some("integer" | "number") => schema.get("minimum").cloned().unwrap_or(json!(1)),
        Some("boolean") => json!(false),
        _ => text_for(schema, name),
    }
}

fn text_for(schema: &Value, name: &str) -> Value {
    let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or_default();
    match name {
        _ if pattern.contains("64") => json!("0".repeat(64)),
        "blob" | "change" | "head" | "winner" | "tree" => json!("0".repeat(64)),
        "key_id" => json!("0".repeat(32)),
        "version" => json!("1.0.0"),
        "issuer" | "url" => json!("https://example.com"),
        _ => json!("x"),
    }
}

struct Seen {
    who: &'static str,
    caller: Option<Caller>,
    repo: Permissions,
    org: Permissions,
}

fn refused(kind: Option<ErrorKind>) -> bool {
    matches!(kind, Some(ErrorKind::Forbidden | ErrorKind::Unauthenticated))
}

#[test]
fn every_operation_is_closed_to_everyone_it_should_be() -> TestResult {
    let world = World::new()?;
    let olga = world.admin("olga")?;
    let people = ["owner", "stranger", "reader", "writer", "maintainer"];
    let people: Vec<_> =
        people.into_iter().map(|name| world.person(name)).collect::<Any<Vec<_>>>()?;
    let [owner, stranger, reader, writer, maintainer] = people.as_slice() else {
        return Err("people are missing".into());
    };
    world.call(owner, "org.create", json!({ "slug": "acme" }))?;
    world.call(owner, "repo.create", json!({ "org": "acme", "name": "app" }))?;
    let roles = [(reader, Role::Read), (writer, Role::Write), (maintainer, Role::Maintainer)];
    for (person, role) in roles {
        let set = json!({ "org": "acme", "repo": "app", "account": person.name, "role": role });
        world.call(owner, "collaborator.set", set)?;
    }
    let none = Permissions::NONE;
    let seen = |who, caller: &Caller, repo: Permissions, org: Permissions| Seen {
        who,
        caller: Some(caller.clone()),
        repo,
        org,
    };
    let everyone = [
        Seen { who: "nobody", caller: None, repo: none, org: none },
        seen("stranger", &stranger.caller, none, none),
        seen("operator", &olga.caller, none, none),
        seen("reader", &reader.caller, Role::Read.permissions(), none),
        seen("writer", &writer.caller, Role::Write.permissions(), none),
        seen("maintainer", &maintainer.caller, Role::Maintainer.permissions(), none),
    ];
    let (mut checked, mut unreadable) = (0, Vec::new());
    let mut wrong = BTreeSet::new();
    for entry in registry::entries() {
        let Some(permission) = &entry.permission else {
            continue;
        };
        let needed = permission
            .split(", ")
            .filter_map(Permissions::parse)
            .fold(Permissions::NONE, Permissions::union);
        let schema = entry.input_schema();
        let Value::Object(mut input) = sample(&schema, &schema, "", 0) else {
            return Err(format!("{} takes no object", entry.spec.name).into());
        };
        let is_repo = entry.scope == "repository";
        let is_org = entry.scope == "organization";
        if schema.pointer("/properties/org").is_some() {
            input.insert("org".to_string(), json!("acme"));
        }
        if is_repo {
            input.insert("repo".to_string(), json!("app"));
        }
        let options = Options {
            dry_run: true,
            idempotency_key: None,
        };
        for Seen { who, caller, repo, org } in &everyone {
            let peer = "192.0.2.1";
            let requester = match caller {
                Some(caller) => Requester::SignedIn(caller),
                None => Requester::Anyone(peer),
            };
            let result =
                entry.invoke(&world.service, requester, input.clone(), &options, world.now());
            let kind = result.as_ref().err().map(|error| error.kind());
            let name = entry.spec.name;
            if *who == "nobody" {
                if kind != Some(ErrorKind::Unauthenticated) {
                    wrong.insert(format!("{name}: nobody got {kind:?}"));
                }
                continue;
            }
            if let Err(error) = &result
                && [" field", "invalid type", "invalid value", "unknown variant", "hex", "base64"]
                    .iter()
                    .any(|part| error.to_string().contains(part))
            {
                unreadable.push(format!("{name}: {error}"));
                break;
            }
            checked += 1;
            let held = if is_repo {
                *repo
            } else if is_org {
                *org
            } else {
                continue;
            };
            let expected = if held.is_empty() {
                kind == Some(ErrorKind::NotFound)
            } else if held.contains(needed) {
                kind != Some(ErrorKind::Unauthenticated)
            } else {
                kind == Some(ErrorKind::Forbidden)
            };
            if !expected {
                let shown = result.err().map(|e| e.to_string());
                wrong.insert(format!("{name}: {who} got {kind:?} {shown:?}"));
            }
        }
        if entry.scope == "installation" {
            let as_owner = Requester::SignedIn(&owner.caller);
            let result = entry.invoke(&world.service, as_owner, input, &options, world.now());
            if !refused(result.err().map(|error| error.kind())) {
                wrong.insert(format!("{}: an ordinary account got in", entry.spec.name));
            }
        }
    }
    assert!(unreadable.is_empty(), "samples to fix: {unreadable:#?}");
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(checked > 700, "only {checked} combinations were checked");
    Ok(())
}

fn fill(root: &Value, schema: &Value, name: &str, extreme: usize, depth: usize) -> Value {
    let numbers = [
        json!(0),
        json!(-1),
        json!(i64::MAX),
        json!(i64::MIN),
        json!(u64::MAX),
        json!(10_000_000_000_i64),
        json!(1e300),
    ];
    const TEXTS: [&str; 6] = ["", "\0", "../../etc", "a\u{202e}b", "heads/../x", "-9e999"];
    let target = schema.get("$ref").and_then(Value::as_str).and_then(|t| t.strip_prefix('#'));
    if let Some(held) = target.and_then(|place| root.pointer(place)).filter(|_| depth < 8) {
        return fill(root, held, name, extreme, depth + 1);
    }
    let kinds = match schema.get("type") {
        Some(Value::Array(kinds)) => kinds.clone(),
        Some(kind) => vec![kind.clone()],
        None => Vec::new(),
    };
    let choices = schema.get("anyOf").or(schema.get("oneOf")).and_then(Value::as_array);
    match kinds.first().and_then(Value::as_str) {
        Some("integer" | "number") => numbers[extreme % numbers.len()].clone(),
        Some("string") if extreme % 7 == 6 => json!("x".repeat(70_000)),
        Some("string") => json!(TEXTS[extreme % 7 % TEXTS.len()]),
        Some("boolean") => json!(extreme.is_multiple_of(2)),
        Some("array") => {
            let item = schema.get("items").unwrap_or(&Value::Null);
            let count = [0, 1, 300][extreme % 3];
            Value::Array(vec![fill(root, item, name, extreme, depth + 1); count])
        }
        Some("object") => {
            let fields = schema.get("properties").and_then(Value::as_object);
            let filled = fields.into_iter().flatten().filter(|_| depth < 8).map(|(name, own)| {
                (name.clone(), fill(root, own, name, extreme, depth + 1))
            });
            Value::Object(filled.collect())
        }
        _ => match choices.filter(|choices| !choices.is_empty() && depth < 8) {
            Some(choices) => {
                fill(root, &choices[extreme % choices.len()], name, extreme, depth + 1)
            }
            None => sample(root, schema, name, depth),
        },
    }
}

#[test]
fn no_input_is_too_strange_for_an_operation() -> TestResult {
    let world = World::new()?;
    let _olga = world.admin("olga")?;
    let ana = world.person("ana")?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
    let files = [("oak.toml", Some("")), ("src/a", Some("text\n"))];
    let change = world.change(&ana, "ana", "app", None, &files)?;
    let land = json!({ "org": "ana", "repo": "app", "branch": "main", "changes": [change] });
    world.call(&ana, "change.land", land)?;
    let options = Options {
        dry_run: true,
        idempotency_key: None,
    };
    let (mut broken, mut answered) = (Vec::new(), 0usize);
    for entry in registry::entries() {
        let schema = entry.input_schema();
        let fields: Vec<String> = schema
            .get("properties")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(name, _)| name.clone())
            .collect();
        let Value::Object(mut plain) = sample(&schema, &schema, "", 0) else {
            return Err(format!("{} takes no object", entry.spec.name).into());
        };
        for (name, held) in [("org", "ana"), ("repo", "app"), ("revision", "main")] {
            if fields.iter().any(|field| field == name) {
                plain.insert(name.to_string(), json!(held));
            }
        }
        for field in &fields {
            let own = &schema["properties"][field.as_str()];
            for extreme in 0..12 {
                let mut input = plain.clone();
                input.insert(field.clone(), fill(&schema, own, field, extreme, 0));
                let requester = match entry.permission {
                    Some(_) => Requester::SignedIn(&ana.caller),
                    None => Requester::Anyone("192.0.2.1"),
                };
                let result =
                    entry.invoke(&world.service, requester, input, &options, world.now());
                match result {
                    Err(error) if error.kind() == ErrorKind::Internal => {
                        broken.push(format!("{} {field} #{extreme}: {error}", entry.spec.name));
                    }
                    Err(_) => {}
                    Ok(_) => answered += 1,
                }
            }
        }
    }
    broken.sort();
    broken.dedup();
    assert!(broken.is_empty(), "{} broken:\n{}", broken.len(), broken.join("\n"));
    assert!(answered > 100, "only {answered} inputs were taken");
    Ok(())
}

#[test]
fn no_text_is_kept_without_a_limit() -> TestResult {
    let world = World::new()?;
    let _olga = world.admin("olga")?;
    let ana = world.person("ana")?;
    world.call(&ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
    let change = world.change(&ana, "ana", "app", None, &[("src/a", Some("text\n"))])?;
    let land = json!({ "org": "ana", "repo": "app", "branch": "main", "changes": [change] });
    world.call(&ana, "change.land", land)?;
    let options = Options {
        dry_run: true,
        idempotency_key: None,
    };
    let mut taken = BTreeSet::new();
    for entry in registry::entries() {
        let schema = entry.input_schema();
        let Value::Object(mut plain) = sample(&schema, &schema, "", 0) else {
            return Err(format!("{} takes no object", entry.spec.name).into());
        };
        let fields = schema["properties"].as_object().cloned().unwrap_or_default();
        for (name, held) in [("org", "ana"), ("repo", "app"), ("revision", "main")] {
            if fields.contains_key(name) {
                plain.insert(name.to_string(), json!(held));
            }
        }
        for (field, own) in &fields {
            let is_kind = |schema: &Value, kind: &str| {
                let kinds = &schema["type"];
                *kinds == kind || kinds.as_array().is_some_and(|all| all.contains(&json!(kind)))
            };
            let is_list = is_kind(own, "array") && is_kind(&own["items"], "string");
            for (kind, text) in [("long", "x".repeat(300_000)), ("hidden", "a\u{202e}b".to_string())] {
                if !is_list && !is_kind(own, "string") {
                    continue;
                }
                let mut input = plain.clone();
                input.insert(field.clone(), if is_list { json!([text]) } else { json!(text) });
                let who = match entry.permission {
                    Some(_) => Requester::SignedIn(&ana.caller),
                    None => Requester::Anyone("192.0.2.1"),
                };
                let result = entry.invoke(&world.service, who, input, &options, world.now());
                let is_kept = result.is_ok_and(|done| done.value["status"] != "nothing_to_do");
                if is_kept && entry.spec.method.as_str() != "GET" {
                    taken.insert(format!("{} {field} {kind}", entry.spec.name));
                }
            }
        }
    }
    assert!(taken.is_empty(), "{taken:#?}");
    Ok(())
}
