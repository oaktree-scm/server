use super::{Any, Person, World};
use oaktree_crypto::ObjectId;
use oaktree_platform::{PlatformError, Settings};
use serde_json::{Value, json};

pub struct Office {
    pub world: World,
    pub ana: Person,
    pub ben: Person,
    pub base: ObjectId,
}

pub fn at(extra: Value) -> Value {
    let mut all = json!({ "org": "acme", "repo": "app" });
    if let (Value::Object(all), Value::Object(extra)) = (&mut all, extra) {
        all.extend(extra);
    }
    all
}

pub fn items(list: &Value) -> &[Value] {
    list.as_array().map_or(&[], Vec::as_slice)
}

pub fn names<'a>(list: &'a Value, field: &str) -> Vec<&'a str> {
    items(list).iter().filter_map(|one| one[field].as_str()).collect()
}

impl Office {
    pub fn open(role: &str) -> Any<Self> {
        Self::with(role, Settings::default())
    }

    pub fn with(role: &str, settings: Settings) -> Any<Self> {
        let world = World::with(settings)?;
        let (ana, ben) = (world.person("ana")?, world.person("ben")?);
        world.call(&ana, "org.create", json!({ "slug": "acme" }))?;
        world.call(&ana, "repo.create", json!({ "org": "acme", "name": "app" }))?;
        let invite = json!({ "org": "acme", "account": "ben", "role": role });
        world.call(&ana, "member.set", invite)?;
        world.call(&ben, "invitation.answer", json!({ "from": "acme" }))?;
        let base = world.change(&ana, "acme", "app", None, &[("a.txt", Some("one\n"))])?;
        let office = Self { world, ana, ben, base };
        office.land(&office.ana, base)?;
        Ok(office)
    }

    pub fn change(&self, parent: ObjectId, files: &[(&str, Option<&str>)]) -> Any<ObjectId> {
        Ok(self.world.change(&self.ana, "acme", "app", Some(parent), files)?)
    }

    pub fn land(&self, who: &Person, change: ObjectId) -> Result<Value, PlatformError> {
        let land = at(json!({ "branch": "main", "changes": [change] }));
        self.world.call(who, "change.land", land)
    }

    pub fn ask(&self, name: &str, extra: Value) -> Result<Value, PlatformError> {
        self.world.call(&self.ana, name, at(extra))
    }

    pub fn read(&self, revision: &str, path: &str) -> Result<Value, PlatformError> {
        let found = self.ask("file.read", json!({ "revision": revision, "path": path }))?;
        Ok(found["text"].clone())
    }
}
