use crate::objects::{KEPT, POOL};
use crate::{PlatformError, PlatformService};
use oaktree_crypto::ObjectId;
use oaktree_derive::ancestry::LINKS;
use oaktree_storage::{Collected, DERIVED, DerivedSlot, parse_object_id};
use std::collections::HashSet;
use std::time::Duration;

const DELETE_AT_ONCE: usize = 100;

fn last_id(key: &str) -> Result<ObjectId, PlatformError> {
    Ok(key.rsplit(['/', '\0']).next().unwrap_or(key).parse::<ObjectId>()?)
}

fn subject_of(derived: &str) -> Result<ObjectId, PlatformError> {
    Ok(derived.split('\0').nth(2).unwrap_or(derived).parse::<ObjectId>()?)
}

impl PlatformService {
    fn subjects_nobody_has(&self) -> Result<HashSet<ObjectId>, PlatformError> {
        let mut subjects = HashSet::new();
        self.catalog().visit(&format!("{DERIVED}\0"), |key, _| {
            subjects.insert(subject_of(key)?);
            Ok::<_, PlatformError>(())
        })?;
        self.catalog().visit(&format!("{POOL}\0"), |key, _| {
            subjects.remove(&last_id(key)?);
            Ok::<_, PlatformError>(())
        })?;
        Ok(subjects)
    }

    pub fn unreferenced(
        &self,
        mut among: HashSet<ObjectId>,
    ) -> Result<HashSet<ObjectId>, PlatformError> {
        let gone = self.subjects_nobody_has()?;
        let mut over = Vec::new();
        self.catalog().visit(&format!("{DERIVED}\0"), |key, value| {
            if gone.contains(&subject_of(key)?) {
                over.push(key.to_string());
            } else {
                among.remove(&parse_object_id(value)?);
            }
            Ok::<_, PlatformError>(())
        })?;
        self.catalog().visit(&format!("{LINKS}\0"), |key, _| {
            if gone.contains(&last_id(key)?) {
                over.push(key.to_string());
            }
            Ok::<_, PlatformError>(())
        })?;
        for part in over.chunks(DELETE_AT_ONCE) {
            self.catalog().transact(|tx| {
                part.iter().for_each(|key| tx.write_raw(key.clone(), None));
                Ok::<_, PlatformError>(())
            })?;
        }
        for space in [POOL, KEPT] {
            self.catalog().visit(&format!("{space}\0"), |key, _| {
                among.remove(&last_id(key)?);
                Ok::<_, PlatformError>(())
            })?;
        }
        Ok(among)
    }

    pub fn remove_unused_objects(&self, grace: Duration) -> Result<Collected, PlatformError> {
        let cas = self.cas();
        let held = cas.ids();
        let mut unwanted: HashSet<ObjectId> = cas.spares(&held)?.into_iter().collect();
        unwanted.extend(self.unreferenced(held.into_iter().collect())?);
        Ok(cas.collect(&unwanted, grace)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Worth {
    Saving,
    SavingWith(ObjectId),
    Nothing,
}

pub fn worth_saving(key: &str, value: &[u8]) -> Result<Worth, PlatformError> {
    let (space, rest) = key.split_once('\0').unwrap_or((key, ""));
    match space {
        POOL | KEPT => Ok(Worth::SavingWith(last_id(key)?)),
        DERIVED if rest.split('\0').next() == Some(DerivedSlot::TreeManifest.key_prefix()) => {
            Ok(Worth::SavingWith(parse_object_id(value)?))
        }
        DERIVED => Ok(Worth::Nothing),
        _ => Ok(Worth::Saving),
    }
}
