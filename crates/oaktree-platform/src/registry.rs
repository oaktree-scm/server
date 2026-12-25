use crate::operation::Entry;
use std::sync::LazyLock;

macro_rules! entry {
    (signed_in $operation:ty) => {
        Entry::signed_in::<$operation>()
    };
    (anyone $operation:ty) => {
        Entry::anyone::<$operation>()
    };
}

macro_rules! serve {
    ($($who:ident $module:ident :: $operation:ident),+ $(,)?) => {
        vec![$(entry!($who oaktree_api::$module::$operation)),+]
    };
}

static ENTRIES: LazyLock<Vec<Entry>> = LazyLock::new(|| {
    let mut entries = oaktree_api::every_operation!(serve);
    entries.sort_by_key(|entry| entry.spec.name);
    entries
});

pub fn entries() -> &'static [Entry] {
    &ENTRIES
}

pub fn find(name: &str) -> Option<&'static Entry> {
    ENTRIES
        .binary_search_by_key(&name, |entry| entry.spec.name)
        .ok()
        .map(|index| &ENTRIES[index])
}
