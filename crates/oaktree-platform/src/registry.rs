use crate::operation::Entry;
use std::sync::LazyLock;

macro_rules! serve {
    ($($who:ident $module:ident :: $operation:ident),+ $(,)?) => {
        vec![$(Entry::$who::<crate::$module::$operation>()),+]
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
