pub struct Topic {
    pub name: &'static str,
    pub text: &'static str,
}

macro_rules! topics {
    ($($name:literal),* $(,)?) => {
        pub const TOPICS: &[Topic] = &[$(Topic {
            name: $name,
            text: include_str!(concat!("../guide/", $name, ".md")),
        }),*];
    };
}

topics![
    "start",
    "cluster",
    "upgrades",
    "backups",
    "monitoring",
    "errors",
    "disk",
    "damage",
    "certificates",
    "runners",
    "caches",
    "queue",
    "people",
];

impl Topic {
    pub fn title(&self) -> &'static str {
        self.text.lines().next().unwrap_or_default().trim_start_matches("# ")
    }
}

pub fn topic(name: &str) -> Option<&'static Topic> {
    TOPICS.iter().find(|topic| topic.name == name)
}

pub fn contents() -> String {
    let lines = TOPICS.iter().map(|topic| format!("{:14}{}", topic.name, topic.title()));
    format!("{}\n\nnext: oak-server guide <topic>\n", lines.collect::<Vec<_>>().join("\n"))
}
