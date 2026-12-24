use crate::{Any, Server, free_address};
use chrono::{DateTime, Utc};
use oaktree_server::backing::root_key;
use oaktree_server::backup::{open_vault, restore_backup};
use oaktree_server::config::{Backups, Bucketed, Config};
use oaktree_server::node::back_up_once;
use std::path::Path;
use std::sync::Arc;

pub fn backups_to(dir: Option<&Path>, bucket: Option<Bucketed>) -> Backups {
    Backups {
        dir: dir.map(Path::to_path_buf),
        bucket,
        every_minutes: 60,
        keep_hours: 48,
        keep_days: 30,
    }
}

impl Server {
    pub async fn back_up(&self, settings: &Backups) -> Any<(String, usize, usize)> {
        let vault = open_vault(settings).await?;
        let root = root_key(&self.node.app.config, false)?;
        let (service, settings) = (Arc::clone(&self.node.app.service), settings.clone());
        let done = tokio::task::spawn_blocking(move || {
            back_up_once(&service, vault.as_ref(), &root, &settings)
        });
        let (name, saved, _) = done.await??;
        if !saved.missing.is_empty() {
            return Err(format!("the backup lacks {:?}", saved.missing).into());
        }
        Ok((name, saved.new_pieces, saved.new_objects))
    }

    pub async fn restored(
        &self,
        settings: &Backups,
        until: Option<DateTime<Utc>>,
    ) -> Any<Self> {
        let vault = open_vault(settings).await?;
        let dir = tempfile::tempdir()?;
        let listen = free_address()?;
        let config = Config {
            data_dir: dir.path().join("server"),
            listen: vec![listen],
            root_key_file: Some(dir.path().join("root.key")),
            cluster: None,
            ..self.node.app.config.clone()
        };
        let kept = &self.node.app.config;
        let key = kept.root_key_file.clone().unwrap_or_else(|| kept.data_dir.join("root.key"));
        std::fs::copy(key, dir.path().join("root.key"))?;
        let root = root_key(&config, false)?;
        let own = config.clone();
        let done = tokio::task::spawn_blocking(move || {
            restore_backup(&own, vault.as_ref(), &root, None, until)
        });
        if done.await??.records == 0 {
            return Err("the backup was empty".into());
        }
        Self::open_in(dir, config).await
    }
}
