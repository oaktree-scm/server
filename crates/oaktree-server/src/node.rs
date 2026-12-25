use crate::acme::Keeper;
use crate::backing::{Backing, root_key};
use crate::backup::{Saved, Turn, Vault, open_vault, prune_backups, take_backup};
use crate::bucket::Bucket;
use crate::config::{Backups, Config, Tls};
use crate::gate::{App, scratch_dir};
use crate::listen::{self, Doors, Greeting};
use crate::routes::{private_router, router};
use crate::seats::Seats;
use crate::traces::Traces;
use crate::tls::{CertificateFiles, Certificates};
use crate::{ServerError, first_trouble, http3, now_ns};
use axum::Router;
use http::HeaderValue;
use oaktree_crypto::{RootKey, quic_server_config, server_config};
use oaktree_platform::PlatformService;
use oaktree_storage::{StorageError, write_private_file};
use oaktree_platform::maintenance::{CHORES, Pace, Who};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const LOOK_FOR_NEW_KEYS: Duration = Duration::from_secs(10);
const TURN_CHECK: Duration = Duration::from_secs(5);
const FIRST_RETRY: Duration = Duration::from_secs(10);
const LONGEST_RETRY: Duration = Duration::from_secs(600);
const OPERATOR_CODE: &str = "operator.code";

pub struct Node {
    pub app: Arc<App>,
    pub addresses: Vec<SocketAddr>,
    pub metrics_address: Option<SocketAddr>,
    pub operator_code: Option<PathBuf>,
    pub bucket: Option<Arc<Bucket>>,
    stop: watch::Sender<bool>,
    fronts: JoinSet<()>,
    background: JoinSet<()>,
}

fn file<T>(path: &Path, result: std::io::Result<T>) -> Result<T, ServerError> {
    result.map_err(|e| ServerError::File(path.to_path_buf(), e))
}

fn leave_operator_code(
    service: &PlatformService,
    data_dir: &Path,
) -> Result<Option<PathBuf>, ServerError> {
    let path = data_dir.join(OPERATOR_CODE);
    let issued = service.first_operator_code(now_ns())?;
    if path.exists() {
        file(&path, fs::remove_file(&path))?;
    }
    let Some(issued) = issued else {
        return Ok(None);
    };
    write_private_file(&path, format!("{}\n", issued.code).as_bytes())?;
    Ok(Some(path))
}

struct Fronts {
    tcp: Vec<TcpListener>,
    quic: Vec<quinn::Endpoint>,
}

async fn open_fronts(
    config: &Config,
    certificates: &Arc<Certificates>,
) -> Result<Fronts, ServerError> {
    let mut fronts = Fronts {
        tcp: Vec::new(),
        quic: Vec::new(),
    };
    for address in &config.listen {
        let listener = listen::bind(*address).await?;
        if config.http3 {
            let bound = listener.local_addr().map_err(|e| ServerError::Listen(*address, e))?;
            let resolver = Arc::clone(certificates);
            fronts.quic.push(http3::bind(bound, quic_server_config(resolver)?)?);
        }
        fronts.tcp.push(listener);
    }
    Ok(fronts)
}

fn start_chores(app: &Arc<App>, background: &mut JoinSet<()>) {
    for chore in CHORES.iter().flat_map(|chore| std::iter::repeat_n(chore, chore.at_once)) {
        let (app, name) = (Arc::clone(app), chore.name);
        background.spawn(async move {
            loop {
                tokio::time::sleep(chore.pace.period()).await;
                if chore.who == Who::OneNode && !app.does_shared_work() {
                    continue;
                }
                let service = Arc::clone(&app.service);
                let done = tokio::task::spawn_blocking(move || (chore.work)(&service, now_ns())).await;
                app.metrics.note_chore(name, matches!(done, Ok(Ok(_))), now_ns());
                match done {
                    Ok(Ok(0)) => {}
                    Ok(Ok(count)) => tracing::debug!(name, count, "did a chore"),
                    Ok(Err(error)) => tracing::error!(name, %error, "a chore failed"),
                    Err(error) => tracing::error!(name, %error, "a chore crashed"),
                }
            }
        });
    }
    let service = Arc::clone(&app.service);
    background.spawn(async move {
        loop {
            tokio::time::sleep(LOOK_FOR_NEW_KEYS).await;
            let service = Arc::clone(&service);
            match tokio::task::spawn_blocking(move || service.refresh_keys()).await {
                Ok(Ok(true)) => tracing::info!("loaded new signing keys"),
                Ok(Ok(false)) => {}
                Ok(Err(error)) => tracing::error!(%error, "could not look for new keys"),
                Err(error) => tracing::error!(%error, "looking for new keys crashed"),
            }
        }
    });
}

pub fn back_up_once(
    service: &PlatformService,
    vault: &dyn Vault,
    root: &RootKey,
    settings: &Backups,
) -> Result<(String, Saved, usize), ServerError> {
    let mut turn = Turn::new(Arc::clone(service.catalog()))?;
    let done = take_backup(service, vault, root, &mut turn).and_then(|(name, saved)| {
        Ok((name, saved, prune_backups(vault, root, settings, &mut turn)?))
    });
    turn.give_up()?;
    done
}

async fn back_up(app: Arc<App>, settings: Backups, root: Arc<RootKey>) {
    let every = Duration::from_secs(u64::from(settings.every_minutes.max(1)) * 60);
    let mut again = FIRST_RETRY;
    loop {
        if !app.does_shared_work() {
            tokio::time::sleep(TURN_CHECK).await;
            continue;
        }
        let (service, root, own) =
            (Arc::clone(&app.service), Arc::clone(&root), settings.clone());
        let done = match open_vault(&settings).await {
            Ok(vault) => tokio::task::spawn_blocking(move || {
                back_up_once(&service, vault.as_ref(), &root, &own)
            })
            .await,
            Err(error) => Ok(Err(error)),
        };
        match done {
            Ok(Ok((name, saved, pruned))) => {
                app.backed_up_at.store(now_ns(), Ordering::Relaxed);
                app.backup_misses.store(saved.missing.len() as u64, Ordering::Relaxed);
                tracing::info!(
                    name,
                    records = saved.records,
                    new_objects = saved.new_objects,
                    missing = saved.missing.len(),
                    pruned,
                    "took a backup"
                );
                again = FIRST_RETRY;
                tokio::time::sleep(every).await;
                continue;
            }
            Ok(Err(error)) => tracing::error!(%error, "a backup failed"),
            Err(error) => tracing::error!(%error, "a backup crashed"),
        }
        tokio::time::sleep(again.min(every)).await;
        again = (again * 2).min(LONGEST_RETRY);
    }
}

async fn tidy_bucket(app: Arc<App>, bucket: Arc<Bucket>) {
    loop {
        tokio::time::sleep(Pace::FourTimesADay.period()).await;
        if !app.does_shared_work() {
            continue;
        }
        let unreferenced = |among| {
            let service = Arc::clone(&app.service);
            async move {
                tokio::task::spawn_blocking(move || service.unreferenced(among))
                    .await
                    .map_err(|e| StorageError::StoreUnavailable(e.to_string()))?
            }
        };
        match bucket.tidy(now_ns(), unreferenced).await {
            Ok(tidied) => tracing::debug!(?tidied, "tidied the bucket"),
            Err(error) => tracing::error!(%error, "could not tidy the bucket"),
        }
    }
}

impl Node {
    pub async fn start(config: Config) -> Result<Self, ServerError> {
        let url = config.checked_public_url()?;
        let Backing { service, cluster, bucket } = Backing::open(&config).await?;
        let scratch = scratch_dir(&config);
        file(&scratch, fs::create_dir_all(&scratch))?;
        let (leaving, data_dir) = (Arc::clone(&service), config.data_dir.clone());
        let operator_code =
            tokio::task::spawn_blocking(move || leave_operator_code(&leaving, &data_dir))
                .await
                .map_err(|e| ServerError::Config(format!("starting crashed: {e}")))??;
        let name = url.host_str().unwrap_or("localhost");
        let mut background = JoinSet::new();
        let (certificates, challenges) = match &config.tls {
            Some(Tls::Acme(settings)) => {
                let catalog = Arc::clone(service.catalog());
                let keeper = Keeper::new(settings, &config, catalog, Arc::clone(service.keys()))?;
                let (certificates, challenges) = (Arc::default(), keeper.challenges());
                background.spawn(keeper.keep_fresh(Arc::clone(&certificates)));
                (certificates, Some(challenges))
            }
            other => {
                let (files, certificates) =
                    CertificateFiles::open(other.as_ref(), &config.data_dir, name)?;
                background.spawn(files.keep_fresh(Arc::clone(&certificates)));
                (certificates, None)
            }
        };
        let fronts = open_fronts(&config, &certificates).await?;
        let addresses: Vec<SocketAddr> =
            fronts.tcp.iter().filter_map(|listener| listener.local_addr().ok()).collect();
        let alt_svc = url
            .port_or_known_default()
            .filter(|_| config.http3)
            .and_then(|port| HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).ok());
        let (stop, draining) = watch::channel(false);
        let limits = &config.limits;
        let doors = Doors {
            all: Arc::new(Semaphore::new(limits.connections)),
            each: Seats::new(limits.connections_per_address),
            idle: Duration::from_secs(limits.idle_seconds),
            drain: Duration::from_secs(limits.drain_seconds),
            stalled: Duration::from_secs(limits.stalled_seconds),
            draining: draining.clone(),
        };
        let metrics_listen = config.metrics_listen;
        let (traces, sending) = Traces::start(config.traces.as_ref())?;
        if let Some(sending) = sending {
            background.spawn(sending);
        }
        let app = Arc::new(App::new(
            service,
            cluster,
            config,
            draining,
            alt_svc,
            Arc::clone(&certificates),
            traces,
        ));
        let public: Router = router(Arc::clone(&app));
        let mut own = Self {
            app: Arc::clone(&app),
            addresses,
            metrics_address: None,
            operator_code,
            bucket: bucket.clone(),
            stop,
            fronts: JoinSet::new(),
            background,
        };
        let greeting = Greeting {
            usual: server_config(certificates, &[b"h2", b"http/1.1"])?,
            challenges,
        };
        for listener in fronts.tcp {
            let tls = Some(greeting.clone());
            own.fronts.spawn(listen::serve(listener, tls, public.clone(), doors.clone()));
        }
        for endpoint in fronts.quic {
            own.fronts.spawn(http3::serve(endpoint, public.clone(), doors.clone()));
        }
        if let Some(address) = metrics_listen {
            let listener = listen::bind(address).await?;
            own.metrics_address = listener.local_addr().ok();
            let private = private_router(Arc::clone(&app));
            own.fronts.spawn(listen::serve(listener, None, private, doors));
        }
        let catalog = Arc::clone(app.service.catalog());
        own.background.spawn(Arc::clone(&app.hub).keep_looking(catalog));
        start_chores(&app, &mut own.background);
        if let Some(settings) = app.config.backup.clone() {
            match open_vault(&settings).await {
                Err(error @ ServerError::Config(_)) => return Err(error),
                Err(error) => {
                    tracing::error!(%error, "backups can't be reached now; trying again later");
                }
                Ok(_) => {}
            }
            let root = Arc::new(root_key(&app.config, false)?);
            own.background.spawn(back_up(Arc::clone(&app), settings, root));
        }
        if let Some(bucket) = bucket {
            own.background.spawn(tidy_bucket(Arc::clone(&app), bucket));
        }
        Ok(own)
    }

    pub async fn disk_trouble(&self) -> String {
        let service = &self.app.service;
        first_trouble(|| service.catalog().trouble().or_else(|| service.cas().trouble())).await
    }

    pub async fn stop(mut self) {
        self.stop.send_replace(true);
        while self.fronts.join_next().await.is_some() {}
        self.background.shutdown().await;
        if let Some(cluster) = &self.app.cluster {
            cluster.stop().await;
        }
    }
}
