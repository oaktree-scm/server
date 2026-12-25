use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use oaktree_server::config::{Tls, read_settings};
use oaktree_cluster::Operator;
use oaktree_server::backing::{cluster_operator, found_cluster, move_to_bucket, open_objects, read_root_key, root_key};
use oaktree_server::backup::{Vault, open_vault, read_point, restore_backup};
use oaktree_server::{alerts, guide};
use oaktree_server::{CacheConfig, CacheNode, Config, Node, ServerError};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::runtime::Builder;
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

const MOST_THREADS: usize = 2048;

#[derive(Parser)]
#[command(name = "oak-server", version, about = "Serves Oak repositories")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Run the server")]
    Run(Overrides),
    #[command(about = "Read every stored object and report damage; the server must be stopped")]
    Check(Overrides),
    #[command(about = "Copy the contents on this disk to the bucket in the settings; the server must be stopped")]
    MoveToBucket(Overrides),
    #[command(about = "List the backups that can be restored")]
    Backups(Overrides),
    #[command(about = "Fill an empty data directory from a backup; needs the same root key")]
    Restore(RestoreOptions),
    #[command(subcommand, about = "Run several servers as one")]
    Cluster(ClusterCommand),
    #[command(about = "Run a cache near its users; the main server still decides who may read what")]
    Cache(CacheOptions),
    #[command(about = "Print alert rules for Prometheus")]
    Alerts,
    #[command(about = "Explain how to run Oak: one topic, or the list of topics")]
    Guide { topic: Option<String> },
}

#[derive(Args)]
struct RestoreOptions {
    #[arg(long, value_name = "TIME", help = "Use the last backup from this moment or before, such as 2026-12-24T10:00:00Z")]
    at: Option<DateTime<Utc>>,
    #[arg(
        long,
        value_name = "FILE",
        help = "The root key the backup was made with, if this server is to have another one; a new one is made if there is none"
    )]
    old_root_key: Option<PathBuf>,
    #[command(flatten)]
    settings: Overrides,
}

#[derive(Subcommand)]
enum ClusterCommand {
    #[command(about = "Start a cluster with this server and everything it holds; it must be stopped")]
    Init(Overrides),
    #[command(about = "Show the nodes and what each one holds")]
    Status(Overrides),
    #[command(about = "Move everything off a node; it disappears from the status when that is done")]
    Remove(Removal),
}

#[derive(Args)]
struct Removal {
    #[arg(help = "The node's number, as shown by 'cluster status'")]
    node: u64,
    #[arg(long, help = "The node is gone for good, so copy from the others instead")]
    lost: bool,
    #[command(flatten)]
    settings: Overrides,
}

#[derive(Args)]
struct CacheOptions {
    #[arg(long, value_name = "FILE", conflicts_with_all = ["upstream", "data_dir"], help = "Settings file (TOML)")]
    config: Option<PathBuf>,
    #[arg(long, value_name = "URL", required_unless_present = "config", help = "The main server")]
    upstream: Option<String>,
    #[arg(long, value_name = "DIR", required_unless_present = "config")]
    data_dir: Option<PathBuf>,
    #[arg(long, value_name = "FILE", help = "Trust the certificates in this PEM file for the main server")]
    trust: Option<PathBuf>,
    #[arg(long, value_name = "PATH", help = "Serve this machine only, through a socket")]
    socket: Option<PathBuf>,
    #[arg(
        long,
        value_name = "DIR",
        help = "While still empty, copy what another cache holds: its data folder or a copy of it"
    )]
    start_from: Option<PathBuf>,
    #[arg(long, value_name = "ADDRESS", help = "Address for metrics and health checks, without TLS")]
    metrics_listen: Option<SocketAddr>,
    #[arg(long, value_name = "GIGABYTES", help = "Most disk space to use")]
    size: Option<u64>,
    #[arg(long, help = "Write logs as JSON")]
    json_logs: bool,
}

impl CacheOptions {
    fn resolve(self) -> Result<CacheConfig, ServerError> {
        let mut config = match (&self.config, self.upstream, self.data_dir) {
            (Some(path), ..) => read_settings(path)?,
            (None, Some(upstream), Some(data_dir)) => CacheConfig::new(upstream, data_dir),
            _ => return Err(ServerError::Config("--upstream and --data-dir are needed".to_string())),
        };
        config.socket = self.socket.or(config.socket);
        config.upstream_certificates = self.trust.or(config.upstream_certificates);
        config.start_from = self.start_from.or(config.start_from);
        config.metrics_listen = self.metrics_listen.or(config.metrics_listen);
        config.bytes = self.size.map_or(config.bytes, |size| size << 30);
        Ok(config)
    }
}

#[derive(Args)]
struct Overrides {
    #[arg(long, env = "OAK_SERVER_CONFIG", help = "Settings file (TOML)")]
    config: Option<PathBuf>,
    #[arg(long, help = "Where everything is stored")]
    data_dir: Option<PathBuf>,
    #[arg(long, help = "Address to listen on; may be repeated")]
    listen: Vec<SocketAddr>,
    #[arg(long, help = "The https:// address people use to reach this server")]
    public_url: Option<String>,
    #[arg(long, help = "Address for metrics and health checks, without TLS")]
    metrics_listen: Option<SocketAddr>,
    #[arg(long, help = "Use a self-signed certificate; only for trying things out")]
    development: bool,
    #[arg(long, help = "Write logs as JSON")]
    json_logs: bool,
}

impl Overrides {
    fn resolve(self) -> Result<Config, ServerError> {
        let mut config = match &self.config {
            Some(path) => read_settings(path)?,
            None => Config::default(),
        };
        if let Some(data_dir) = self.data_dir {
            config.data_dir = data_dir;
        }
        if !self.listen.is_empty() {
            config.listen = self.listen;
        }
        config.public_url = self.public_url.or(config.public_url);
        config.metrics_listen = self.metrics_listen.or(config.metrics_listen);
        if self.development {
            config.tls = Some(Tls::Development);
        }
        Ok(config)
    }
}

fn start_logs(json: bool) {
    let filter = EnvFilter::try_from_env("OAK_LOG").unwrap_or_else(|_| EnvFilter::new("info,openraft=error"));
    let logs = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if json {
        logs.json().init();
    } else {
        logs.init();
    }
}

async fn asked_to_stop() -> std::io::Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        stopped = tokio::signal::ctrl_c() => stopped,
        _ = terminate.recv() => Ok(()),
    }
}

async fn until_the_end(disk_trouble: impl Future<Output = String>) {
    tokio::select! {
        asked = asked_to_stop() => if let Err(error) = asked {
            tracing::error!(%error, "can't wait for signals; stopping");
        },
        reason = disk_trouble => {
            tracing::error!(reason, "the disk failed; stopping at once, the next start recovers");
            std::process::exit(1);
        }
    }
}

async fn run(overrides: Overrides) -> Result<(), ServerError> {
    start_logs(overrides.json_logs);
    let config = overrides.resolve()?;
    let node = Node::start(config).await?;
    for address in &node.addresses {
        let url = &node.app.service.settings().public_url;
        tracing::info!(%address, url, "listening");
    }
    if let Some(address) = node.metrics_address {
        tracing::info!(%address, "metrics");
    }
    if let Some(path) = &node.operator_code {
        let path = path.display();
        tracing::info!(%path, "nobody runs this server yet; use this code with 'oak register'");
    }
    until_the_end(node.disk_trouble()).await;
    tracing::info!("stopping");
    node.stop().await;
    Ok(())
}

async fn cache(options: CacheOptions) -> Result<(), ServerError> {
    start_logs(options.json_logs);
    let config = options.resolve()?;
    let node = CacheNode::start(config.clone()).await?;
    for address in &node.addresses {
        tracing::info!(%address, upstream = config.upstream, "caching");
    }
    if let Some(socket) = &config.socket {
        let socket = socket.display();
        tracing::info!(%socket, upstream = config.upstream, "caching");
    }
    until_the_end(node.disk_trouble()).await;
    node.stop().await;
    Ok(())
}

async fn check(overrides: Overrides) -> Result<bool, ServerError> {
    start_logs(overrides.json_logs);
    let config = overrides.resolve()?;
    let report = open_objects(&config)?.check_integrity();
    println!("{} objects are intact", report.verified_objects);
    for id in &report.damaged_objects {
        println!("damaged object: {id}");
    }
    for range in &report.damaged_ranges {
        println!("damaged range: segment {} at {}, {} bytes", range.segment, range.offset, range.len);
    }
    Ok(report.is_intact())
}

async fn show_status(operator: &Operator) -> Result<bool, ServerError> {
    let status = operator.status().await?;
    let mut is_well = true;
    println!("{} shards, {} copies of everything", status.founded.shards, status.founded.copies);
    for node in &status.nodes {
        let (id, address) = (node.member.id, &node.member.address);
        let state = match operator.status_of(address).await {
            Ok(own) => {
                let led = own.shards.iter().filter(|held| held.leader == Some(id)).count();
                let stage = match (node.leaving, node.settled == status.epoch) {
                    (true, _) => "leaving",
                    (false, true) => "ready",
                    (false, false) => "copying",
                };
                format!("{stage}, holds {} shards, leads {led}", own.shards.len())
            }
            Err(_) if node.lost => "lost".to_string(),
            Err(error) => {
                is_well = false;
                format!("not answering: {error}")
            }
        };
        println!("{id}  {address}  {state}");
    }
    Ok(is_well)
}

async fn cluster(command: ClusterCommand) -> Result<bool, ServerError> {
    match command {
        ClusterCommand::Init(settings) => {
            start_logs(settings.json_logs);
            let loaded = found_cluster(&settings.resolve()?).await?;
            println!("started a cluster with {loaded} records; run this server, then add others");
            Ok(true)
        }
        ClusterCommand::Status(settings) => {
            show_status(&cluster_operator(&settings.resolve()?)?).await
        }
        ClusterCommand::Remove(removal) => {
            let operator = cluster_operator(&removal.settings.resolve()?)?;
            operator.remove(removal.node, removal.lost).await?;
            println!("node {} is leaving", removal.node);
            Ok(true)
        }
    }
}

async fn backups_of(config: &Config) -> Result<Arc<dyn Vault>, ServerError> {
    let settings = config
        .backup
        .as_ref()
        .ok_or_else(|| ServerError::Config("add a [backup] section to the settings".to_string()))?;
    open_vault(settings).await
}

async fn in_background<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ServerError> + Send + 'static,
) -> Result<T, ServerError> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|e| ServerError::Config(format!("it crashed: {e}")))?
}

async fn list_backups(settings: Overrides) -> Result<bool, ServerError> {
    let config = settings.resolve()?;
    let (vault, root) = (backups_of(&config).await?, root_key(&config, false)?);
    in_background(move || {
        for name in vault.points()? {
            let point = read_point(vault.as_ref(), &root, &name)?;
            let missing = match point.missing.len() {
                0 => String::new(),
                count => format!(", {count} objects missing"),
            };
            println!("{}  {} records{missing}", point.taken_at.to_rfc3339(), point.records);
        }
        Ok(true)
    })
    .await
}

async fn restore(options: RestoreOptions) -> Result<bool, ServerError> {
    start_logs(options.settings.json_logs);
    let config = options.settings.resolve()?;
    let vault = backups_of(&config).await?;
    let (root, new_root) = match &options.old_root_key {
        Some(path) => (read_root_key(path)?, Some(root_key(&config, true)?)),
        None => (root_key(&config, false)?, None),
    };
    let restored = in_background(move || {
        restore_backup(&config, vault.as_ref(), &root, new_root.as_ref(), options.at)
    })
    .await?;
    println!(
        "restored {} records and {} objects from backup {}",
        restored.records, restored.objects, restored.name
    );
    for id in &restored.missing {
        eprintln!("missing from the backup: {id}");
    }
    if !restored.missing.is_empty() {
        eprintln!(
            "{} objects could not be saved when this backup was made; files that use them can't be \
             read until someone who has them uploads them again",
            restored.missing.len()
        );
    }
    Ok(restored.missing.is_empty())
}

async fn move_contents(settings: Overrides) -> Result<bool, ServerError> {
    start_logs(settings.json_logs);
    let moved = move_to_bucket(&settings.resolve()?).await?;
    println!("{moved} objects are in the bucket");
    Ok(true)
}

fn explain(topic: Option<&str>) -> Result<bool, ServerError> {
    let Some(name) = topic else {
        print!("{}", guide::contents());
        return Ok(true);
    };
    let found = guide::topic(name)
        .ok_or_else(|| ServerError::Config(format!("there is no topic '{name}'; see 'oak-server guide'")))?;
    print!("{}", found.text);
    Ok(true)
}

fn main() -> ExitCode {
    let runtime = match Builder::new_multi_thread().enable_all().max_blocking_threads(MOST_THREADS).build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("oak-server: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(start(Cli::parse().command))
}

async fn start(command: Command) -> ExitCode {
    let done = match command {
        Command::Run(overrides) => run(overrides).await.map(|()| true),
        Command::Check(overrides) => check(overrides).await,
        Command::MoveToBucket(settings) => move_contents(settings).await,
        Command::Backups(settings) => list_backups(settings).await,
        Command::Restore(options) => restore(options).await,
        Command::Cluster(command) => cluster(command).await,
        Command::Cache(options) => cache(options).await.map(|()| true),
        Command::Alerts => {
            println!("{:#}", alerts::rules());
            Ok(true)
        }
        Command::Guide { topic } => explain(topic.as_deref()),
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("oak-server: {error}");
            ExitCode::FAILURE
        }
    }
}
