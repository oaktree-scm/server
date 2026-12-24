use crate::{Any, Person, Server, free_address};
use oaktree_client::Transport;
use oaktree_cluster::placement::NodeRecord;
use oaktree_server::backing::{cluster_operator, found_cluster};
use oaktree_server::config::Clustered;
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(60);

pub fn clustered(join: &[&Server]) -> Any<Clustered> {
    let addresses = join.iter().filter_map(|server| {
        Some(server.node.app.config.cluster.as_ref()?.listen.to_string())
    });
    Ok(Clustered {
        listen: free_address()?,
        advertise: None,
        join: addresses.collect(),
        shards: 4,
        copies: 3,
    })
}

pub async fn founded() -> Any<Server> {
    let (dir, mut config) = Server::start().await?.stop().await;
    config.cluster = Some(clustered(&[])?);
    found_cluster(&config).await?;
    Server::open_in(dir, config).await
}

pub async fn join(first: &Server) -> Any<Server> {
    let cluster = clustered(&[first])?;
    let config = &first.node.app.config;
    let (public_url, root) = (config.public_url.clone(), config.data_dir.join("root.key"));
    Server::start_with(move |config| {
        config.cluster = Some(cluster);
        config.public_url = public_url;
        config.root_key_file = Some(root);
    })
    .await
}

pub async fn settle(server: &Server, nodes: usize) -> Any<()> {
    let operator = cluster_operator(&server.node.app.config)?;
    let started = Instant::now();
    loop {
        let status = operator.status().await?;
        let is_ready = |node: &NodeRecord| !node.leaving && node.settled == status.epoch;
        if status.nodes.len() == nodes && status.nodes.iter().all(is_ready) {
            return Ok(());
        }
        if started.elapsed() > PATIENCE {
            return Err(format!("the cluster did not settle: {status:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

pub fn at(server: &Server, who: &Person) -> Any<Person> {
    Ok(Person {
        name: who.name.clone(),
        key: who.key.clone(),
        client: server.client(&who.name, &who.key, Transport::Http2)?,
    })
}
