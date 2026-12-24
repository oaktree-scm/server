use oaktree_testing::disk::{Dice, Disk, seed};
use oaktree_testing::processes::{Process, Processes, Shape};
use oaktree_testing::workload::{Gaps, Writer, Written};
use oaktree_testing::{Any, Person};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;

const WRITERS: usize = 4;
const SERVER: &str = env!("CARGO_BIN_EXE_oak-server");

struct Office {
    disks: Vec<Disk>,
    servers: Processes,
    ana: Person,
    stop: Arc<AtomicBool>,
    working: Vec<JoinHandle<Any<(Writer, Written)>>>,
}

async fn wait(ms: usize) {
    tokio::time::sleep(Duration::from_millis(ms as u64)).await;
}

impl Office {
    async fn open(count: usize) -> Any<Self> {
        let disks = (0..count).map(|_| Disk::new()).collect::<Any<Vec<_>>>()?;
        let places: Vec<&Path> = disks.iter().map(Disk::path).collect();
        let shape = Shape {
            nodes: count,
            shards: 2,
            places: &places,
            ..Shape::default()
        };
        let servers = Processes::start(Path::new(SERVER), &shape).await?;
        let ana = servers.nodes[0].register("ana").await?;
        let (stop, mut working) = (Arc::new(AtomicBool::new(false)), Vec::new());
        for own in 0..WRITERS {
            let repo = format!("r{own}");
            ana.ask("repo.create", json!({ "org": "ana", "name": repo })).await?;
            let mut people = servers.everywhere(&ana)?;
            people.rotate_left(own % count);
            let writer = Writer {
                org: "ana".to_string(),
                repo,
                people,
                pause: Duration::ZERO,
            };
            let stop = Arc::clone(&stop);
            working.push(tokio::spawn(async move {
                let written = writer.write(&stop, &Gaps::default()).await?;
                Any::Ok((writer, written))
            }));
        }
        Ok(Self {
            disks,
            servers,
            ana,
            stop,
            working,
        })
    }

    async fn power_on(&self, number: usize, dice: &mut Dice) -> Any<()> {
        let (disk, node) = (&self.disks[number], &self.servers.nodes[number]);
        node.kill()?;
        let loss = disk.power_on(dice);
        println!("disk {number} forgot {} writes and {} names", loss.writes, loss.names);
        node.start()
    }

    async fn kill_and_start(&self, number: usize) -> Any<()> {
        let node = &self.servers.nodes[number];
        node.kill()?;
        node.start()?;
        node.is_ready().await
    }

    async fn finish(self) -> Any<usize> {
        self.stop.store(true, Ordering::Relaxed);
        let mut total = 0;
        for work in self.working {
            let (writer, written) = work.await??;
            total += written.total();
            for who in self.servers.everywhere(&self.ana)? {
                writer.check(&who, &written).await?;
            }
        }
        for node in &self.servers.nodes {
            node.kill()?;
        }
        for node in &self.servers.nodes {
            let checked = node.command(&["check"]).output()?;
            let said = String::from_utf8([checked.stdout, checked.stderr].concat())?;
            println!("{said}");
            assert!(said.contains("objects are intact") && !said.contains("damaged object"), "{said}");
        }
        Ok(total)
    }
}

async fn ready(nodes: &[Process]) -> Any<()> {
    for node in nodes {
        node.is_ready().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_keeps_every_promise_when_its_disk_forgets_what_was_not_synced() -> Any<()> {
    let office = Office::open(1).await?;
    let mut dice = Dice::new(seed());
    for _ in 0..15 {
        wait(300 + dice.below(900)).await;
        if dice.below(2) == 0 {
            office.kill_and_start(0).await?;
            wait(dice.below(300)).await;
        }
        office.disks[0].cut_power();
        wait(dice.below(50)).await;
        office.power_on(0, &mut dice).await?;
        ready(&office.servers.nodes).await?;
    }
    wait(500).await;
    let total = office.finish().await?;
    println!("{total} accepted writes");
    assert!(total > 50, "only {total} writes were accepted");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cluster_that_loses_power_everywhere_at_once_keeps_every_promise() -> Any<()> {
    let office = Office::open(3).await?;
    let mut dice = Dice::new(seed());
    for round in 0..8 {
        wait(1500 + dice.below(1500)).await;
        let struck = if round % 2 == 0 { 0..3 } else { round % 3..round % 3 + 1 };
        if dice.below(2) == 0 {
            office.kill_and_start(dice.below(3)).await?;
        }
        for number in struck.clone() {
            office.disks[number].cut_power();
        }
        wait(dice.below(200)).await;
        for number in struck {
            office.power_on(number, &mut dice).await?;
        }
        ready(&office.servers.nodes).await?;
    }
    wait(3000).await;
    let total = office.finish().await?;
    println!("{total} accepted writes");
    assert!(total > 50, "only {total} writes were accepted");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_promised_after_a_disk_failed_to_sync() -> Any<()> {
    let office = Office::open(1).await?;
    let mut dice = Dice::new(seed());
    for _ in 0..6 {
        wait(400 + dice.below(600)).await;
        office.disks[0].fail_syncs(1);
        wait(1500).await;
        assert!(office.disks[0].failed_all(), "nothing was synced");
        assert!(office.servers.nodes[0].has_stopped()?, "the server went on");
        if dice.below(2) == 0 {
            office.disks[0].forget_failed_writes();
            office.kill_and_start(0).await?;
            wait(dice.below(300)).await;
        }
        office.disks[0].cut_power();
        office.power_on(0, &mut dice).await?;
        ready(&office.servers.nodes).await?;
    }
    wait(500).await;
    let total = office.finish().await?;
    println!("{total} accepted writes");
    assert!(total > 20, "only {total} writes were accepted");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_goes_on_once_started_again_after_its_disk_was_full() -> Any<()> {
    let office = Office::open(1).await?;
    let node = &office.servers.nodes[0];
    let write = async |title: &str| {
        let input = json!({ "org": "ana", "repo": "r0", "title": title });
        let asked = office.ana.ask("issue.create", input);
        matches!(tokio::time::timeout(Duration::from_secs(4), asked).await, Ok(Ok(_)))
    };
    for _ in 0..3 {
        wait(700).await;
        office.disks[0].set_full(true);
        wait(1500).await;
        assert!(!write("while the disk is full").await, "it wrote to a full disk");
        assert!(node.has_stopped()?, "a server that can't write any more went on");
        office.disks[0].set_full(false);
        office.kill_and_start(0).await?;
        assert!(write("after the disk was full").await, "{}", node.said()?);
    }
    let total = office.finish().await?;
    println!("{total} accepted writes");
    Ok(())
}
