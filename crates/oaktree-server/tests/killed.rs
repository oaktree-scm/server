use oaktree_testing::Any;
use oaktree_testing::processes::{Processes, Shape, Signal};
use oaktree_testing::workload::{Gaps, Writer};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const WRITERS: usize = 6;
const TROUBLE: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread")]
async fn killing_and_freezing_nodes_loses_nothing_that_was_accepted() -> Any<()> {
    let shape = Shape {
        nodes: 3,
        shards: 4,
        settings: "",
        ..Shape::default()
    };
    let servers = Processes::start(Path::new(env!("CARGO_BIN_EXE_oak-server")), &shape).await?;
    let ana = servers.nodes[0].register("ana").await?;
    let (stop, gaps) = (Arc::new(AtomicBool::new(false)), Arc::new(Gaps::default()));
    let mut working = Vec::new();
    for own in 0..WRITERS {
        let repo = format!("r{own}");
        ana.ask("repo.create", json!({ "org": "ana", "name": repo })).await?;
        let mut people = servers.everywhere(&ana)?;
        people.rotate_left(own % shape.nodes);
        let writer = Writer {
            org: "ana".to_string(),
            repo,
            people,
            pause: Duration::ZERO,
        };
        let (stop, gaps) = (Arc::clone(&stop), Arc::clone(&gaps));
        working.push(tokio::spawn(async move {
            let written = writer.write(&stop, &gaps).await?;
            Any::Ok((writer, written))
        }));
    }
    let started = Instant::now();
    let mut round = 0;
    while started.elapsed() < TROUBLE {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let node = &servers.nodes[round % shape.nodes];
        if round % 4 == 3 {
            node.signal(Signal::STOP)?;
            tokio::time::sleep(Duration::from_secs(4)).await;
            node.signal(Signal::CONT)?;
        } else {
            node.kill()?;
            tokio::time::sleep(Duration::from_secs(1)).await;
            node.start()?;
            node.is_ready().await?;
        }
        round += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let mut total = 0;
    for work in working {
        let (writer, written) = work.await??;
        total += written.total();
        for who in servers.everywhere(&ana)? {
            writer.check(&who, &written).await?;
        }
    }
    let longest = gaps.longest();
    println!("{round} faults, {total} accepted writes, longest pause {longest:?}");
    assert!(total > 100, "only {total} writes were accepted");
    assert!(longest < Duration::from_secs(8), "writing stopped for {longest:?}");
    let status = servers.nodes[0].output(&["cluster", "status"])?;
    println!("{}", String::from_utf8_lossy(&status.stdout));
    Ok(())
}
