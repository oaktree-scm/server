use oaktree_api::landing::LandReport;
use oaktree_client::{Client, Identity, Transport};
use oaktree_client::remote::Remote;
use oaktree_core::RepoPath;
use oaktree_crypto::{HybridKeypair, ObjectId};
use oaktree_merge::Signer;
use oaktree_testing::{Person, Server};
use oaktree_workspace::{
    Act, CommitOptions, IntegrationResult, RemoteAddress, Resolution, Workspace, WorkspaceConfig,
    WorkspaceError,
};
use serde_json::{Value, json};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn path(text: &str) -> TestResult<RepoPath> {
    Ok(RepoPath::new(text)?)
}

fn write(ws: &Workspace, file: &str, text: &str) -> TestResult {
    let full = ws.root().join(file);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(fs::write(full, text)?)
}

fn read(ws: &Workspace, file: &str) -> TestResult<String> {
    Ok(fs::read_to_string(ws.root().join(file))?)
}

struct Office {
    runtime: Runtime,
    server: Server,
    dir: TempDir,
}

struct Worker {
    name: String,
    key: Arc<HybridKeypair>,
    person: Person,
}

struct Desk {
    ws: Workspace,
    remote: Arc<Remote>,
}

fn any(error: Box<dyn std::error::Error + Send + Sync>) -> Box<dyn std::error::Error> {
    error.to_string().into()
}

impl Worker {
    fn act(&self) -> Act<'_> {
        Act {
            signer: Some(Signer {
                key: &self.key,
                author: Some(&self.name),
            }),
            timestamp_ns: oaktree_client::now_ns(),
            dry_run: false,
        }
    }

    fn commit(&self, desk: &mut Desk, file: &str, text: &str) -> TestResult<ObjectId> {
        write(&desk.ws, file, text)?;
        let message = format!("edit {file}");
        let options = CommitOptions {
            signer: self.act().signer,
            ..CommitOptions::new(&message, oaktree_client::now_ns())
        };
        Ok(desk.ws.commit(options)?.changeset_id)
    }
}

impl Office {
    fn open() -> TestResult<Self> {
        let runtime = Runtime::new()?;
        let server = runtime.block_on(Server::start()).map_err(any)?;
        Ok(Self {
            runtime,
            server,
            dir: tempfile::tempdir()?,
        })
    }

    fn worker(&self, name: &str) -> TestResult<Worker> {
        let person = self.runtime.block_on(self.server.person(name)).map_err(any)?;
        Ok(Worker {
            name: name.to_string(),
            key: Arc::clone(&person.key),
            person,
        })
    }

    fn ask(&self, who: &Worker, name: &str, input: Value) -> TestResult<Value> {
        Ok(self.runtime.block_on(who.person.ask(name, input))?)
    }

    fn address(&self) -> RemoteAddress {
        RemoteAddress {
            server: self.server.url.clone(),
            org: "ana".to_string(),
            repo: "app".to_string(),
            default_branch: "main".to_string(),
        }
    }

    fn remote(&self, who: &Worker) -> TestResult<Arc<Remote>> {
        let client = self.server.client(&who.name, &who.key, Transport::Http2)?;
        Ok(Arc::new(Remote::new(client, self.runtime.handle().clone(), "ana", "app")))
    }

    fn clone_for(&self, who: &Worker, folder: &str, cones: &[&str]) -> TestResult<Desk> {
        let remote = self.remote(who)?;
        let cones = cones.iter().map(|cone| path(cone)).collect::<Result<_, _>>()?;
        let root = self.dir.path().join(folder);
        let address = self.address();
        let (ws, _) = Workspace::clone_into(&root, &remote, &address, &who.name, None, cones, 1)?;
        Ok(Desk { ws, remote })
    }

    fn reopen(&self, who: &Worker, desk: Desk) -> TestResult<Desk> {
        let root = desk.ws.root().to_path_buf();
        drop(desk);
        let ws = Workspace::open(root)?;
        let remote = self.remote(who)?;
        ws.attach(&remote)?;
        Ok(Desk { ws, remote })
    }

    fn found(&self, ana: &Worker) -> TestResult<Desk> {
        self.ask(ana, "repo.create", json!({ "org": "ana", "name": "app" }))?;
        let root = self.dir.path().join("first");
        let (ws, _) = Workspace::init(&root, "someone", "main", false)?;
        let mut ws = ws.ok_or("init returned nothing")?;
        write(&ws, "src/lib.rs", "one\ntwo\nthree\nfour\nfive\nsix\n")?;
        write(&ws, "docs/guide", "read me\n")?;
        write(&ws, "secret/plan", "hidden\n")?;
        ws.commit(CommitOptions::new("start", 1))?;
        ws.update_config(WorkspaceConfig {
            author: "ana".to_string(),
            remote: Some(self.address()),
        })?;
        let mut desk = Desk {
            remote: self.remote(ana)?,
            ws,
        };
        desk.ws.attach(&desk.remote)?;
        let landed = desk.ws.land(&desk.remote, None, ana.act())?;
        assert!(matches!(landed.report, LandReport::Landed { .. }), "{:?}", landed.report);
        assert!(landed.updated_files);
        Ok(desk)
    }
}

#[test]
fn two_people_share_work_through_a_server() -> TestResult {
    let office = Office::open()?;
    let (ana, ben) = (office.worker("ana")?, office.worker("ben")?);
    let mut anas = office.found(&ana)?;
    let role = json!({ "org": "ana", "repo": "app", "account": "ben", "role": "write" });
    office.ask(&ana, "collaborator.set", role)?;

    let mut bens = office.clone_for(&ben, "bens", &[])?;
    assert_eq!(read(&bens.ws, "docs/guide")?, "read me\n");
    assert!(bens.ws.status()?.is_clean());

    ana.commit(&mut anas, "src/lib.rs", "one\ntwo\nthree\nfour\nfive\nSIX\n")?;
    ana.commit(&mut anas, "docs/more", "more\n")?;
    let landed = anas.ws.land(&anas.remote, None, ana.act())?;
    assert_eq!(landed.changes.len(), 2);

    ben.commit(&mut bens, "src/lib.rs", "ONE\ntwo\nthree\nfour\nfive\nsix\n")?;
    ben.commit(&mut bens, "a", "a\n")?;
    ben.commit(&mut bens, "b", "b\n")?;
    let landed = bens.ws.land(&bens.remote, None, ben.act())?;
    assert!(matches!(landed.report, LandReport::Landed { .. }));
    assert!(landed.updated_files);
    assert_eq!(read(&bens.ws, "src/lib.rs")?, "ONE\ntwo\nthree\nfour\nfive\nSIX\n");
    assert_eq!(read(&bens.ws, "docs/more")?, "more\n");
    assert!(bens.ws.status()?.is_clean());
    assert_eq!(bens.ws.sync(&bens.remote, ben.act())?.waiting_to_land, 0);

    ana.commit(&mut anas, "src/lib.rs", "uno\ntwo\nthree\nfour\nfive\nSIX\n")?;
    ana.commit(&mut anas, "after", "kept\n")?;
    let refused = anas.ws.land(&anas.remote, None, ana.act())?;
    assert!(matches!(refused.report, LandReport::Conflicted { .. }));
    let synced = anas.ws.sync(&anas.remote, ana.act())?;
    assert_eq!(synced.outcome.result, IntegrationResult::Conflicted);
    assert!(read(&anas.ws, "src/lib.rs")?.contains("<<<<<<<"));
    let file = path("src/lib.rs")?;
    assert!(matches!(
        anas.ws.resolve(&file, Resolution::Working, 1, false),
        Err(WorkspaceError::StillConflicted(_))
    ));
    write(&anas.ws, "src/lib.rs", "UNO\ntwo\nthree\nfour\nfive\nSIX\n")?;
    anas.ws.resolve(&file, Resolution::Working, 1, false)?;
    anas.ws.continue_operation(None, ana.act())?;
    assert_eq!(read(&anas.ws, "after")?, "kept\n");
    let landed = anas.ws.land(&anas.remote, None, ana.act())?;
    assert!(matches!(landed.report, LandReport::Landed { .. }), "{:?}", landed.report);

    bens.ws.sync(&bens.remote, ben.act())?;
    assert_eq!(read(&bens.ws, "src/lib.rs")?, "UNO\ntwo\nthree\nfour\nfive\nSIX\n");
    let authors: Vec<String> =
        bens.ws.log(None, None, 20)?.into_iter().map(|change| change.author).collect();
    assert_eq!(authors.iter().filter(|name| *name == "ben").count(), 3);
    assert_eq!(authors.iter().filter(|name| *name == "ana").count(), 5);
    Ok(())
}

#[test]
fn a_clone_only_fetches_what_it_needs() -> TestResult {
    let office = Office::open()?;
    let ana = office.worker("ana")?;
    let mut anas = office.found(&ana)?;
    let first = anas.ws.require_head()?;
    for n in 0..30 {
        ana.commit(&mut anas, "src/lib.rs", &format!("version {n}\n"))?;
    }
    anas.ws.land(&anas.remote, None, ana.act())?;

    let desk = office.clone_for(&ana, "small", &["src"])?;
    assert!(!desk.ws.root().join("docs").exists());
    let held = desk.ws.cas().object_count();
    assert!(held < 12, "a clone of one file holds {held} objects");
    assert!(!desk.ws.cas().contains(&first));

    let mut desk = office.reopen(&ana, desk)?;
    ana.commit(&mut desk, "src/lib.rs", "version 30\nversion 29\n")?;
    assert!(!desk.ws.cas().contains(&first), "a commit fetched old history");
    let blame = desk.ws.blame(None, &path("src/lib.rs")?)?;
    assert_eq!(blame.total_lines, 2);
    assert_eq!(desk.ws.log(None, None, 100)?.len(), 32);
    assert_eq!(desk.ws.read_file(&first.to_hex(), &path("docs/guide")?)?, b"read me\n");
    desk.ws.set_sparse_cones(Vec::new(), 1, false)?;
    assert_eq!(read(&desk.ws, "docs/guide")?, "read me\n");
    Ok(())
}

#[test]
fn work_that_landed_elsewhere_is_not_replayed() -> TestResult {
    let office = Office::open()?;
    let ana = office.worker("ana")?;
    let mut here = office.found(&ana)?;
    let mut there = office.clone_for(&ana, "there", &[])?;
    ana.commit(&mut there, "docs/x", "x\n")?;
    there.ws.land(&there.remote, None, ana.act())?;

    let mine = ana.commit(&mut here, "src/lib.rs", "mine\n")?;
    let (_, changes, _) = here.ws.share(&here.remote, None, ana.act())?;
    assert_eq!(changes, [mine]);
    let input = json!({ "org": "ana", "repo": "app", "branch": "main", "changes": changes });
    office.ask(&ana, "change.land", input)?;
    there.ws.sync(&there.remote, ana.act())?;
    ana.commit(&mut there, "src/lib.rs", "someone went further\n")?;
    there.ws.land(&there.remote, None, ana.act())?;

    ana.commit(&mut here, "own", "own\n")?;
    let report = here.ws.sync(&here.remote, ana.act())?;
    assert!(report.outcome.is_clean(), "{report:?}");
    assert_eq!(report.waiting_to_land, 1);
    assert_eq!(read(&here.ws, "src/lib.rs")?, "someone went further\n");
    assert_eq!(read(&here.ws, "own")?, "own\n");
    Ok(())
}

#[test]
fn paths_someone_may_not_read_stay_out_of_the_way() -> TestResult {
    let office = Office::open()?;
    let (ana, ben) = (office.worker("ana")?, office.worker("ben")?);
    let mut anas = office.found(&ana)?;
    let role = json!({ "org": "ana", "repo": "app", "account": "ben", "role": "write" });
    office.ask(&ana, "collaborator.set", role)?;
    let rules = json!([{ "path": "secret", "readers": ["ana"], "writers": null }]);
    office.ask(&ana, "repo.set_path_rules", json!({ "org": "ana", "repo": "app", "rules": rules }))?;

    let bens = office.clone_for(&ben, "bens", &[])?;
    assert!(!bens.ws.root().join("secret").exists());
    assert!(bens.ws.status()?.is_clean());
    let mut bens = office.reopen(&ben, bens)?;
    ana.commit(&mut anas, "secret/plan", "changed\n")?;
    ana.commit(&mut anas, "docs/guide", "read this\n")?;
    anas.ws.land(&anas.remote, None, ana.act())?;

    ben.commit(&mut bens, "src/lib.rs", "ben\n")?;
    let landed = bens.ws.land(&bens.remote, None, ben.act())?;
    assert!(matches!(landed.report, LandReport::Landed { .. }), "{:?}", landed.report);
    assert_eq!(read(&bens.ws, "docs/guide")?, "read this\n");
    assert!(bens.ws.status()?.is_clean());
    let log = bens.ws.log(None, None, 10)?;
    assert_eq!(log.iter().filter(|change| change.author.is_empty()).count(), 2);

    write(&bens.ws, "secret/mine", "x\n")?;
    assert_eq!(bens.ws.status()?.untrackable, ["secret/mine"]);
    fs::remove_dir_all(bens.ws.root().join("secret"))?;

    anas.ws.sync(&anas.remote, ana.act())?;
    assert_eq!(read(&anas.ws, "secret/plan")?, "changed\n");
    assert_eq!(read(&anas.ws, "src/lib.rs")?, "ben\n");
    Ok(())
}

struct Wire {
    address: String,
    received: Arc<AtomicUsize>,
    uses: Arc<AtomicUsize>,
}

async fn pass(from: TcpStream, to: String, most: usize, received: Arc<AtomicUsize>) -> std::io::Result<()> {
    let (mut near_in, mut near_out) = from.into_split();
    let (mut far_in, mut far_out) = TcpStream::connect(to).await?.into_split();
    let sending = tokio::spawn(async move { tokio::io::copy(&mut near_in, &mut far_out).await });
    let (mut part, mut passed) = (vec![0; 16 << 10], 0);
    while passed < most {
        let size = far_in.read(&mut part).await?;
        if size == 0 {
            break;
        }
        near_out.write_all(&part[..size]).await?;
        passed += size;
        received.fetch_add(size, Ordering::SeqCst);
    }
    sending.abort();
    Ok(())
}

impl Office {
    fn wire(&self, limits: &'static [usize]) -> TestResult<Wire> {
        let to = self.server.url.trim_start_matches("https://").to_string();
        let listener = self.runtime.block_on(TcpListener::bind("127.0.0.1:0"))?;
        let wire = Wire {
            address: format!("https://{}", listener.local_addr()?),
            received: Arc::default(),
            uses: Arc::default(),
        };
        let (received, uses) = (Arc::clone(&wire.received), Arc::clone(&wire.uses));
        self.runtime.spawn(async move {
            while let Ok((from, _)) = listener.accept().await {
                let most = limits.get(uses.fetch_add(1, Ordering::SeqCst)).copied();
                tokio::spawn(pass(from, to.clone(), most.unwrap_or(usize::MAX), Arc::clone(&received)));
            }
        });
        Ok(wire)
    }

    fn clone_over(&self, wire: &Wire, who: &Worker, folder: &str) -> TestResult<Workspace> {
        let identity = Identity::Account {
            name: who.name.clone(),
            key: Arc::clone(&who.key),
        };
        let client = Client::new(&wire.address, &self.server.roots, Transport::Http2, identity)?;
        let remote = Arc::new(Remote::new(client, self.runtime.handle().clone(), "ana", "app"));
        let (root, address) = (self.dir.path().join(folder), self.address());
        Ok(Workspace::clone_into(&root, &remote, &address, &who.name, None, Vec::new(), 1)?.0)
    }
}

#[test]
fn a_broken_fetch_goes_on_where_it_stopped() -> TestResult {
    const FILES: usize = 40;
    const SIZE: usize = 200_000;
    const WHOLE: usize = FILES * SIZE;
    let office = Office::open()?;
    let ana = office.worker("ana")?;
    let mut anas = office.found(&ana)?;
    for number in 0..FILES {
        let mut noise = vec![0; SIZE];
        oaktree_crypto::fill_random(&mut noise)?;
        fs::write(anas.ws.root().join(format!("noise{number}")), noise)?;
    }
    ana.commit(&mut anas, "last", "last\n")?;
    anas.ws.land(&anas.remote, None, ana.act())?;
    let same = |ws: &Workspace| -> TestResult {
        for number in 0..FILES {
            let name = format!("noise{number}");
            assert!(fs::read(ws.root().join(&name))? == fs::read(anas.ws.root().join(&name))?, "{name}");
        }
        Ok(())
    };

    let twice = office.wire(&[WHOLE / 3, WHOLE / 3])?;
    same(&office.clone_over(&twice, &ana, "twice")?)?;
    assert!(twice.uses.load(Ordering::SeqCst) >= 3, "it was never cut off");
    let received = twice.received.load(Ordering::SeqCst);
    assert!(received < WHOLE * 5 / 4, "{received} bytes for {WHOLE}");

    let cut = office.wire(&[WHOLE / 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
    assert!(office.clone_over(&cut, &ana, "later").is_err(), "a clone that was cut off says so");
    let whole = office.wire(&[])?;
    same(&office.clone_over(&whole, &ana, "later")?)?;
    let received = whole.received.load(Ordering::SeqCst);
    assert!(received < WHOLE * 3 / 4, "{received} bytes after half had arrived");
    Ok(())
}

#[test]
fn a_clone_cut_off_halfway_can_be_finished() -> TestResult {
    let office = Office::open()?;
    let ana = office.worker("ana")?;
    office.found(&ana)?;
    let client = office.server.visitor(Transport::Http2)?;
    let blocked = Arc::new(Remote::new(client, office.runtime.handle().clone(), "ana", "app"));
    let root = office.dir.path().join("later");
    let address = office.address();
    let failed = Workspace::clone_into(&root, &blocked, &address, "ana", None, Vec::new(), 1);
    assert!(failed.is_err() || !root.join("docs").exists());
    drop(failed);
    let desk = office.clone_for(&ana, "later", &[])?;
    assert_eq!(read(&desk.ws, "docs/guide")?, "read me\n");
    drop(desk);
    assert!(matches!(
        office.clone_for(&ana, "later", &[]),
        Err(error) if error.to_string().contains("already")
    ));
    Ok(())
}
