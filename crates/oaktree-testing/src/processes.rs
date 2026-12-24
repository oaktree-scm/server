use crate::{Any, Person, free_address};
use oaktree_client::{Client, Identity, Transport};
use oaktree_crypto::{HybridKeypair, TrustedRoots};
use oaktree_storage::write_file_atomic;
pub use rustix::process::Signal;
use rustix::process::{Pid, kill_process};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIME_TO_START: Duration = Duration::from_secs(30);
const TIME_TO_SETTLE: Duration = Duration::from_secs(180);
const QUIET_LOOKS: usize = 5;

pub struct Process {
    pub dir: PathBuf,
    pub listen: SocketAddr,
    pub metrics: SocketAddr,
    log: PathBuf,
    start_with: Vec<String>,
    running: Mutex<Option<Child>>,
}

pub struct Processes {
    pub nodes: Vec<Process>,
    dir: tempfile::TempDir,
}

#[derive(Default)]
pub struct Shape<'a> {
    pub nodes: usize,
    pub shards: usize,
    pub settings: &'a str,
    pub percent_of_a_core: Option<u32>,
    pub own_addresses: bool,
    pub places: &'a [&'a Path],
}

fn settings_for(dir: &Path, listen: SocketAddr, metrics: SocketAddr, public_port: u16, more: &str) -> String {
    format!(
        "data_dir = \"{}\"\nlisten = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\n\
         public_url = \"https://localhost:{public_port}\"\nopen_sign_up = true\nhttp3 = false\n\
         {more}\n[tls]\nfrom = \"development\"\n",
        dir.display(),
    )
}

pub fn inside_address(number: usize) -> Any<Ipv4Addr> {
    Ok(Ipv4Addr::new(127, 0, 1, u8::try_from(number + 1)?))
}

impl Process {
    pub fn command(&self, words: &[&str]) -> Command {
        let mut command = Command::new(&self.start_with[0]);
        command.args(&self.start_with[1..]).args(words).arg("--config").arg(self.dir.join("oak.toml"));
        command
    }

    pub fn alone(binary: &Path, dir: &Path) -> Any<Self> {
        let at = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (listen, metrics) = (at(8443), at(9100));
        let settings = dir.join("oak.toml");
        if !settings.exists() {
            let text = settings_for(dir, listen, metrics, listen.port(), "");
            write_file_atomic(&settings, text.as_bytes())?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            listen,
            metrics,
            log: dir.join("log"),
            start_with: vec![binary.display().to_string()],
            running: Mutex::new(None),
        })
    }

    pub fn output(&self, words: &[&str]) -> Any<Output> {
        let output = self.command(words).output()?;
        if !output.status.success() {
            let said = [output.stdout, output.stderr].concat();
            return Err(String::from_utf8_lossy(&said).into_owned().into());
        }
        Ok(output)
    }

    pub fn start(&self) -> Any<()> {
        let log = std::fs::File::options().create(true).append(true).open(&self.log)?;
        let process = self.command(&["run"]).stdout(Stdio::null()).stderr(log).spawn()?;
        *self.running.lock().map_err(|_| "poisoned")? = Some(process);
        Ok(())
    }

    pub async fn is_ready(&self) -> Any<()> {
        let deadline = Instant::now() + TIME_TO_START;
        while tokio::net::TcpStream::connect(self.listen).await.is_err() {
            if Instant::now() > deadline {
                return Err(format!("a node did not start:\n{}", self.said()?).into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    pub fn said(&self) -> Any<String> {
        Ok(std::fs::read_to_string(&self.log)?)
    }

    pub fn kill(&self) -> Any<()> {
        if let Some(mut process) = self.running.lock().map_err(|_| "poisoned")?.take() {
            process.kill()?;
            process.wait()?;
        }
        Ok(())
    }

    pub fn has_stopped(&self) -> Any<bool> {
        let mut running = self.running.lock().map_err(|_| "poisoned")?;
        match running.as_mut() {
            Some(process) => Ok(process.try_wait()?.is_some()),
            None => Ok(true),
        }
    }

    pub fn finish(&self, patience: Duration) -> Any<()> {
        self.signal(Signal::TERM)?;
        let Some(mut process) = self.running.lock().map_err(|_| "poisoned")?.take() else {
            return Err("it is not running".into());
        };
        let deadline = Instant::now() + patience;
        loop {
            match process.try_wait()? {
                Some(status) if status.success() => return Ok(()),
                Some(status) => return Err(format!("it stopped with {status}").into()),
                None if Instant::now() > deadline => {
                    process.kill()?;
                    process.wait()?;
                    return Err(format!("it did not stop within {patience:?}").into());
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    pub fn id(&self) -> Option<u32> {
        self.running.lock().ok()?.as_ref().map(Child::id)
    }

    pub fn signal(&self, signal: Signal) -> Any<()> {
        if let Some(id) = self.running.lock().map_err(|_| "poisoned")?.as_ref().map(Pid::from_child) {
            kill_process(id, signal)?;
        }
        Ok(())
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.listen)
    }

    pub fn certificate(&self) -> PathBuf {
        self.dir.join("development-tls/certificate.pem")
    }

    pub fn client(&self, identity: Identity) -> Any<Client> {
        let roots = TrustedRoots::from_pem(&std::fs::read(self.certificate())?)?;
        Ok(Client::new(&self.url(), &roots, Transport::Http2, identity)?)
    }

    pub fn person(&self, name: &str, key: &Arc<HybridKeypair>) -> Any<Person> {
        let client = self.client(Identity::Account {
            name: name.to_string(),
            key: Arc::clone(key),
        })?;
        Ok(Person {
            name: name.to_string(),
            key: Arc::clone(key),
            client,
        })
    }

    pub async fn register(&self, name: &str) -> Any<Person> {
        let key = Arc::new(HybridKeypair::generate()?);
        let input = json!({ "account": name, "public_key": key.public_key(), "code": null });
        self.client(Identity::Nobody)?.ask::<Value>("account.register", input).await?;
        self.person(name, &key)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        drop(self.kill());
    }
}

impl Processes {
    pub async fn start(binary: &Path, shape: &Shape<'_>) -> Any<Self> {
        let dir = tempfile::tempdir()?;
        let (public, mut meeting) = (free_address()?, free_address()?);
        if shape.own_addresses {
            meeting.set_ip(inside_address(0)?.into());
        }
        let mut start_with = Vec::new();
        if let Some(percent) = shape.percent_of_a_core {
            let quota = format!("CPUQuota={percent}%");
            start_with.extend(["systemd-run", "--user", "--scope", "-q", "-p", "CPUQuotaPeriodSec=20ms", "-p", &quota].map(str::to_string));
        }
        start_with.push(binary.display().to_string());
        let mut nodes: Vec<Process> = Vec::new();
        for number in 0..shape.nodes {
            let own = match shape.places.get(number) {
                Some(place) => place.join("data"),
                None => dir.path().join(number.to_string()),
            };
            std::fs::create_dir_all(&own)?;
            let (listen, mut inside, join) = match number {
                0 => (public, meeting, String::new()),
                _ => (free_address()?, free_address()?, format!("\"{meeting}\"")),
            };
            if shape.own_addresses {
                inside.set_ip(inside_address(number)?.into());
            }
            let metrics = free_address()?;
            let mut settings = settings_for(&own, listen, metrics, public.port(), shape.settings);
            if shape.nodes > 1 {
                settings.push_str(&format!(
                    "[cluster]\nlisten = \"{inside}\"\njoin = [{join}]\nshards = {}\n",
                    shape.shards
                ));
            }
            write_file_atomic(&own.join("oak.toml"), settings.as_bytes())?;
            if let Some(first) = nodes.first() {
                let key = std::fs::read(first.dir.join("root.key"))?;
                write_file_atomic(&own.join("root.key"), &key)?;
            }
            let node = Process {
                dir: own,
                listen,
                metrics,
                log: dir.path().join(format!("log{number}")),
                start_with: start_with.clone(),
                running: Mutex::new(None),
            };
            if number == 0 && shape.nodes > 1 {
                node.output(&["cluster", "init"])?;
            }
            nodes.push(node);
        }
        for node in &nodes {
            node.start()?;
            node.is_ready().await?;
        }
        Ok(Self { nodes, dir })
    }

    pub async fn settle(&self) -> Any<String> {
        let started = Instant::now();
        let (mut last, mut same) = (String::new(), 0);
        while started.elapsed() < TIME_TO_SETTLE {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let output = self.nodes[0].command(&["cluster", "status"]).output()?;
            let text = String::from_utf8(output.stdout)?;
            let ready = text.matches("  ready, ").count();
            let is_same = ready == self.nodes.len() && text == last;
            same = if is_same { same + 1 } else { 0 };
            if same >= QUIET_LOOKS {
                return Ok(text);
            }
            last = text;
        }
        Err(format!("the shards did not come to rest:\n{last}").into())
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn everywhere(&self, person: &Person) -> Any<Vec<Person>> {
        self.nodes.iter().map(|node| node.person(&person.name, &person.key)).collect()
    }
}
