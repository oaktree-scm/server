use crate::Any;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub type Measures = BTreeMap<String, f64>;

pub async fn read_plain(address: SocketAddr, path: &str) -> Any<String> {
    let mut stream = TcpStream::connect(address).await?;
    let request = format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    let answer = String::from_utf8(answer)?;
    let (head, body) = answer.split_once("\r\n\r\n").ok_or("no body")?;
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!("{path}: {head}").into());
    }
    Ok(body.to_string())
}

pub async fn measures(address: SocketAddr) -> Any<Measures> {
    let text = read_plain(address, "/metrics").await?;
    text.lines()
        .filter(|line| !line.starts_with('#') && line.contains(' '))
        .map(|line| {
            let (name, value) = line.rsplit_once(' ').ok_or("no value")?;
            Ok((name.to_string(), value.parse()?))
        })
        .collect()
}

pub fn fenced<'a>(text: &'a str, kind: &str) -> Vec<&'a str> {
    let start = format!("```{kind}\n");
    text.split(start.as_str()).skip(1).filter_map(|rest| rest.split("```").next()).collect()
}

pub fn check_commands(program: &str, binary: &Path, text: &str) -> Any<usize> {
    let mut checked = 0;
    for line in fenced(text, "sh").into_iter().flat_map(str::lines) {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first() != Some(&program) {
            continue;
        }
        let is_plain = |word: &&str| word.chars().all(|c| c.is_ascii_lowercase() || c == '-');
        let command: Vec<&str> = words[1..].iter().copied().take_while(is_plain).collect();
        let command: Vec<&str> =
            command.into_iter().take_while(|word| !word.starts_with("--")).take(2).collect();
        let help = Command::new(binary).args(&command).arg("--help").output()?;
        let shown = String::from_utf8_lossy(&help.stdout);
        let is_known = |word: &str| {
            shown.contains(word)
                || word.strip_suffix("-file").is_some_and(|value| shown.contains(value))
        };
        let missing = words.iter().find(|word| word.starts_with("--") && !is_known(word));
        if !help.status.success() || missing.is_some() {
            return Err(format!("'{line}' does not work: {missing:?}\n{shown}").into());
        }
        checked += 1;
    }
    Ok(checked)
}
