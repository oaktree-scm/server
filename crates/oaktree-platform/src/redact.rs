use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

const SHORTEST_SECRET: usize = 6;
const HIDDEN: &[u8] = b"[hidden]";

pub struct Redactor {
    needles: Vec<Zeroizing<Vec<u8>>>,
    held: Vec<u8>,
}

impl Redactor {
    pub fn new<'a>(secrets: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut needles: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for secret in secrets {
            let whole = secret.trim_ascii();
            let lines = whole.split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
            for part in std::iter::once(whole).chain(lines) {
                if part.len() < SHORTEST_SECRET {
                    continue;
                }
                for form in [
                    part.to_vec(),
                    STANDARD.encode(part).into_bytes(),
                    STANDARD_NO_PAD.encode(part).into_bytes(),
                    URL_SAFE_NO_PAD.encode(part).into_bytes(),
                    hex::encode(part).into_bytes(),
                ] {
                    needles.push(Zeroizing::new(form));
                }
            }
        }
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();
        Self {
            needles,
            held: Vec::new(),
        }
    }

    fn match_at(&self, rest: &[u8]) -> Option<usize> {
        self.needles
            .iter()
            .find(|needle| rest.starts_with(needle))
            .map(|needle| needle.len())
    }

    fn may_begin_a_secret(&self, rest: &[u8]) -> bool {
        self.needles.iter().any(|needle| needle.len() > rest.len() && needle.starts_with(rest))
    }

    fn drain(&mut self, more_may_come: bool) -> Vec<u8> {
        if self.needles.is_empty() {
            return std::mem::take(&mut self.held);
        }
        let mut out = Vec::with_capacity(self.held.len());
        let mut at = 0;
        while at < self.held.len() {
            if more_may_come && self.may_begin_a_secret(&self.held[at..]) {
                break;
            } else if let Some(length) = self.match_at(&self.held[at..]) {
                out.extend_from_slice(HIDDEN);
                at += length;
            } else {
                out.push(self.held[at]);
                at += 1;
            }
        }
        self.held.drain(..at);
        out
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(bytes);
        self.drain(true)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(false)
    }

    pub fn whole(mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = self.push(bytes);
        out.extend(self.finish());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_hidden_even_when_split_or_encoded() {
        let secret: &[u8] = b"hunter2-hunter2";
        for chunk in 1..20 {
            let text = format!(
                "a hunter2-hunter2 b {} c {} hunter2",
                STANDARD.encode(secret),
                hex::encode(secret)
            );
            let mut redactor = Redactor::new([secret]);
            let mut out = Vec::new();
            for part in text.as_bytes().chunks(chunk) {
                out.extend(redactor.push(part));
            }
            out.extend(redactor.finish());
            assert_eq!(
                String::from_utf8_lossy(&out),
                "a [hidden] b [hidden] c [hidden] hunter2"
            );
        }
    }

    #[test]
    fn only_the_start_of_a_secret_is_held_back() {
        assert_eq!(Redactor::new([]).push(b"plain"), b"plain");
        let secret: &[u8] = b"hunter2-hunter2";
        let mut redactor = Redactor::new([secret]);
        assert_eq!(redactor.push(b"ready\n"), b"ready\n");
        assert_eq!(redactor.push(b"see hunt"), b"see ");
        assert_eq!(redactor.push(b"ing\n"), b"hunting\n");
        let mut nested = Redactor::new([b"abcdef".as_slice(), b"abcdefghij"]);
        assert_eq!(nested.push(b"abcdef"), b"");
        assert_eq!(nested.push(b"ghij!"), b"[hidden]!");
    }
}
