use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

pub struct Seats<K: Eq + Hash + Clone> {
    held: Mutex<HashMap<K, usize>>,
    limit: usize,
}

pub struct Seat<K: Eq + Hash + Clone> {
    seats: Arc<Seats<K>>,
    key: K,
}

impl<K: Eq + Hash + Clone> Seats<K> {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::default(),
            limit,
        })
    }

    fn held(&self) -> MutexGuard<'_, HashMap<K, usize>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn take(self: &Arc<Self>, key: K) -> Option<Seat<K>> {
        let mut held = self.held();
        let count = held.entry(key.clone()).or_insert(0);
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(Seat {
            seats: Arc::clone(self),
            key,
        })
    }

    pub fn total(&self) -> usize {
        self.held().values().sum()
    }
}

impl<K: Eq + Hash + Clone> Drop for Seat<K> {
    fn drop(&mut self) {
        let mut held = self.seats.held();
        if let Some(count) = held.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.key);
            }
        }
    }
}

pub fn neighborhood(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seats_come_back_and_the_table_empties() -> Result<(), std::net::AddrParseError> {
        let seats = Seats::new(2);
        let first = seats.take("a");
        let second = seats.take("a");
        assert!(first.is_some() && second.is_some() && seats.take("a").is_none());
        assert!(seats.take("b").is_some());
        drop(first);
        assert!(seats.take("a").is_some());
        drop(second);
        assert_eq!(seats.total(), 0);
        assert!(seats.held().is_empty());
        assert_eq!(neighborhood("::ffff:192.0.2.1".parse()?), "192.0.2.1");
        assert_eq!(neighborhood("2001:db8:1:2:3::9".parse()?), "2001:db8:1:2::/64");
        Ok(())
    }
}
