use crate::{PlatformError, PlatformService};
use oaktree_auth::AuthError;
use oaktree_storage::Transaction;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

const UPLOADED: &str = "sys.uploaded_bytes";
const SIGN_UPS: &str = "sys.sign_ups";
const NANOS_PER_DAY: i64 = 86_400_000_000_000;
const SHARE_AT_ONCE: usize = 200;

fn day_of(who: &str, now_ns: i64) -> String {
    format!("{who}/{}", now_ns.div_euclid(NANOS_PER_DAY))
}

fn used_up() -> PlatformError {
    AuthError::RateLimited {
        retry_after_ms: 3_600_000,
    }
    .into()
}

#[derive(Default)]
pub struct UploadCounts(Mutex<HashMap<String, u64>>);

impl UploadCounts {
    fn unshared(&self) -> MutexGuard<'_, HashMap<String, u64>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn add(&self, place: String, bytes: u64) {
        let mut unshared = self.unshared();
        let held = unshared.entry(place).or_default();
        *held = held.saturating_add(bytes);
    }
}

impl PlatformService {
    pub(crate) fn count_sign_up(
        &self,
        tx: &mut Transaction,
        peer: &str,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let today = day_of(peer, now_ns);
        let before: u32 = tx.get(SIGN_UPS, &today)?.unwrap_or(0);
        if before >= self.settings().sign_ups_per_address_per_day {
            return Err(used_up());
        }
        Ok(tx.put(SIGN_UPS, &today, &(before + 1))?)
    }

    pub fn count_upload(
        &self,
        sponsor: &str,
        bytes: u64,
        now_ns: i64,
    ) -> Result<(), PlatformError> {
        let today = day_of(sponsor, now_ns);
        let shared: Option<u64> = self.catalog().look(|tx| tx.get(UPLOADED, &today))?;
        let mut unshared = self.upload_counts().unshared();
        let own = unshared.get(&today).copied().unwrap_or(0).saturating_add(bytes);
        if shared.unwrap_or(0).saturating_add(own) > self.settings().upload_bytes_per_day {
            return Err(used_up());
        }
        unshared.insert(today, own);
        Ok(())
    }

    pub fn share_upload_counts(&self, _now_ns: i64) -> Result<usize, PlatformError> {
        let all: Vec<(String, u64)> =
            std::mem::take(&mut *self.upload_counts().unshared()).into_iter().collect();
        let mut outcome = Ok(all.len());
        for part in all.chunks(SHARE_AT_ONCE) {
            let shared = self.catalog().transact(|tx| -> Result<(), PlatformError> {
                for (place, bytes) in part {
                    let total = tx.get::<u64>(UPLOADED, place)?.unwrap_or(0);
                    tx.put(UPLOADED, place, &total.saturating_add(*bytes))?;
                }
                Ok(())
            });
            if let Err(error) = shared {
                for (place, bytes) in part {
                    self.upload_counts().add(place.clone(), *bytes);
                }
                outcome = Err(error);
            }
        }
        outcome
    }

    pub fn forget_old_counts(&self, now_ns: i64) -> Result<usize, PlatformError> {
        let today = now_ns.div_euclid(NANOS_PER_DAY);
        let is_old = |place: &str| {
            let day = place.rsplit_once('/').and_then(|(_, day)| day.parse::<i64>().ok());
            day.is_none_or(|day| day < today)
        };
        let uploads = self.catalog().sweep(UPLOADED, |place, _: &u64| is_old(place))?;
        Ok(uploads + self.catalog().sweep(SIGN_UPS, |place, _: &u32| is_old(place))?)
    }
}
