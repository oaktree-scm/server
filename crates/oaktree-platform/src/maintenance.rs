use crate::secrets::rewrap_secrets;
use crate::{PlatformError, PlatformService};
use oaktree_auth::{seal_audit_logs, sweep_expired};
use std::time::Duration;

const PAGE: usize = 200;
const KEEP_UNUSED: Duration = Duration::from_secs(24 * 3600);
const CHECK_A_MINUTE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    EverySecond,
    EveryMinute,
    EveryHour,
    FourTimesADay,
}

impl Pace {
    pub const ALL: [Self; 4] =
        [Self::EverySecond, Self::EveryMinute, Self::EveryHour, Self::FourTimesADay];

    pub const fn period(self) -> Duration {
        Duration::from_secs(match self {
            Self::EverySecond => 1,
            Self::EveryMinute => 60,
            Self::EveryHour => 3600,
            Self::FourTimesADay => 6 * 3600,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    OneNode,
    EveryNode,
}

pub struct Chore {
    pub name: &'static str,
    pub pace: Pace,
    pub who: Who,
    pub work: fn(&PlatformService, i64) -> Result<usize, PlatformError>,
}

const fn once(
    name: &'static str,
    pace: Pace,
    work: fn(&PlatformService, i64) -> Result<usize, PlatformError>,
) -> Chore {
    Chore {
        name,
        pace,
        who: Who::OneNode,
        work,
    }
}

const fn everywhere(
    name: &'static str,
    pace: Pace,
    work: fn(&PlatformService, i64) -> Result<usize, PlatformError>,
) -> Chore {
    Chore {
        who: Who::EveryNode,
        ..once(name, pace, work)
    }
}

pub const CHORES: [Chore; 20] = [
    everywhere("get landings ready", Pace::EverySecond, PlatformService::get_landings_ready),
    once("collect webhook news", Pace::EverySecond, PlatformService::collect_webhook_news),
    once("send webhooks", Pace::EverySecond, PlatformService::send_due_webhooks),
    once("reclaim lost jobs", Pace::EverySecond, PlatformService::reclaim_lost_jobs),
    once("work on branches", Pace::EverySecond, PlatformService::work_on_branches),
    everywhere("record refusals", Pace::EverySecond, |service, now_ns| {
        Ok(service.auth().denials().flush(service.catalog(), now_ns)?)
    }),
    everywhere("share upload counts", Pace::EverySecond, PlatformService::share_upload_counts),
    once("seal audit logs", Pace::EveryMinute, |service, now_ns| {
        Ok(seal_audit_logs(service.catalog(), service.keys(), now_ns)?)
    }),
    once("remove expired previews", Pace::EveryMinute, PlatformService::remove_expired_previews),
    once("forget old sign-ins", Pace::EveryMinute, PlatformService::forget_old_sign_ins),
    once("forget expired proofs", Pace::EveryMinute, |service, now_ns| {
        Ok(sweep_expired(service.catalog(), now_ns)?)
    }),
    once("forget old requests", Pace::EveryHour, PlatformService::forget_old_requests),
    once("forget old deliveries", Pace::EveryHour, PlatformService::forget_old_deliveries),
    once("forget stale uploads", Pace::EveryHour, PlatformService::forget_stale_image_uploads),
    once("forget upload counts", Pace::EveryHour, PlatformService::forget_old_upload_counts),
    once("purge deleted repositories", Pace::EveryHour, PlatformService::purge_deleted_repos),
    once("erase closed organizations", Pace::EveryHour, PlatformService::erase_closed_orgs),
    once("rewrap secrets", Pace::EveryHour, PlatformService::rewrap_all_secrets),
    everywhere("check stored objects", Pace::EveryMinute, |service, _| {
        Ok(service.cas().check_for(CHECK_A_MINUTE))
    }),
    everywhere("remove unused objects", Pace::FourTimesADay, |service, _| {
        Ok(service.remove_unused_objects(KEEP_UNUSED)?.removed)
    }),
];

#[derive(Debug)]
pub struct Done {
    pub chore: &'static str,
    pub result: Result<usize, PlatformError>,
}

impl PlatformService {
    pub fn maintain(&self, pace: Pace, now_ns: i64) -> Vec<Done> {
        CHORES
            .iter()
            .filter(|chore| chore.pace == pace)
            .map(|chore| Done {
                chore: chore.name,
                result: (chore.work)(self, now_ns),
            })
            .collect()
    }

    fn rewrap_all_secrets(&self, _now_ns: i64) -> Result<usize, PlatformError> {
        let mut total = 0;
        let mut after: Option<String> = None;
        loop {
            let ((changed, next), _) = self
                .catalog()
                .transact(|tx| rewrap_secrets(tx, self.keys(), after.as_deref(), PAGE))?;
            total += changed;
            if next.is_none() {
                return Ok(total);
            }
            after = next;
        }
    }
}
