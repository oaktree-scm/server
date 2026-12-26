use crate::{PlatformError, PlatformService};
use oaktree_auth::Caller;
pub use oaktree_iam::following::{Followed, News};

impl PlatformService {
    pub fn news(
        &self,
        caller: &Caller,
        followed: Followed<'_>,
        after: Option<u64>,
        limit: usize,
        now_ns: i64,
    ) -> Result<News, PlatformError> {
        Ok(self.iam().news(caller, followed, after, limit, now_ns)?)
    }
}
