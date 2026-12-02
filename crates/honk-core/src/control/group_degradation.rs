use std::num::NonZeroUsize;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use honk_outbound::alive::{IpVersion, ProbeDomain};
use honk_outbound::group::GroupManager;
use lru::LruCache;
use parking_lot::Mutex;

pub(crate) fn warn(manager: &GroupManager, group: &str, domain: ProbeDomain, family: IpVersion) {
    let Some(degradation) = manager.group_degradation(group, domain, family) else {
        return;
    };
    type Key = (String, ProbeDomain, IpVersion);
    static WARNINGS: LazyLock<Mutex<LruCache<Key, Instant>>> =
        LazyLock::new(|| Mutex::new(LruCache::new(NonZeroUsize::new(1024).unwrap())));
    let due = {
        let mut warnings = WARNINGS.lock();
        let key = (group.to_owned(), domain, family);
        let due = warnings
            .get(&key)
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(10));
        if due {
            warnings.put(key, Instant::now());
        }
        due
    };
    crate::logging::warn_on_entry!(
        due,
        group,
        ?domain,
        ?family,
        selected_member = degradation.selected_member,
        effective_leaf = degradation.effective_leaf,
        degraded_reason = degradation.degraded_reason,
        "Outbound group has no usable selection"
    );
}
