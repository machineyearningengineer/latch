//! The audit event of one request to an upstream.

use std::time::Instant;

use latch_kernel::Verdict;

use crate::hub::state::HubState;
use crate::presets::TokenUsage;
use crate::store::{NewEvent, Store};

#[allow(clippy::too_many_arguments)]
pub(super) fn record_hub_event(
    state: &HubState,
    lease_id: [u8; 16],
    principal_id: [u8; 16],
    on_behalf_of_id: Option<[u8; 16]>,
    route: &str,
    model: Option<&str>,
    verdict: Verdict,
    status: i64,
    start: Instant,
    usage: TokenUsage,
    cost_micros: u64,
) {
    let Ok(store) = Store::open(&state.db_path) else {
        return;
    };
    let decision = match verdict {
        Verdict::Allow => 1,
        Verdict::Gate => 2,
        Verdict::Deny => 3,
        Verdict::Hide => 4,
    };
    let _ = store.record_event(&NewEvent {
        lease_id,
        principal_id,
        on_behalf_of_id,
        route,
        model,
        decision,
        status,
        latency_us: i64::try_from(start.elapsed().as_micros()).unwrap_or(0),
        input_tokens: i64::try_from(usage.input_tokens).unwrap_or(0),
        output_tokens: i64::try_from(usage.output_tokens).unwrap_or(0),
        cache_read_tokens: i64::try_from(usage.cache_read_tokens).unwrap_or(0),
        cache_write_tokens: i64::try_from(usage.cache_write_tokens).unwrap_or(0),
        cost_micros: i64::try_from(cost_micros).unwrap_or(0),
        pricing_ver: Some(state.presets.pricing.version.as_str()),
    });
}
