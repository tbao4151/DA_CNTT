"""Causal, online-computable 60-second temporal-window features over Zeek flows.

Strictly uses only past and current events per originator IP (never future
flows, labels, or UIDs). Intended for offline G2 research comparisons and
future streaming integration under an explicit schema version.
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone

TEMPORAL_WINDOW_SCHEMA_VERSION = 2
TEMPORAL_WINDOW_FEATURE_COLUMNS = (
    "win_orig_flow_count_60s",
    "win_orig_unique_dst_ip_60s",
    "win_orig_unique_dst_port_60s",
    "win_orig_zero_resp_ratio_60s",
    "win_orig_tcp_zero_resp_ratio_60s",
    "win_orig_mean_orig_bytes_60s",
)
MAX_WINDOW_TRACKED_HOSTS = 50_000
MAX_FLOWS_PER_HOST_WINDOW = 5_000


def _parse_ts_seconds(event_time_utc: object) -> float:
    if not isinstance(event_time_utc, str) or not event_time_utc:
        raise ValueError("Expected ISO UTC event_time_utc")
    parsed = datetime.fromisoformat(event_time_utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


class CausalWindowState:
    """Bounded per-originator sliding state in [t - window_seconds, t]."""

    def __init__(self, *, window_seconds: float = 60.0):
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = float(window_seconds)
        self._by_src: dict[str, deque[tuple[float, str, int, str, int | None, int | None]]] = defaultdict(deque)

    def observe(self, event: Mapping[str, object]) -> dict[str, float | int]:
        src_ip = str(event["src_ip"])
        dst_ip = str(event["dst_ip"])
        dst_port = int(event["dst_port"])  # type: ignore[arg-type]
        proto = str(event["proto"])
        ts = _parse_ts_seconds(event["event_time_utc"])
        orig_bytes = event.get("orig_bytes")
        resp_pkts = event.get("resp_pkts")
        if src_ip not in self._by_src and len(self._by_src) >= MAX_WINDOW_TRACKED_HOSTS:
            oldest_key = next(iter(self._by_src))
            del self._by_src[oldest_key]
        bucket = self._by_src[src_ip]
        bucket.append((
            ts, dst_ip, dst_port, proto,
            int(orig_bytes) if isinstance(orig_bytes, int) and not isinstance(orig_bytes, bool) else None,
            int(resp_pkts) if isinstance(resp_pkts, int) and not isinstance(resp_pkts, bool) else None,
        ))
        while len(bucket) > MAX_FLOWS_PER_HOST_WINDOW:
            bucket.popleft()
        cutoff = ts - self.window_seconds
        # When records arrive monotonically in event time, expire old entries;
        # still filter strictly to [cutoff, ts] so out-of-order close order
        # never leaks future start-time records.
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()
        window_rows = [row for row in bucket if cutoff <= row[0] <= ts]
        total = len(window_rows) or 1
        unique_ips = len({row[1] for row in window_rows})
        unique_ports = len({row[2] for row in window_rows})
        zero_resp = sum(1 for row in window_rows if row[5] == 0)
        tcp_zero_resp = sum(1 for row in window_rows if row[3] == "tcp" and row[5] == 0)
        byte_vals = [row[4] for row in window_rows if row[4] is not None]
        mean_bytes = (sum(byte_vals) / len(byte_vals)) if byte_vals else 0.0
        return {
            "win_orig_flow_count_60s": len(window_rows),
            "win_orig_unique_dst_ip_60s": unique_ips,
            "win_orig_unique_dst_port_60s": unique_ports,
            "win_orig_zero_resp_ratio_60s": zero_resp / total,
            "win_orig_tcp_zero_resp_ratio_60s": tcp_zero_resp / total,
            "win_orig_mean_orig_bytes_60s": float(mean_bytes),
        }


def extract_causal_window_features(
    events: Sequence[Mapping[str, object]],
    *,
    window_seconds: float = 60.0,
) -> list[dict[str, float | int]]:
    """Compute aligned causal temporal-window features for an ordered event batch."""
    state = CausalWindowState(window_seconds=window_seconds)
    return [state.observe(event) for event in events]
