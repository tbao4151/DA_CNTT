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
    """Bounded per-originator sliding state in ``[t - window_seconds, t]``."""

    def __init__(
        self,
        *,
        window_seconds: float = 60.0,
        max_tracked_hosts: int = MAX_WINDOW_TRACKED_HOSTS,
        max_flows_per_host: int = MAX_FLOWS_PER_HOST_WINDOW,
    ):
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if max_tracked_hosts <= 0 or max_flows_per_host <= 0:
            raise ValueError("Memory limits must be positive")
        self.window_seconds = float(window_seconds)
        self.max_tracked_hosts = int(max_tracked_hosts)
        self.max_flows_per_host = int(max_flows_per_host)
        self._by_src: dict[str, deque[tuple[float, str, int, str, int | None, int | None]]] = defaultdict(deque)
        self._max_ts: dict[str, float] = {}
        self.out_of_order_count = 0
        self.last_out_of_order = False

    def observe(self, event: Mapping[str, object]) -> dict[str, float | int]:
        src_ip = str(event["src_ip"])
        dst_ip = str(event["dst_ip"])
        dst_port = int(event["dst_port"])  # type: ignore[arg-type]
        proto = str(event["proto"])
        ts = _parse_ts_seconds(event["event_time_utc"])
        orig_bytes = event.get("orig_bytes")
        resp_pkts = event.get("resp_pkts")
        if src_ip in self._by_src:
            bucket = self._by_src.pop(src_ip)
            self._by_src[src_ip] = bucket
        else:
            if len(self._by_src) >= self.max_tracked_hosts:
                oldest_key = next(iter(self._by_src))
                del self._by_src[oldest_key]
                self._max_ts.pop(oldest_key, None)
            bucket = self._by_src[src_ip]
        prev_max = self._max_ts.get(src_ip)
        self.last_out_of_order = prev_max is not None and ts < prev_max
        if self.last_out_of_order:
            self.out_of_order_count += 1
        host_max = ts if prev_max is None else max(prev_max, ts)
        self._max_ts[src_ip] = host_max
        bucket.append((
            ts, dst_ip, dst_port, proto,
            int(orig_bytes) if isinstance(orig_bytes, int) and not isinstance(orig_bytes, bool) else None,
            int(resp_pkts) if isinstance(resp_pkts, int) and not isinstance(resp_pkts, bool) else None,
        ))
        while len(bucket) > self.max_flows_per_host:
            bucket.popleft()
        # Expire entries older than host_max - 2*window so out-of-order late closes retain
        # older neighbors, while [cutoff, ts] strictly prevents future leakage.
        retain_floor = host_max - (2.0 * self.window_seconds)
        if any(row[0] < retain_floor for row in bucket):
            filtered = deque(row for row in bucket if row[0] >= retain_floor)
            self._by_src[src_ip] = filtered
            bucket = filtered
        cutoff = ts - self.window_seconds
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

    def to_state(self) -> dict[str, object]:
        """Serialize bounded window state for atomic SQLite checkpointing."""
        return {
            "schema_version": TEMPORAL_WINDOW_SCHEMA_VERSION,
            "window_seconds": self.window_seconds,
            "max_tracked_hosts": self.max_tracked_hosts,
            "max_flows_per_host": self.max_flows_per_host,
            "out_of_order_count": self.out_of_order_count,
            "hosts": {
                src: {
                    "max_ts": self._max_ts[src],
                    "rows": [list(row) for row in bucket],
                }
                for src, bucket in self._by_src.items()
            },
        }

    @classmethod
    def from_state(cls, payload: Mapping[str, object]) -> "CausalWindowState":
        if not isinstance(payload, Mapping) or payload.get("schema_version") != TEMPORAL_WINDOW_SCHEMA_VERSION:
            raise ValueError("Incompatible causal window state checkpoint")
        state = cls(
            window_seconds=float(payload["window_seconds"]),  # type: ignore[arg-type]
            max_tracked_hosts=int(payload.get("max_tracked_hosts", MAX_WINDOW_TRACKED_HOSTS)),  # type: ignore[arg-type]
            max_flows_per_host=int(payload.get("max_flows_per_host", MAX_FLOWS_PER_HOST_WINDOW)),  # type: ignore[arg-type]
        )
        state.out_of_order_count = int(payload.get("out_of_order_count", 0))  # type: ignore[arg-type]
        hosts = payload.get("hosts", {})
        if not isinstance(hosts, Mapping) or len(hosts) > state.max_tracked_hosts:
            raise ValueError("Invalid causal window host checkpoint")
        for src, entry in hosts.items():
            if not isinstance(src, str) or not isinstance(entry, Mapping):
                raise ValueError("Invalid causal window host entry")
            rows = entry.get("rows", [])
            if not isinstance(rows, list) or len(rows) > state.max_flows_per_host:
                raise ValueError("Invalid causal window host rows")
            bucket = deque()
            for row in rows:
                ts, dst_ip, dst_port, proto, orig_bytes, resp_pkts = row
                bucket.append((
                    float(ts), str(dst_ip), int(dst_port), str(proto),
                    int(orig_bytes) if orig_bytes is not None else None,
                    int(resp_pkts) if resp_pkts is not None else None,
                ))
            state._by_src[src] = bucket
            state._max_ts[src] = float(entry["max_ts"])  # type: ignore[arg-type]
        return state


def extract_causal_window_features(
    events: Sequence[Mapping[str, object]],
    *,
    window_seconds: float = 60.0,
) -> list[dict[str, float | int]]:
    """Compute aligned causal temporal-window features for an ordered event batch."""
    state = CausalWindowState(window_seconds=window_seconds)
    return [state.observe(event) for event in events]
