"""Zeek sensor health and live telemetry quality assessment (read-only).

Combines live guest sensor checks (Zeek daemon status, least-privilege log reader
authorization, UTC clock skew, NIC checksum offload / ignore_checksums posture)
with continuous telemetry quality screening (bad-checksum history artifacts,
missing optional feature rates, and TCP zero-reply anomalies).
"""
from __future__ import annotations

from collections.abc import Sequence

from .telemetry_quality import inspect_zeek_checksum_offload_artifacts
from .zeek import MAX_LOG_BYTES, parse_zeek_conn_log


def combine_zeek_record_frames(raw_records: Sequence[bytes]) -> bytes | None:
    """Merge verified single-record Journal frames (each with headers) into one TSV."""
    if not raw_records:
        return None
    header_lines: list[str] = []
    body_lines: list[str] = []
    seen_header = False
    for raw in raw_records:
        text = raw.decode("utf-8", errors="strict")
        for line in text.splitlines():
            if not line:
                continue
            if line.startswith("#"):
                if not seen_header:
                    header_lines.append(line)
            else:
                body_lines.append(line)
        seen_header = True
        if sum(len(l) + 1 for l in header_lines) + sum(len(l) + 1 for l in body_lines) > MAX_LOG_BYTES:
            break
    if not header_lines or not body_lines:
        return None
    return ("\n".join([*header_lines, *body_lines]) + "\n").encode("utf-8")


def summarize_telemetry_health(raw_log: bytes) -> dict[str, object]:
    """Summarize bad-checksum and missing-feature telemetry degradation cleanly."""
    diag = inspect_zeek_checksum_offload_artifacts(raw_log)
    events = parse_zeek_conn_log(raw_log)
    n = len(events)
    miss_service = sum(1 for e in events if e["service"] is None)
    miss_dur = sum(1 for e in events if e["duration_s"] is None)
    miss_orig_bytes = sum(1 for e in events if e["orig_bytes"] is None)
    miss_resp_bytes = sum(1 for e in events if e["resp_bytes"] is None)
    warnings = list(diag["warnings"])
    service_miss_rate = round(miss_service / n, 4)
    duration_miss_rate = round(miss_dur / n, 4)
    if service_miss_rate >= 0.8 and n >= 5:
        warnings.append("high_missing_service_rate")
    if duration_miss_rate >= 0.5 and n >= 5:
        warnings.append("high_missing_duration_rate")
    degraded = bool(diag["checksum_offload_suspected"]) or len(warnings) > 0
    return {
        "flow_count": n,
        "bad_resp_checksum_flows": diag["bad_resp_checksum_flows"],
        "bad_orig_checksum_flows": diag["bad_orig_checksum_flows"],
        "tcp_zero_resp_pkts_flows": diag["tcp_zero_resp_pkts_flows"],
        "conn_state_counts": diag["conn_state_counts"],
        "checksum_offload_suspected": diag["checksum_offload_suspected"],
        "missing_rates": {
            "service": service_miss_rate,
            "duration_s": duration_miss_rate,
            "orig_bytes": round(miss_orig_bytes / n, 4),
            "resp_bytes": round(miss_resp_bytes / n, 4),
        },
        "degraded": degraded,
        "warnings": sorted(set(warnings)),
    }


def assess_sensor_health(
    *,
    zeek_running: bool,
    zeek_version: str | None,
    reader_authorized: bool,
    clock_skew_s: float | None,
    ignore_checksums_enabled: bool | None,
    tx_checksumming_on: bool | None = None,
    recent_raw_records: Sequence[bytes] = (),
    evidence_integrity_ok: bool = True,
) -> dict[str, object]:
    """Assess live Zeek sensor posture without silently masking telemetry faults."""
    warnings: list[str] = []
    blockers: list[str] = []

    if not zeek_running:
        blockers.append("zeek_daemon_not_running")
    if not zeek_version:
        blockers.append("zeek_version_unavailable")
    if not reader_authorized:
        blockers.append("least_privilege_reader_unauthorized")
    if not evidence_integrity_ok:
        blockers.append("journal_evidence_integrity_failed")
    if clock_skew_s is None or abs(clock_skew_s) > 2.0:
        warnings.append("utc_clock_skew_exceeds_2s")
    if ignore_checksums_enabled is False:
        warnings.append("zeek_ignore_checksums_disabled_offload_risk")
    elif ignore_checksums_enabled is None:
        warnings.append("zeek_ignore_checksums_status_unknown")

    merged = combine_zeek_record_frames(recent_raw_records)
    telemetry = summarize_telemetry_health(merged) if merged is not None else None
    if telemetry is not None:
        for w in telemetry["warnings"]:
            if w not in warnings:
                warnings.append(str(w))

    if blockers:
        status = "unhealthy"
    elif warnings:
        status = "degraded"
    else:
        status = "healthy"

    return {
        "schema_version": 1,
        "health_status": status,
        "zeek_running": bool(zeek_running),
        "zeek_version": zeek_version,
        "reader_authorized": bool(reader_authorized),
        "clock_skew_s": round(float(clock_skew_s), 3) if clock_skew_s is not None else None,
        "ignore_checksums_enabled": ignore_checksums_enabled,
        "tx_checksumming_on": tx_checksumming_on,
        "telemetry_health": telemetry,
        "blockers": blockers,
        "warnings": sorted(set(warnings)),
        "ignore_checksums_tradeoff": (
            "redef ignore_checksums = T avoids false conn_state=OTH/resp_pkts=0 under virtual NIC "
            "TX checksum offloading, with the trade-off that Zeek will not drop corrupted packets "
            "on the wire; keep isolated inside Host-only lab scope."
        ),
    }
