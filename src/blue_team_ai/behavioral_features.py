"""Portless behavioral and log-scaled flow feature transforms for Zeek conn.log research."""
from __future__ import annotations

import math

from .features import LAB_FEATURE_COLUMNS, ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_features

BEHAVIORAL_DERIVED_COLUMNS = (
    "log1p_orig_bytes",
    "log1p_resp_bytes",
    "orig_zero_resp",
    "tcp_zero_resp",
    "pkt_ratio_resp_orig",
    "bytes_per_orig_pkt",
)

BEHAVIORAL_PORTLESS_COLUMNS = (
    "proto",
    "service",
    "duration_s",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
) + BEHAVIORAL_DERIVED_COLUMNS

FLOW_BEHAVIORAL_V4_COLUMNS = LAB_FEATURE_COLUMNS + BEHAVIORAL_DERIVED_COLUMNS


def _derived_from_base(base: dict[str, object]) -> dict[str, object]:
    orig_bytes = float(base["orig_bytes"] or 0.0)
    resp_bytes = float(base["resp_bytes"] or 0.0)
    orig_pkts = float(base["orig_pkts"] or 0.0)
    resp_pkts = float(base["resp_pkts"] or 0.0)
    proto = str(base["proto"] or ZEEK_MISSING_CATEGORY_TOKEN).lower()
    zero_resp = 1.0 if resp_pkts == 0.0 else 0.0
    return {
        "log1p_orig_bytes": math.log1p(max(0.0, orig_bytes)),
        "log1p_resp_bytes": math.log1p(max(0.0, resp_bytes)),
        "orig_zero_resp": zero_resp,
        "tcp_zero_resp": 1.0 if (proto == "tcp" and zero_resp == 1.0) else 0.0,
        "pkt_ratio_resp_orig": resp_pkts / (orig_pkts + 1.0),
        "bytes_per_orig_pkt": orig_bytes / (orig_pkts + 1.0),
    }


def extract_behavioral_portless_features(flow: dict) -> dict[str, object]:
    """Derive 13 portless behavioral Zeek features safe against src/dst port memorization."""
    base = extract_zeek_features(flow)
    proto = str(base["proto"] or ZEEK_MISSING_CATEGORY_TOKEN).lower()
    service = base["service"] if base["service"] is not None else ZEEK_MISSING_CATEGORY_TOKEN
    return {
        "proto": proto,
        "service": service,
        "duration_s": base["duration_s"],
        "orig_bytes": base["orig_bytes"],
        "resp_bytes": base["resp_bytes"],
        "orig_pkts": base["orig_pkts"],
        "resp_pkts": base["resp_pkts"],
        **_derived_from_base(base),
    }


def extract_flow_behavioral_v4_features(flow: dict) -> dict[str, object]:
    """Combine 9 base v1 Zeek fields (raw missing service preserved) with 6 behavioral transforms."""
    base = extract_zeek_features(flow)
    return {**base, **_derived_from_base(base)}


def augment_v1_feature_row(base: dict[str, object]) -> dict[str, object]:
    """Project a validated 9-feature v1 dictionary onto extended behavioral columns cleanly."""
    return {**base, **_derived_from_base(base)}
