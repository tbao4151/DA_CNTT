"""Independent G6 lab experiment protocol, blinded 2-annotator export & evaluator.

Enforces strict separation between Blue Team live AI inference/alerts and offline
independent ground truth. Never feeds labels or script outcomes into the detector
and never confirms alerts on behalf of human analysts.
"""
from __future__ import annotations

import hashlib
import json
import statistics
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path

from .annotation_agreement import MAX_ANNOTATION_BYTES, _bad_constant, _digest, _unique_keys
from .continuous_zeek import Journal
from .ranking_metrics import summarize_binary_ranking
from .uncertainty import summarize_detection_uncertainty
from .zeek import parse_zeek_conn_log

EXPERIMENT_TYPES = frozenset({"benign_control", "authorized_security_experiment"})


def _parse_utc_ns(value: object) -> int:
    if not isinstance(value, str) or not value:
        raise ValueError("Expected non-empty ISO UTC timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include explicit UTC offset")
    return int(parsed.timestamp() * 1_000_000_000)


def build_session_protocol(
    *,
    session_id: str,
    experiment_type: str,
    operator_id: str,
    authorized_cidr: str,
    host_utc: str,
    guest_utc: str,
    max_allowed_skew_ms: float = 2000.0,
    independent_events: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    """Create a verifiable offline G6 session protocol with clock-sync & event log."""
    if not session_id or len(session_id) > 128:
        raise ValueError("Invalid G6 session_id")
    if experiment_type not in EXPERIMENT_TYPES:
        raise ValueError(f"experiment_type must be one of {sorted(EXPERIMENT_TYPES)}")
    if not operator_id or not authorized_cidr:
        raise ValueError("operator_id and authorized_cidr are required")
    host_ns = _parse_utc_ns(host_utc)
    guest_ns = _parse_utc_ns(guest_utc)
    skew_ms = round(abs(host_ns - guest_ns) / 1_000_000, 3)

    normalized_events: list[dict[str, object]] = []
    seen_event_ids: set[str] = set()
    for evt in independent_events:
        eid = evt.get("event_id")
        cat = evt.get("category")
        started = evt.get("started_at_utc")
        ended = evt.get("ended_at_utc")
        if not isinstance(eid, str) or not eid or eid in seen_event_ids:
            raise ValueError("Unique non-empty event_id required for each independent event")
        if not isinstance(cat, str) or not cat:
            raise ValueError("Non-empty category required for each independent event")
        start_ns = _parse_utc_ns(started)
        end_ns = _parse_utc_ns(ended)
        if end_ns < start_ns:
            raise ValueError("Independent event ended_at_utc precedes started_at_utc")
        seen_event_ids.add(eid)
        entry: dict[str, object] = {
            "event_id": eid,
            "category": cat,
            "started_at_utc": started,
            "ended_at_utc": ended,
        }
        if "notes" in evt and isinstance(evt["notes"], str):
            entry["notes"] = evt["notes"]
        for link_key in ("linked_uids", "linked_correlation_groups"):
            if link_key in evt and evt[link_key] is not None:
                raw_links = evt[link_key]
                if not isinstance(raw_links, list) or any(not isinstance(x, str) or not x for x in raw_links):
                    raise ValueError(f"{link_key} must be a list of non-empty strings")
                entry[link_key] = list(dict.fromkeys(raw_links))
        normalized_events.append(entry)

    return {
        "schema_version": 1,
        "session_id": session_id,
        "experiment_type": experiment_type,
        "operator_id": operator_id,
        "authorized_cidr": authorized_cidr,
        "clock_sync": {
            "host_utc": host_utc,
            "guest_utc": guest_utc,
            "skew_ms": skew_ms,
            "max_allowed_skew_ms": float(max_allowed_skew_ms),
            "within_tolerance": skew_ms <= float(max_allowed_skew_ms),
        },
        "labels_isolated_from_detector": True,
        "operator_controlled_only": True,
        "independent_events": normalized_events,
    }


def _canonical_zeek_log_from_events(events: Sequence[Mapping[str, object]]) -> bytes:
    header = (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tcount\tcount\n"
    )
    lines = [header]
    for ev in events:
        ts_val = datetime.fromisoformat(str(ev["event_time_utc"])).timestamp()
        cols = [
            f"{ts_val:.6f}",
            str(ev["uid"]),
            str(ev["src_ip"]),
            str(ev["src_port"]),
            str(ev["dst_ip"]),
            str(ev["dst_port"]),
            str(ev["proto"]),
            "-" if ev["service"] is None else ("(empty)" if ev["service"] == "" else str(ev["service"])),
            "-" if ev["duration_s"] is None else f"{float(ev['duration_s']):.6f}",
            "-" if ev["orig_bytes"] is None else str(int(ev["orig_bytes"])),
            "-" if ev["resp_bytes"] is None else str(int(ev["resp_bytes"])),
            "-" if ev["orig_pkts"] is None else str(int(ev["orig_pkts"])),
            "-" if ev["resp_pkts"] is None else str(int(ev["resp_pkts"])),
        ]
        lines.append("\t".join(cols) + "\n")
    return "".join(lines).encode("utf-8")


def export_blinded_journal_annotations(journal_path: Path, out_dir: Path) -> dict[str, object]:
    """Verify continuous Journal records and export blinded 2-annotator templates.

    Strictly omits AI scores, candidate flags, thresholds, and SOC verdicts so two
    human annotators label network behavior independently without automation bias.
    """
    if journal_path.is_symlink() or not journal_path.is_file():
        raise ValueError("Continuous journal SQLite file is unavailable")
    journal = Journal(journal_path)
    with journal.db() as db:
        rows = db.execute(
            "SELECT r.*, v.reviewed_ns FROM records r LEFT JOIN review v USING(id) ORDER BY r.id ASC"
        ).fetchall()
    if not rows:
        raise ValueError("Continuous journal contains zero scored records")

    parsed_events: list[dict[str, object]] = []
    uids: list[str] = []
    for row in rows:
        journal.verify(row)  # Fail closed on any evidence digest tampering
        raw_record = row[2]
        event, = parse_zeek_conn_log(raw_record, max_records=1)
        parsed_events.append(event)
        uids.append(str(event["uid"]))

    if len(uids) != len(set(uids)):
        raise ValueError("Duplicate Zeek UID in journal")

    conn_bytes = _canonical_zeek_log_from_events(parsed_events)
    parse_zeek_conn_log(conn_bytes)  # Verify reconstructed Zeek log obeys parser contract
    conn_sha256 = hashlib.sha256(conn_bytes).hexdigest()

    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn_path = out_dir / "conn.log"
    conn_path.write_bytes(conn_bytes)

    template = json.dumps(
        {"source_sha256": conn_sha256, "labels_by_uid": dict.fromkeys(uids)},
        ensure_ascii=False, indent=2, allow_nan=False,
    ) + "\n"
    template_bytes = template.encode("utf-8")
    if len(template_bytes) > MAX_ANNOTATION_BYTES:
        raise ValueError("Blinded annotation template exceeds size bound")

    for name in ("annotator_a.json", "annotator_b.json"):
        with (out_dir / name).open("x", encoding="utf-8", newline="\n") as fh:
            fh.write(template)

    tmpl_sha = hashlib.sha256(template_bytes).hexdigest()
    manifest = {
        "schema_version": 1,
        "flow_count": len(uids),
        "conn_log_sha256": conn_sha256,
        "annotator_a_sha256": tmpl_sha,
        "annotator_b_sha256": tmpl_sha,
        "ai_predictions_excluded": True,
        "labels_prepopulated": False,
    }
    (out_dir / "blinded_export_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    return manifest


def _latency_stats(values: list[float]) -> dict[str, object]:
    if not values:
        return {"count": 0, "min": None, "median": None, "p95": None, "max": None}
    ordered = sorted(values)
    p95_idx = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
    return {
        "count": len(ordered),
        "min": round(ordered[0], 3),
        "median": round(statistics.median(ordered), 3),
        "p95": round(ordered[p95_idx], 3),
        "max": round(ordered[-1], 3),
    }


def evaluate_continuous_journal_against_ground_truth(
    journal_path: Path,
    final_labels_bytes: bytes,
    *,
    expected_labels_sha256: str,
    protocol_bytes: bytes | None = None,
    expected_protocol_sha256: str | None = None,
) -> dict[str, object]:
    """Post-session evaluation of continuous Journal alerts vs adjudicated ground truth."""
    if journal_path.is_symlink() or not journal_path.is_file():
        raise ValueError("Continuous journal SQLite file is unavailable")
    _digest(final_labels_bytes, expected_labels_sha256, "final labels", MAX_ANNOTATION_BYTES)
    labels_doc = json.loads(
        final_labels_bytes.decode("utf-8", errors="strict"),
        object_pairs_hook=_unique_keys,
        parse_constant=_bad_constant,
    )
    if (
        not isinstance(labels_doc, dict)
        or "source_sha256" not in labels_doc
        or "labels_by_uid" not in labels_doc
        or not isinstance(labels_doc["labels_by_uid"], dict)
    ):
        raise ValueError("Invalid final_labels JSON schema")

    protocol: dict[str, object] | None = None
    if protocol_bytes is not None:
        if expected_protocol_sha256 is None:
            raise ValueError("expected_protocol_sha256 is required when protocol_bytes is supplied")
        _digest(protocol_bytes, expected_protocol_sha256, "session protocol", MAX_ANNOTATION_BYTES)
        protocol = json.loads(
            protocol_bytes.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_keys,
            parse_constant=_bad_constant,
        )

    journal = Journal(journal_path)
    with journal.db() as db:
        rows = db.execute(
            "SELECT r.*, v.reviewed_ns FROM records r LEFT JOIN review v USING(id) ORDER BY r.id ASC"
        ).fetchall()
    if not rows:
        raise ValueError("Continuous journal contains zero records")

    verified_records = [journal.verify(row) for row in rows]
    uids = [str(rec["uid"]) for rec in verified_records]
    labels_map = labels_doc["labels_by_uid"]
    if set(labels_map) != set(uids):
        raise ValueError("Ground-truth UIDs do not match journal records exactly")
    if any(type(labels_map[u]) is not int or labels_map[u] not in (0, 1) for u in uids):
        raise ValueError("Every UID requires binary integer 0/1 adjudicated ground truth (null/pending refused)")

    tp = fp = tn = fn = 0
    scores: list[float] = []
    truths: list[int] = []
    inf_ms: list[float] = []
    obs_to_issued_ms: list[float] = []
    start_to_obs_ms: list[float] = []
    tp_records: list[Mapping[str, object]] = []

    for rec in verified_records:
        uid = str(rec["uid"])
        truth = int(labels_map[uid])
        pred = bool(rec["candidate"])
        truths.append(truth)
        scores.append(float(rec["score"]))
        if pred and truth == 1:
            tp += 1
            tp_records.append(rec)
        elif pred and truth == 0:
            fp += 1
        elif not pred and truth == 0:
            tn += 1
        else:
            fn += 1
        if "inference_duration_ms" in rec:
            inf_ms.append(float(rec["inference_duration_ms"]))
        if "observed_to_issued_ms" in rec:
            obs_to_issued_ms.append(float(rec["observed_to_issued_ms"]))
        if "event_start_to_observed_ms" in rec:
            start_to_obs_ms.append(float(rec["event_start_to_observed_ms"]))

    support = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    f1 = (2.0 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) else None
    confusion = {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "support": support}
    ranking = summarize_binary_ranking(scores, truths) if len(set(truths)) == 2 else {
        "average_precision": None,
        "roc_auc": None,
        "positive_prevalence": sum(truths) / support,
    }

    # Independent detection latency: link each true-positive alert strictly to its
    # independent event by UID -> correlation_group -> tight time window so
    # unrelated alerts never contaminate detection latency.
    ind_latencies_ms: list[float] = []
    det_latency_status = "NOT_MEASURED_NO_INDEPENDENT_EVENT_CLOCK"
    unlinked_tp_count = 0
    if protocol and protocol.get("independent_events"):
        events_list = list(protocol["independent_events"])
        tol_ms = float(protocol.get("clock_sync", {}).get("max_allowed_skew_ms", 2000.0))
        tol_ns = int(tol_ms * 1_000_000)
        parsed_events = [
            (
                _parse_utc_ns(e["started_at_utc"]),
                _parse_utc_ns(e["ended_at_utc"]),
                set(e.get("linked_uids", ())),
                set(e.get("linked_correlation_groups", ())),
            )
            for e in events_list
        ]
        for rec in tp_records:
            rec_uid = str(rec["uid"])
            rec_cg = str(rec.get("correlation_group") or "")
            rec_issued = int(rec["issued_ns"])
            rec_start = _parse_utc_ns(rec["event_start"])
            matched_start: int | None = None
            for ev_start, _ev_end, uid_links, _cg_links in parsed_events:
                if rec_uid in uid_links and rec_issued >= ev_start:
                    matched_start = ev_start
                    break
            if matched_start is None and rec_cg:
                for ev_start, _ev_end, _uid_links, cg_links in parsed_events:
                    if rec_cg in cg_links and rec_issued >= ev_start:
                        matched_start = ev_start
                        break
            if matched_start is None:
                candidates = [
                    ev_start
                    for ev_start, ev_end, uid_links, cg_links in parsed_events
                    if not uid_links and not cg_links
                    and (ev_start - tol_ns) <= rec_start <= (ev_end + tol_ns)
                    and rec_issued >= ev_start
                ]
                if candidates:
                    matched_start = candidates[0]
            if matched_start is not None:
                ind_latencies_ms.append((rec_issued - matched_start) / 1_000_000)
            else:
                unlinked_tp_count += 1
        if ind_latencies_ms:
            det_latency_status = "MEASURED_AGAINST_LINKED_PROTOCOL_EVENT"
        elif tp_records:
            det_latency_status = "NOT_MEASURED_NO_MATCHED_TP_LINK"

    return {
        "report_version": 1,
        "mode": "post_session_g6_independent_evaluation",
        "session_id": protocol.get("session_id") if protocol else None,
        "experiment_type": protocol.get("experiment_type") if protocol else None,
        "model_lineage": {
            "model_sha256": verified_records[0].get("model_sha256"),
            "feature_version": verified_records[0].get("feature_version"),
            "selected_threshold": verified_records[0].get("threshold"),
            "origin": verified_records[0].get("origin"),
        },
        "ground_truth_sha256": expected_labels_sha256,
        "protocol_sha256": expected_protocol_sha256,
        "confusion_matrix": confusion,
        "metrics": {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "false_positive_rate": fpr,
            "pr_auc_average_precision": ranking["average_precision"],
            "roc_auc": ranking["roc_auc"],
            "predicted_alerts": tp + fp,
            "attack_support": tp + fn,
            "benign_support": fp + tn,
        },
        "flow_level_uncertainty": summarize_detection_uncertainty(confusion),
        "timing_breakdown_ms": {
            "pure_inference_ms": _latency_stats(inf_ms),
            "sensor_observed_to_alert_ms": _latency_stats(obs_to_issued_ms),
            "zeek_event_start_to_observed_ms": _latency_stats(start_to_obs_ms),
            "independent_detection_latency_ms": _latency_stats(ind_latencies_ms) if ind_latencies_ms else None,
            "matched_tp_alerts_for_latency": len(ind_latencies_ms),
            "unlinked_tp_alerts_excluded_from_latency": unlinked_tp_count,
            "detection_latency_status": det_latency_status,
        },
        "ground_truth_auto_confirmed": False,
        "detector_received_labels": False,
    }
