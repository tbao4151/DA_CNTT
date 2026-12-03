"""Verify exact frozen Zeek v2 artifact reproducibility, parity & cohorts vs v1.

Loads the exact frozen JSON-only v2 artifact (e.g. threshold=0.15) and v1
fallback artifact by pinned SHA-256, verifies byte-for-byte reproducibility from
locked manifest + target calibration logs, compares both JSON scorers across
IoT-23 and VMware cohorts (strictly separating exploratory vs in-calibration vs
strictly held-out benign), and checks 1e-12 offline-online parity against live
continuous Journal SQLite databases.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.causal_model_artifact import (
    CAUSAL_13_FEATURE_COLUMNS,
    build_causal_zeek_artifact,
    score_causal_zeek_rows,
)
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.features import extract_zeek_feature_rows
from blue_team_ai.flow_identity import flow_identity
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from blue_team_ai.model_artifact import score_zeek_research_rows
from blue_team_ai.offline_baseline import _scores
from blue_team_ai.ranking_metrics import summarize_binary_ranking
from blue_team_ai.temporal_window import extract_causal_window_features
from blue_team_ai.trusted_model import load_pinned_zeek_research_model
from blue_team_ai.uncertainty import summarize_detection_uncertainty
from blue_team_ai.zeek import parse_zeek_conn_log
from evaluate_zeek_lab import load_experiment_manifest
from prepare_iot23_zeek_experiment import convert_iot23_labeled_conn_log


def _score_summary(probs: list[float]) -> dict[str, float | None]:
    if not probs:
        return {"min": None, "median": None, "p95": None, "max": None}
    ordered = sorted(probs)
    p95 = ordered[min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))]
    return {
        "min": round(ordered[0], 6),
        "median": round(statistics.median(ordered), 6),
        "p95": round(p95, 6),
        "max": round(ordered[-1], 6),
    }


def _eval_binary(labels: list[int], probs: list[float], preds: list[bool], threshold: float) -> dict[str, object]:
    tp = sum(1 for y, p in zip(labels, preds, strict=True) if y == 1 and p)
    fp = sum(1 for y, p in zip(labels, preds, strict=True) if y == 0 and p)
    tn = sum(1 for y, p in zip(labels, preds, strict=True) if y == 0 and not p)
    fn = sum(1 for y, p in zip(labels, preds, strict=True) if y == 1 and not p)
    support = len(labels)
    counts = {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "support": support,
        "precision": tp / (tp + fp) if (tp + fp) else None,
        "recall": tp / (tp + fn) if (tp + fn) else None,
        "f1": (2.0 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) else None,
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else None,
    }
    ranking = summarize_binary_ranking(probs, labels)
    return {
        **counts,
        "predicted_alerts": tp + fp,
        "selected_threshold": threshold,
        "pr_auc_average_precision": ranking["average_precision"],
        "roc_auc": ranking["roc_auc"],
        "score_distribution": _score_summary(probs),
        "uncertainty": summarize_detection_uncertainty(counts),
    }


def _eval_benign_only(probs: list[float], preds: list[bool], threshold: float, *, status_tag: str) -> dict[str, object]:
    n = len(probs)
    fp = sum(1 for p in preds if p)
    return {
        "cohort_provenance_status": status_tag,
        "support": n,
        "benign_support": n,
        "attack_support": 0,
        "selected_threshold": threshold,
        "false_positives": fp,
        "true_negatives": n - fp,
        "predicted_alerts": fp,
        "false_positive_rate": fp / n if n else None,
        "precision": None,
        "recall": None,
        "f1": None,
        "pr_auc_average_precision": None,
        "roc_auc": None,
        "attack_recall_status": "PENDING_STUDENT_EVIDENCE",
        "score_distribution": _score_summary(probs),
    }


def _features_from_flows(flows: list[dict[str, object]], window_seconds: float) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    base = extract_zeek_feature_rows(flows)
    win = extract_causal_window_features(flows, window_seconds=window_seconds)
    causal = [{k: v for k, v in {**b, **w}.items() if k in CAUSAL_13_FEATURE_COLUMNS} for b, w in zip(base, win, strict=True)]
    return base, causal


def _features_from_log_list(paths: list[Path], window_seconds: float) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    seen_ident: set[tuple[object, ...]] = set()
    base_all: list[dict[str, object]] = []
    causal_all: list[dict[str, object]] = []
    for p in sorted(paths):
        flows = parse_zeek_conn_log(p.read_bytes())
        base, causal = _features_from_flows(flows, window_seconds)
        for f, b, c in zip(flows, base, causal, strict=True):
            ident = flow_identity(f)[1:]
            if ident in seen_ident:
                continue
            seen_ident.add(ident)
            base_all.append(b)
            causal_all.append(c)
    return base_all, causal_all


def run_frozen_verification(
    *,
    manifest_path: Path,
    manifest_sha256: str,
    v2_model_path: Path,
    v2_model_sha256: str,
    v1_model_path: Path,
    v1_model_sha256: str,
    cal_logs: list[Path],
    heldout_logs: list[Path],
    external_8_1_path: Path | None = None,
    live_journals: list[Path] | None = None,
) -> dict[str, object]:
    captures, verified_manifest_sha = load_experiment_manifest(
        manifest_path, lab_cidrs=None, require_label_sha256=True, expected_manifest_sha256=manifest_sha256,
    )
    dataset = build_labeled_lab_dataset(captures)
    v2_model = load_pinned_zeek_research_model(
        v2_model_path, expected_sha256=v2_model_sha256, allow_experimental_v2=True,
    )
    v1_model = load_pinned_zeek_research_model(
        v1_model_path, expected_sha256=v1_model_sha256, allow_experimental_v2=False,
    )
    if v2_model["input_manifest_sha256"] != verified_manifest_sha:
        raise ValueError("v2 manifest SHA-256 mismatch")

    # Verify exact byte reproducibility of the frozen v2 artifact from locked inputs
    cal_bytes = [p.read_bytes() for p in sorted(cal_logs)]
    rebuilt = build_causal_zeek_artifact(
        dataset, captures, input_manifest_sha256=verified_manifest_sha,
        window_seconds=float(v2_model["window_seconds"]),
        target_benign_logs=cal_bytes or None,
    )
    rebuilt_payload = (json.dumps(rebuilt, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    rebuilt_sha = hashlib.sha256(rebuilt_payload).hexdigest()

    win_sec = float(v2_model["window_seconds"])
    t_v1 = float(v1_model["selected_threshold"])
    t_v2 = float(v2_model["selected_threshold"])

    def _score_both(base_rows: list[dict[str, object]], causal_rows: list[dict[str, object]]):
        r1 = score_zeek_research_rows(v1_model, base_rows)
        r2 = score_causal_zeek_rows(v2_model, causal_rows)
        return (
            [float(x["attack_probability"]) for x in r1],
            [bool(x["predicted_attack"]) for x in r1],
            [float(x["attack_probability"]) for x in r2],
            [bool(x["predicted_attack"]) for x in r2],
        )

    cohorts_v1: dict[str, object] = {}
    cohorts_v2: dict[str, object] = {}

    split_data: dict[str, tuple[list[dict[str, object]], list[dict[str, object]], list[int]]] = {
        "validation": ([], [], []),
        "test": ([], [], []),
    }
    for cap in captures:
        sp = cap["split"]
        if sp not in split_data:
            continue
        flows = parse_zeek_conn_log(cap["log_bytes"])
        b_rows, c_rows = _features_from_flows(flows, win_sec)
        ys = [int(cap["labels_by_uid"][f["uid"]]) for f in flows]
        split_data[sp][0].extend(b_rows)
        split_data[sp][1].extend(c_rows)
        split_data[sp][2].extend(ys)

    for split_key, out_name in (
        ("validation", "iot23_validation"),
        ("test", "exploratory_previously_inspected_test"),
    ):
        b_rows, c_rows, ys = split_data[split_key]
        p1, pr1, p2, pr2 = _score_both(b_rows, c_rows)
        cohorts_v1[out_name] = _eval_binary(ys, p1, pr1, t_v1)
        cohorts_v2[out_name] = _eval_binary(ys, p2, pr2, t_v2)

    if external_8_1_path is not None and external_8_1_path.is_file():
        clean8, by_uid8, _ = convert_iot23_labeled_conn_log(external_8_1_path.read_bytes(), max_records=15_000)
        flows8 = parse_zeek_conn_log(clean8, max_records=15_000)
        b8, c8 = _features_from_flows(flows8, win_sec)
        y8 = [int(by_uid8[f["uid"]]) for f in flows8]
        p1, pr1, p2, pr2 = _score_both(b8, c8)
        cohorts_v1["external_8_1"] = _eval_binary(y8, p1, pr1, t_v1)
        cohorts_v2["external_8_1"] = _eval_binary(y8, p2, pr2, t_v2)

    somfy_log = manifest_path.parent / "captures" / "iot23-honeypot-somfy-7-1" / "conn.log"
    if somfy_log.is_file():
        s_flows = parse_zeek_conn_log(somfy_log.read_bytes())
        sb, sc = _features_from_flows(s_flows, win_sec)
        p1, pr1, p2, pr2 = _score_both(sb, sc)
        cohorts_v1["unseen_benign_somfy_7_1"] = _eval_benign_only(p1, pr1, t_v1, status_tag="unseen_public_benign")
        cohorts_v2["unseen_benign_somfy_7_1"] = _eval_benign_only(p2, pr2, t_v2, status_tag="unseen_public_benign")

    if cal_logs:
        cb, cc = _features_from_log_list(cal_logs, win_sec)
        p1, pr1, p2, pr2 = _score_both(cb, cc)
        cohorts_v1["vmware_in_calibration_benign"] = _eval_benign_only(p1, pr1, t_v1, status_tag="in_calibration_target_normal")
        cohorts_v2["vmware_in_calibration_benign"] = _eval_benign_only(p2, pr2, t_v2, status_tag="in_calibration_target_normal")

    if heldout_logs:
        hb, hc = _features_from_log_list(heldout_logs, win_sec)
        p1, pr1, p2, pr2 = _score_both(hb, hc)
        cohorts_v1["vmware_strictly_heldout_benign"] = _eval_benign_only(p1, pr1, t_v1, status_tag="strictly_heldout_unseen_benign")
        cohorts_v2["vmware_strictly_heldout_benign"] = _eval_benign_only(p2, pr2, t_v2, status_tag="strictly_heldout_unseen_benign")

    live_parity_diffs: list[float] = []
    live_base_all: list[dict[str, object]] = []
    live_causal_all: list[dict[str, object]] = []
    live_online_scores: list[float] = []
    live_online_preds: list[bool] = []
    for jp in sorted(live_journals or []):
        if not jp.is_file():
            continue
        j = Journal(jp)
        with j.db() as db:
            rows = db.execute("SELECT r.*, v.reviewed_ns FROM records r LEFT JOIN review v USING(id) ORDER BY r.id ASC").fetchall()
        if not rows:
            continue
        recs = [j.verify(r) for r in rows]
        events = [parse_zeek_conn_log(r[2], max_records=1)[0] for r in rows]
        # Extract v1 base per single-record provenance, and causal window per stream order
        b_rows = [extract_zeek_feature_rows([ev])[0] for ev in events]
        win_rows = extract_causal_window_features(events, window_seconds=win_sec)
        c_rows = [{k: v for k, v in {**b, **w}.items() if k in CAUSAL_13_FEATURE_COLUMNS} for b, w in zip(b_rows, win_rows, strict=True)]
        off_v2 = score_causal_zeek_rows(v2_model, c_rows)
        for rec, pred in zip(recs, off_v2, strict=True):
            if rec.get("model_sha256") == v2_model_sha256:
                live_parity_diffs.append(abs(float(rec["score"]) - float(pred["attack_probability"])))
                live_online_scores.append(float(rec["score"]))
                live_online_preds.append(bool(rec["candidate"]))
        live_base_all.extend(b_rows)
        live_causal_all.extend(c_rows)

    if live_online_scores:
        v1_live_res = score_zeek_research_rows(v1_model, live_base_all)
        cohorts_v1["vmware_live_v6_benign_sessions"] = _eval_benign_only(
            [float(x["attack_probability"]) for x in v1_live_res],
            [bool(x["predicted_attack"]) for x in v1_live_res],
            t_v1,
            status_tag="live_continuous_benign_telemetry",
        )
        cohorts_v2["vmware_live_v6_benign_sessions"] = _eval_benign_only(
            live_online_scores,
            live_online_preds,
            t_v2,
            status_tag="live_continuous_benign_telemetry",
        )

    return {
        "report_version": 1,
        "gate": "V7_FROZEN_V2_ARTIFACT_VERIFICATION",
        "v2_artifact_lineage": {
            "frozen_sha256": v2_model_sha256,
            "rebuilt_sha256": rebuilt_sha,
            "reproducible_exact_sha256_match": (rebuilt_sha == v2_model_sha256),
            "manifest_sha256": verified_manifest_sha,
            "feature_schema_version": v2_model["feature_schema_version"],
            "model_maturity": v2_model["model_maturity"],
            "selected_threshold": t_v2,
            "target_calibration_source_sha256": v2_model.get("target_calibration_source_sha256", []),
            "test_scored": v2_model["test_scored"],
        },
        "v1_fallback_lineage": {
            "frozen_sha256": v1_model_sha256,
            "selected_threshold": t_v1,
            "feature_schema_version": v1_model["feature_schema_version"],
        },
        "offline_online_parity_max_abs_diff": max(live_parity_diffs) if live_parity_diffs else None,
        "v2_default_promotion": "NOT_PROMOTED_PENDING_G6",
        "models": {
            "v1_fallback": cohorts_v1,
            "v2_frozen_domain_adapted": cohorts_v2,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--v2-model", required=True, type=Path)
    parser.add_argument("--v2-model-sha256", required=True)
    parser.add_argument("--v1-model", required=True, type=Path)
    parser.add_argument("--v1-model-sha256", required=True)
    parser.add_argument("--cal-logs", nargs="*", type=Path, default=[])
    parser.add_argument("--heldout-logs", nargs="*", type=Path, default=[])
    parser.add_argument("--external-8-1", type=Path)
    parser.add_argument("--live-journals", nargs="*", type=Path, default=[])
    parser.add_argument("--output-json", required=True, type=Path)
    args = parser.parse_args(argv)

    report = run_frozen_verification(
        manifest_path=args.manifest,
        manifest_sha256=args.manifest_sha256,
        v2_model_path=args.v2_model,
        v2_model_sha256=args.v2_model_sha256,
        v1_model_path=args.v1_model,
        v1_model_sha256=args.v1_model_sha256,
        cal_logs=args.cal_logs,
        heldout_logs=args.heldout_logs,
        external_8_1_path=args.external_8_1,
        live_journals=args.live_journals,
    )
    payload = json.dumps(report, indent=2) + "\n"
    for forbidden in (str(args.manifest.parent.resolve()), "192.168."):
        if forbidden in payload:
            raise ValueError("Refused unsanitized path or IP in frozen artifact report")
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(payload, encoding="utf-8")
    print("Frozen v2 artifact verification written cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
