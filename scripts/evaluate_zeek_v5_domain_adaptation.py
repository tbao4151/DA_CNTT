"""V5 G1/G2 Domain-Shift Diagnosis, Adaptation, Calibration & Anomaly Study.

Evaluates why public IoT-23 models suffered 81%-86% benign false-positive rates on
VMware Host-only telemetry (Zeek virtual-NIC checksum offload artifacts causing
``conn_state=OTH`` and ``resp_pkts=0``), compares domain-adaptation, Platt score
calibration, Isolation Forest anomaly detection, Random Forest, causal-window LR,
baseline 9-feature LR, and rule-based detectors.

Strict scientific invariants:
- Previously inspected IoT-23 TEST is explicitly marked ``exploratory_previously_inspected_test``.
- Strictly unseen VMware ``vmware_post_checksum_fix_heldout`` and IoT-23 ``external_8_1`` /
  ``unseen_benign_somfy_7_1`` are NEVER touched during fitting, calibration, or threshold selection.
- Target-domain VMware benign sessions are tagged ``unadjudicated_target_normal`` and never
  claim attack recall without operator-controlled security experiments (G6 PENDING_STUDENT_EVIDENCE).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.cross_split_overlap import screen_uid_independent_cross_split_overlap
from blue_team_ai.features import (
    LAB_FEATURE_COLUMNS,
    ZEEK_MISSING_CATEGORY_TOKEN,
    extract_zeek_feature_rows,
)
from blue_team_ai.flow_identity import flow_identity
from blue_team_ai.offline_baseline import _scores
from blue_team_ai.ranking_metrics import summarize_binary_ranking
from blue_team_ai.telemetry_quality import inspect_zeek_checksum_offload_artifacts
from blue_team_ai.temporal_window import (
    TEMPORAL_WINDOW_FEATURE_COLUMNS,
    extract_causal_window_features,
)
from blue_team_ai.uncertainty import summarize_detection_uncertainty
from blue_team_ai.zeek import parse_zeek_conn_log
from evaluate_zeek_lab import load_experiment_manifest
from prepare_iot23_zeek_experiment import convert_iot23_labeled_conn_log

PORTLESS_BASE_COLUMNS = tuple(c for c in LAB_FEATURE_COLUMNS if c not in ("src_port", "dst_port"))
CAUSAL_13_COLUMNS = PORTLESS_BASE_COLUMNS + TEMPORAL_WINDOW_FEATURE_COLUMNS
THRESHOLDS = (0.10, 0.20, 0.25, 0.40, 0.50, 0.60, 0.75, 0.85, 0.90)


def _to_frame(rows: list[dict[str, object]], columns: tuple[str, ...]) -> pd.DataFrame:
    df = pd.DataFrame([{k: r[k] for k in columns} for r in rows])
    for cat in ("proto", "service"):
        if cat in columns:
            df[cat] = df[cat].map(lambda v: ZEEK_MISSING_CATEGORY_TOKEN if v is None else v)
    for col in columns:
        if col not in ("proto", "service"):
            df[col] = pd.to_numeric(df[col], errors="raise")
    return df.loc[:, list(columns)]


def _make_pipeline(columns: tuple[str, ...], estimator) -> Pipeline:
    cat_cols = [c for c in ("proto", "service") if c in columns]
    num_cols = [c for c in columns if c not in ("proto", "service")]
    pre = ColumnTransformer(
        transformers=[
            ("categorical", OneHotEncoder(handle_unknown="ignore", max_categories=32), cat_cols),
            ("numeric", Pipeline([("imputer", SimpleImputer(strategy="median")), ("scale", StandardScaler())]), num_cols),
        ],
        sparse_threshold=1.0,
    )
    return Pipeline([("preprocessing", pre), ("classifier", estimator)])


def _platt_calibrate(val_probs: np.ndarray, val_labels: list[int], target_probs: np.ndarray) -> np.ndarray:
    eps = 1e-6
    clipped_val = np.clip(np.asarray(val_probs, dtype=float), eps, 1.0 - eps)
    val_logits = np.log(clipped_val / (1.0 - clipped_val)).reshape(-1, 1)
    calibrator = LogisticRegression(C=1.0, max_iter=500, random_state=42)
    calibrator.fit(val_logits, val_labels)
    clipped_t = np.clip(np.asarray(target_probs, dtype=float), eps, 1.0 - eps)
    t_logits = np.log(clipped_t / (1.0 - clipped_t)).reshape(-1, 1)
    return calibrator.predict_proba(t_logits)[:, 1]


def _eval_binary(labels: list[int], scores: np.ndarray, threshold: float) -> dict[str, object]:
    counts = _scores(labels, np.asarray(scores, dtype=float), threshold)
    ranking = summarize_binary_ranking([float(s) for s in scores], labels)
    return {
        **counts,
        "predicted_alerts": int(counts["tp"]) + int(counts["fp"]),
        "selected_threshold": float(threshold),
        "pr_auc_average_precision": ranking["average_precision"],
        "roc_auc": ranking["roc_auc"],
        "positive_prevalence": ranking["positive_prevalence"],
        "uncertainty": summarize_detection_uncertainty(counts),
    }


def _eval_benign_only(scores: np.ndarray, threshold: float) -> dict[str, object]:
    n = len(scores)
    alerts = int(np.sum(np.asarray(scores, dtype=float) >= threshold))
    fpr = alerts / n if n else None
    return {
        "support": n,
        "benign_support": n,
        "attack_support": 0,
        "selected_threshold": float(threshold),
        "false_positives": alerts,
        "true_negatives": n - alerts,
        "predicted_alerts": alerts,
        "false_positive_rate": fpr,
        "precision": None,
        "recall": None,
        "f1": None,
        "pr_auc_average_precision": None,
        "roc_auc": None,
        "attack_recall_status": "PENDING_STUDENT_EVIDENCE",
        "score_summary": {
            "min": round(float(np.min(scores)), 6) if n else None,
            "median": round(float(np.median(scores)), 6) if n else None,
            "max": round(float(np.max(scores)), 6) if n else None,
        },
    }


def _select_validation_threshold(val_labels: list[int], val_scores: np.ndarray) -> float:
    grid = {t: _scores(val_labels, val_scores, t) for t in THRESHOLDS}
    return max(grid, key=lambda t: (grid[t]["f1"], -grid[t]["fp"], t))


def _select_calibration_constrained_threshold(
    val_labels: list[int],
    val_scores: np.ndarray,
    cal_benign_scores: np.ndarray | None,
    *,
    max_cal_fpr: float = 0.05,
) -> float:
    if cal_benign_scores is None or len(cal_benign_scores) == 0:
        return _select_validation_threshold(val_labels, val_scores)
    feasible = []
    for t in THRESHOLDS:
        cal_fpr = float(np.mean(cal_benign_scores >= t))
        if cal_fpr <= max_cal_fpr:
            feasible.append((t, cal_fpr))
    if not feasible:
        # Pick highest threshold that minimizes target benign FPR while retaining ties by val F1
        min_fpr = min(float(np.mean(cal_benign_scores >= t)) for t in THRESHOLDS)
        feasible = [(t, min_fpr) for t in THRESHOLDS if float(np.mean(cal_benign_scores >= t)) == min_fpr]
    val_grid = {t: _scores(val_labels, val_scores, t) for t, _ in feasible}
    return max(
        [t for t, _ in feasible],
        key=lambda t: (val_grid[t]["f1"], -float(np.mean(cal_benign_scores >= t)), -val_grid[t]["fp"], t),
    )


def _describe_cohort(raw_logs: list[bytes]) -> dict[str, object]:
    seen_identities: set[tuple[object, ...]] = set()
    rows: list[dict[str, object]] = []
    diag_agg = {
        "total_flows": 0,
        "tcp_flows": 0,
        "tcp_zero_resp_pkts_flows": 0,
        "bad_resp_checksum_flows": 0,
        "bad_orig_checksum_flows": 0,
        "missing_service_flows": 0,
    }
    conn_states: Counter[str] = Counter()
    for raw in raw_logs:
        d = inspect_zeek_checksum_offload_artifacts(raw)
        for k in diag_agg:
            diag_agg[k] += int(d[k])
        for cs, cnt in dict(d["conn_state_counts"]).items():
            conn_states[cs] += int(cnt)
        flows = parse_zeek_conn_log(raw)
        base = extract_zeek_feature_rows(flows)
        win = extract_causal_window_features(flows, window_seconds=60.0)
        for f, b, w in zip(flows, base, win, strict=True):
            ident = flow_identity(f)[1:]
            if ident in seen_identities:
                continue
            seen_identities.add(ident)
            rows.append({**b, **w})

    n = len(rows) or 1
    protos = Counter(str(r["proto"]) for r in rows)
    svcs = Counter(str(r["service"]) for r in rows)
    resp_zero = sum(1 for r in rows if r["resp_pkts"] == 0)
    dur_vals = [float(r["duration_s"]) for r in rows if r["duration_s"] is not None]
    ob_vals = [int(r["orig_bytes"]) for r in rows if r["orig_bytes"] is not None]
    rb_vals = [int(r["resp_bytes"]) for r in rows if r["resp_bytes"] is not None]
    return {
        "unique_flows": len(rows),
        "checksum_offload_aggregate": {
            **diag_agg,
            "conn_state_top": dict(conn_states.most_common(6)),
            "checksum_offload_suspected": (
                diag_agg["bad_resp_checksum_flows"] > 0 or diag_agg["bad_orig_checksum_flows"] > 0
            ),
        },
        "proto_distribution": dict(protos),
        "service_distribution_top": dict(svcs.most_common(6)),
        "missing_rates": {
            "service_none_rate": round(sum(r["service"] is None for r in rows) / n, 4),
            "duration_none_rate": round(sum(r["duration_s"] is None for r in rows) / n, 4),
            "orig_bytes_none_rate": round(sum(r["orig_bytes"] is None for r in rows) / n, 4),
            "resp_pkts_zero_rate": round(resp_zero / n, 4),
        },
        "numeric_medians": {
            "duration_s": round(float(np.median(dur_vals)), 6) if dur_vals else None,
            "orig_bytes": float(np.median(ob_vals)) if ob_vals else None,
            "resp_bytes": float(np.median(rb_vals)) if rb_vals else None,
            "win_orig_tcp_zero_resp_ratio_60s": round(
                float(np.median([float(r["win_orig_tcp_zero_resp_ratio_60s"]) for r in rows])), 4
            ) if rows else None,
        },
    }


def _load_unique_logs(paths: list[Path]) -> list[bytes]:
    seen_sha: set[str] = set()
    out: list[bytes] = []
    for p in sorted(paths):
        raw = p.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        if sha in seen_sha:
            continue
        seen_sha.add(sha)
        out.append(raw)
    return out


def _featurize_log_list(raw_logs: list[bytes]) -> list[dict[str, object]]:
    seen_ident: set[tuple[object, ...]] = set()
    rows: list[dict[str, object]] = []
    for raw in raw_logs:
        flows = parse_zeek_conn_log(raw)
        base = extract_zeek_feature_rows(flows)
        win = extract_causal_window_features(flows, window_seconds=60.0)
        for f, b, w in zip(flows, base, win, strict=True):
            ident = flow_identity(f)[1:]
            if ident in seen_ident:
                continue
            seen_ident.add(ident)
            rows.append({**b, **w})
    return rows


def run_v5_study(
    *,
    corpus_dir: Path,
    external_8_1_path: Path | None = None,
    vmware_prefix_logs: list[Path] | None = None,
    vmware_cal_logs: list[Path] | None = None,
    vmware_heldout_logs: list[Path] | None = None,
) -> dict[str, object]:
    manifest_path = corpus_dir / "manifest.json"
    captures, manifest_sha = load_experiment_manifest(
        manifest_path, lab_cidrs=None, require_label_sha256=True,
    )
    screen_uid_independent_cross_split_overlap(captures)

    by_split: dict[str, tuple[list[dict[str, object]], list[int]]] = {
        "train": ([], []),
        "validation": ([], []),
        "test": ([], []),
    }
    train_raw_logs: list[bytes] = []
    for cap in captures:
        if cap["split"] == "train":
            train_raw_logs.append(cap["log_bytes"])
        flows = parse_zeek_conn_log(cap["log_bytes"])
        base = extract_zeek_feature_rows(flows)
        win = extract_causal_window_features(flows, window_seconds=60.0)
        lbl = cap["labels_by_uid"]
        feats, ys = by_split[cap["split"]]
        for f, b, w in zip(flows, base, win, strict=True):
            feats.append({**b, **w})
            ys.append(int(lbl[f["uid"]]))

    x_tr, y_tr = by_split["train"]
    x_va, y_va = by_split["validation"]
    x_te, y_te = by_split["test"]

    labeled_cohorts: dict[str, tuple[list[dict[str, object]], list[int]]] = {
        "iot23_validation": (x_va, y_va),
        "exploratory_previously_inspected_test": (x_te, y_te),
    }
    external_meta = None
    if external_8_1_path is not None and external_8_1_path.is_file():
        raw8 = external_8_1_path.read_bytes()
        clean8, by_uid8, counts8 = convert_iot23_labeled_conn_log(raw8, max_records=15_000)
        flows8 = parse_zeek_conn_log(clean8, max_records=15_000)
        base8 = extract_zeek_feature_rows(flows8)
        win8 = extract_causal_window_features(flows8, window_seconds=60.0)
        labeled_cohorts["external_8_1"] = (
            [{**b, **w} for b, w in zip(base8, win8, strict=True)],
            [by_uid8[f["uid"]] for f in flows8],
        )
        external_meta = {"raw_sha256": hashlib.sha256(raw8).hexdigest(), **counts8}

    somfy_log = corpus_dir / "captures" / "iot23-honeypot-somfy-7-1" / "conn.log"
    somfy_lbl = corpus_dir / "captures" / "iot23-honeypot-somfy-7-1" / "labels.json"
    if somfy_log.is_file() and somfy_lbl.is_file():
        s_flows = parse_zeek_conn_log(somfy_log.read_bytes())
        s_base = extract_zeek_feature_rows(s_flows)
        s_win = extract_causal_window_features(s_flows, window_seconds=60.0)
        s_map = json.loads(somfy_lbl.read_text(encoding="utf-8"))["labels_by_uid"]
        labeled_cohorts["unseen_benign_somfy_7_1"] = (
            [{**b, **w} for b, w in zip(s_base, s_win, strict=True)],
            [int(s_map[f["uid"]]) for f in s_flows],
        )

    prefix_raw = _load_unique_logs(vmware_prefix_logs or [])
    cal_raw = _load_unique_logs(vmware_cal_logs or [])
    heldout_raw = _load_unique_logs(vmware_heldout_logs or [])

    benign_cohorts: dict[str, list[dict[str, object]]] = {}
    if prefix_raw:
        benign_cohorts["vmware_pre_checksum_fix"] = _featurize_log_list(prefix_raw)
    if cal_raw:
        benign_cohorts["vmware_post_checksum_fix_calibration"] = _featurize_log_list(cal_raw)
    if heldout_raw:
        benign_cohorts["vmware_post_checksum_fix_heldout"] = _featurize_log_list(heldout_raw)

    diagnostics = {
        "iot23_train": _describe_cohort(train_raw_logs),
        **({"vmware_pre_checksum_fix": _describe_cohort(prefix_raw)} if prefix_raw else {}),
        **({"vmware_post_checksum_fix_calibration": _describe_cohort(cal_raw)} if cal_raw else {}),
        **({"vmware_post_checksum_fix_heldout": _describe_cohort(heldout_raw)} if heldout_raw else {}),
    }

    models_report: dict[str, object] = {}

    def _record_model(
        key: str,
        *,
        family: str,
        features_desc: str,
        target_adapted: bool,
        scorer,
        threshold: float,
    ) -> None:
        cohorts: dict[str, object] = {}
        for cname, (rows, ys) in labeled_cohorts.items():
            scores = scorer(rows)
            if set(ys) == {0}:
                cohorts[cname] = _eval_benign_only(scores, threshold)
            else:
                cohorts[cname] = _eval_binary(ys, scores, threshold)
        for cname, rows in benign_cohorts.items():
            scores = scorer(rows)
            cohorts[cname] = _eval_benign_only(scores, threshold)
        models_report[key] = {
            "family": family,
            "features": features_desc,
            "uses_target_calibration_benign": target_adapted,
            "cohorts": cohorts,
        }

    # 1. Non-AI Single-flow Rule
    _record_model(
        "rule_tcp_zero_reply",
        family="non_ai_rule",
        features_desc="proto=tcp & resp_pkts=0",
        target_adapted=False,
        scorer=lambda rows: np.array([1.0 if (r["proto"] == "tcp" and r["resp_pkts"] == 0) else 0.0 for r in rows]),
        threshold=0.5,
    )

    # 2. Non-AI Window Rule
    _record_model(
        "rule_window_tcp_zero_reply_ge3",
        family="non_ai_temporal_rule",
        features_desc="proto=tcp & resp_pkts=0 & win_orig_flow_count_60s>=3",
        target_adapted=False,
        scorer=lambda rows: np.array([
            1.0 if (r["proto"] == "tcp" and r["resp_pkts"] == 0 and int(r["win_orig_flow_count_60s"]) >= 3) else 0.0
            for r in rows
        ]),
        threshold=0.5,
    )

    # 3. Baseline 9-feature LR (IoT-23)
    lr9 = _make_pipeline(LAB_FEATURE_COLUMNS, LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000, random_state=42))
    lr9.fit(_to_frame(x_tr, LAB_FEATURE_COLUMNS), y_tr)
    t_lr9 = _select_validation_threshold(y_va, lr9.predict_proba(_to_frame(x_va, LAB_FEATURE_COLUMNS))[:, 1])
    _record_model(
        "lr_v1_9feat_baseline",
        family="logistic_regression",
        features_desc="9 Zeek v1 features",
        target_adapted=False,
        scorer=lambda rows: lr9.predict_proba(_to_frame(rows, LAB_FEATURE_COLUMNS))[:, 1],
        threshold=t_lr9,
    )

    # 4. 13-feature Causal-Window LR (IoT-23 only)
    lr13 = _make_pipeline(CAUSAL_13_COLUMNS, LogisticRegression(C=0.2, class_weight="balanced", max_iter=1000, random_state=42))
    lr13.fit(_to_frame(x_tr, CAUSAL_13_COLUMNS), y_tr)
    va_scores_lr13 = lr13.predict_proba(_to_frame(x_va, CAUSAL_13_COLUMNS))[:, 1]
    t_lr13 = _select_validation_threshold(y_va, va_scores_lr13)
    _record_model(
        "lr_causal_window_13feat",
        family="logistic_regression_causal_window",
        features_desc="7 portless + 6 causal 60s window features",
        target_adapted=False,
        scorer=lambda rows: lr13.predict_proba(_to_frame(rows, CAUSAL_13_COLUMNS))[:, 1],
        threshold=t_lr13,
    )

    # 5. Platt-calibrated + target-benign-constrained 13-feature LR
    cal_rows = benign_cohorts.get("vmware_post_checksum_fix_calibration", [])
    cal_probs_raw = lr13.predict_proba(_to_frame(cal_rows, CAUSAL_13_COLUMNS))[:, 1] if cal_rows else None
    va_cal = _platt_calibrate(va_scores_lr13, y_va, va_scores_lr13)
    cal_benign_calibrated = (
        _platt_calibrate(va_scores_lr13, y_va, cal_probs_raw)
        if cal_probs_raw is not None else None
    )
    t_cal = _select_calibration_constrained_threshold(y_va, va_cal, cal_benign_calibrated, max_cal_fpr=0.05)
    _record_model(
        "lr_causal_window_13feat_calibrated",
        family="platt_calibrated_lr_causal_window",
        features_desc="13 causal-window + Platt calibration + target benign threshold",
        target_adapted=True,
        scorer=lambda rows: _platt_calibrate(
            va_scores_lr13, y_va, lr13.predict_proba(_to_frame(rows, CAUSAL_13_COLUMNS))[:, 1]
        ),
        threshold=t_cal,
    )

    # 6. Domain-adapted LR (IoT-23 TRAIN + unadjudicated_target_normal from vmware_cal)
    adapt_x = list(x_tr) + list(cal_rows)
    adapt_y = list(y_tr) + [0] * len(cal_rows)
    # Give target normal rows higher background regularization weight equal to 25% of benign IoT-23 count
    tr_weights = [1.0] * len(x_tr)
    if cal_rows:
        target_w = max(1.0, (0.25 * len(x_tr)) / len(cal_rows))
        adapt_weights = tr_weights + [target_w] * len(cal_rows)
    else:
        adapt_weights = tr_weights
    lr_adapt = _make_pipeline(CAUSAL_13_COLUMNS, LogisticRegression(C=0.2, class_weight="balanced", max_iter=1000, random_state=42))
    lr_adapt.fit(_to_frame(adapt_x, CAUSAL_13_COLUMNS), adapt_y, classifier__sample_weight=adapt_weights)
    va_adapt = lr_adapt.predict_proba(_to_frame(x_va, CAUSAL_13_COLUMNS))[:, 1]
    cal_adapt_scores = lr_adapt.predict_proba(_to_frame(cal_rows, CAUSAL_13_COLUMNS))[:, 1] if cal_rows else None
    t_adapt = _select_calibration_constrained_threshold(y_va, va_adapt, cal_adapt_scores, max_cal_fpr=0.05)
    _record_model(
        "lr_causal_window_13feat_domain_adapted",
        family="domain_adapted_lr_causal_window",
        features_desc="13 causal-window + unadjudicated target benign reweighting",
        target_adapted=True,
        scorer=lambda rows: lr_adapt.predict_proba(_to_frame(rows, CAUSAL_13_COLUMNS))[:, 1],
        threshold=t_adapt,
    )

    # 7. Random Forest 13-feature
    rf13 = _make_pipeline(
        CAUSAL_13_COLUMNS,
        RandomForestClassifier(
            n_estimators=200, max_depth=8, min_samples_leaf=3,
            class_weight={0: 1, 1: 10}, random_state=42, n_jobs=1,
        ),
    )
    rf13.fit(_to_frame(x_tr, CAUSAL_13_COLUMNS), y_tr)
    va_rf = rf13.predict_proba(_to_frame(x_va, CAUSAL_13_COLUMNS))[:, 1]
    t_rf = _select_validation_threshold(y_va, va_rf)
    _record_model(
        "rf_causal_window_13feat",
        family="random_forest_causal_window",
        features_desc="13 causal-window features (RF, cw=1:10)",
        target_adapted=False,
        scorer=lambda rows: rf13.predict_proba(_to_frame(rows, CAUSAL_13_COLUMNS))[:, 1],
        threshold=t_rf,
    )

    # 8. Unsupervised Isolation Forest (fit only on benign flows: IoT-23 train benign + cal_rows)
    benign_train = [r for r, y in zip(x_tr, y_tr) if y == 0] + list(cal_rows)
    iso = _make_pipeline(
        CAUSAL_13_COLUMNS,
        IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=1),
    )
    iso.fit(_to_frame(benign_train, CAUSAL_13_COLUMNS))

    def _iso_anomaly_scores(rows: list[dict[str, object]]) -> np.ndarray:
        raw_df = iso.named_steps["preprocessing"].transform(_to_frame(rows, CAUSAL_13_COLUMNS))
        # Negate decision_function so higher means more anomalous, map to (0, 1) via sigmoid
        anom = -iso.named_steps["classifier"].decision_function(raw_df)
        return 1.0 / (1.0 + np.exp(-4.0 * anom))

    ref_benign_for_iso = _iso_anomaly_scores(cal_rows if cal_rows else [r for r, y in zip(x_va, y_va) if y == 0])
    # Strictly label-free threshold calibrated on 95th percentile of benign target/val reference
    t_iso = round(float(np.quantile(ref_benign_for_iso, 0.95)), 4)
    _record_model(
        "isolation_forest_13feat",
        family="unsupervised_anomaly_detection",
        features_desc="13 causal-window features (IsolationForest benign-only)",
        target_adapted=bool(cal_rows),
        scorer=_iso_anomaly_scores,
        threshold=t_iso,
    )

    return {
        "report_version": 1,
        "gate": "V5_G1_G2_DOMAIN_ADAPTATION",
        "sklearn_version": sklearn.__version__,
        "manifest_sha256": manifest_sha,
        "external_8_1_metadata": external_meta,
        "exploratory_test_disclosure": (
            "iot23_test was previously inspected in V3/G2 and is marked "
            "exploratory_previously_inspected_test; vmware_post_checksum_fix_heldout, "
            "external_8_1, and unseen_benign_somfy_7_1 were strictly excluded from fitting and selection."
        ),
        "feature_shift_diagnostics": diagnostics,
        "models": models_report,
    }


def _collect_prefix_snapshots(private_roots: list[Path]) -> list[Path]:
    found: list[Path] = []
    for root in private_roots:
        if not root.exists():
            continue
        for p in root.rglob("*.log"):
            try:
                parse_zeek_conn_log(p.read_bytes())
                found.append(p)
            except Exception:
                continue
    return sorted(found)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True, type=Path)
    parser.add_argument("--external-8-1", type=Path)
    parser.add_argument("--benign-sessions-dir", required=True, type=Path)
    parser.add_argument("--cal-sessions", nargs="*", default=["benign-cal-01", "benign-cal-02"])
    parser.add_argument("--heldout-sessions", nargs="*", default=["benign-heldout-03"])
    parser.add_argument("--prefix-snapshot-roots", nargs="*", type=Path, default=[])
    parser.add_argument("--output-json", required=True, type=Path)
    args = parser.parse_args(argv)

    cal_logs = [args.benign_sessions_dir / s / "conn.log" for s in args.cal_sessions if (args.benign_sessions_dir / s / "conn.log").is_file()]
    heldout_logs = [args.benign_sessions_dir / s / "conn.log" for s in args.heldout_sessions if (args.benign_sessions_dir / s / "conn.log").is_file()]
    prefix_logs = _collect_prefix_snapshots(args.prefix_snapshot_roots)

    report = run_v5_study(
        corpus_dir=args.corpus,
        external_8_1_path=args.external_8_1,
        vmware_prefix_logs=prefix_logs,
        vmware_cal_logs=cal_logs,
        vmware_heldout_logs=heldout_logs,
    )
    payload = json.dumps(report, indent=2) + "\n"
    for forbidden in (
        str(args.corpus.resolve()),
        str(args.benign_sessions_dir.resolve()),
        "192.168.",
    ):
        if forbidden in payload:
            raise ValueError("Refused to emit unsanitized path or IP in report")
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(payload, encoding="utf-8")
    print("V5 domain-adaptation report written cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
