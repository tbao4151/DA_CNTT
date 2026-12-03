"""Offline G2 model optimization: imbalance handling, causal 60s windows, RF vs LR vs Rules.

Strictly fits preprocessing and weights on TRAIN, tunes hyperparameters and thresholds
on VALIDATION only, and evaluates held-out TEST, external capture 8-1, unseen benign
Somfy-01, and Host-only benign VMware snapshots once without retraining or leaking labels.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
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
from blue_team_ai.offline_baseline import THRESHOLDS, _scores
from blue_team_ai.ranking_metrics import summarize_binary_ranking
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


def _eval_scores(labels: list[int], scores: np.ndarray, threshold: float) -> dict[str, object]:
    counts = _scores(labels, np.asarray(scores, dtype=float), threshold)
    ranking = summarize_binary_ranking([float(s) for s in scores], labels)
    return {
        **counts,
        "selected_threshold": threshold,
        "pr_auc_average_precision": ranking["average_precision"],
        "roc_auc": ranking["roc_auc"],
        "positive_prevalence": ranking["positive_prevalence"],
        "uncertainty": summarize_detection_uncertainty(counts),
    }


def _select_threshold(labels: list[int], scores: np.ndarray) -> float:
    grid = {t: _scores(labels, scores, t) for t in THRESHOLDS}
    return max(grid, key=lambda t: (grid[t]["f1"], -grid[t]["fp"], t))


def _featurize_captures(captures: list[dict[str, object]]) -> dict[str, tuple[list[dict[str, object]], list[int], list]]:
    by_split: dict[str, tuple[list[dict[str, object]], list[int], list]] = {
        "train": ([], [], []),
        "validation": ([], [], []),
        "test": ([], [], []),
    }
    for cap in captures:
        flows = parse_zeek_conn_log(cap["log_bytes"])
        base_rows = extract_zeek_feature_rows(flows)
        win_rows = extract_causal_window_features(flows, window_seconds=60.0)
        labels_map = cap["labels_by_uid"]
        feats, ys, raw_flows = by_split[cap["split"]]
        for flow, b, w in zip(flows, base_rows, win_rows, strict=True):
            feats.append({**b, **w})
            ys.append(int(labels_map[flow["uid"]]))
            raw_flows.append(flow)
    return by_split


def run_g2_study(
    *,
    corpus_dir: Path,
    external_8_1_path: Path | None = None,
    vmware_benign_logs: list[Path] | None = None,
) -> dict[str, object]:
    manifest_path = corpus_dir / "manifest.json"
    captures, manifest_sha = load_experiment_manifest(
        manifest_path, lab_cidrs=None, require_label_sha256=True,
    )
    screen_uid_independent_cross_split_overlap(captures)
    splits = _featurize_captures(captures)
    x_tr_rows, y_tr, _ = splits["train"]
    x_va_rows, y_va, _ = splits["validation"]
    x_te_rows, y_te, te_flows = splits["test"]

    eval_cohorts: dict[str, tuple[list[dict[str, object]], list[int] | None]] = {
        "validation": (x_va_rows, y_va),
        "test": (x_te_rows, y_te),
    }

    external_meta = None
    if external_8_1_path is not None and external_8_1_path.is_file():
        raw8 = external_8_1_path.read_bytes()
        clean8, by_uid8, counts8 = convert_iot23_labeled_conn_log(raw8, max_records=15_000)
        flows8 = parse_zeek_conn_log(clean8, max_records=15_000)
        base8 = extract_zeek_feature_rows(flows8)
        win8 = extract_causal_window_features(flows8, window_seconds=60.0)
        eval_cohorts["external_8_1"] = (
            [{**b, **w} for b, w in zip(base8, win8, strict=True)],
            [by_uid8[f["uid"]] for f in flows8],
        )
        external_meta = {
            "raw_sha256": hashlib.sha256(raw8).hexdigest(),
            "clean_sha256": hashlib.sha256(clean8).hexdigest(),
            **counts8,
        }

    somfy_log = corpus_dir / "captures" / "iot23-honeypot-somfy-7-1" / "conn.log"
    somfy_lbl = corpus_dir / "captures" / "iot23-honeypot-somfy-7-1" / "labels.json"
    if somfy_log.is_file() and somfy_lbl.is_file():
        s_bytes = somfy_log.read_bytes()
        s_flows = parse_zeek_conn_log(s_bytes)
        s_base = extract_zeek_feature_rows(s_flows)
        s_win = extract_causal_window_features(s_flows, window_seconds=60.0)
        s_map = json.loads(somfy_lbl.read_text(encoding="utf-8"))["labels_by_uid"]
        eval_cohorts["unseen_benign_somfy_7_1"] = (
            [{**b, **w} for b, w in zip(s_base, s_win, strict=True)],
            [int(s_map[f["uid"]]) for f in s_flows],
        )

    vm_rows: list[dict[str, object]] = []
    seen_vm_shas: set[str] = set()
    for p in vmware_benign_logs or []:
        if not p.is_file():
            continue
        raw = p.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        if sha in seen_vm_shas:
            continue
        seen_vm_shas.add(sha)
        flows = parse_zeek_conn_log(raw)
        b_rows = extract_zeek_feature_rows(flows)
        w_rows = extract_causal_window_features(flows, window_seconds=60.0)
        vm_rows.extend([{**b, **w} for b, w in zip(b_rows, w_rows, strict=True)])
    if vm_rows:
        eval_cohorts["vmware_benign_domain_shift"] = (vm_rows, [0] * len(vm_rows))

    models: dict[str, dict[str, object]] = {}

    # 1-2. Non-AI heuristic rules
    def _eval_rule(name: str, cols_desc: str, fn):
        out = {}
        for cname, (crows, clabels) in eval_cohorts.items():
            scores = np.array([1.0 if fn(r) else 0.0 for r in crows], dtype=float)
            assert clabels is not None
            if len(set(clabels)) < 2:
                fp = int(np.sum(scores >= 0.5))
                out[cname] = {"support": len(clabels), "fp": fp, "tn": len(clabels) - fp, "false_positive_rate": fp / len(clabels)}
            else:
                out[cname] = _eval_scores(clabels, scores, 0.5)
        models[name] = {"family": "non_ai_rule", "features": cols_desc, "cohorts": out}

    _eval_rule("rule_tcp_zero_reply", "proto + resp_pkts (single flow)", lambda r: r["proto"] == "tcp" and r["resp_pkts"] == 0)
    _eval_rule(
        "rule_window_tcp_zero_reply_ge3",
        "proto + resp_pkts + win_orig_flow_count_60s>=3",
        lambda r: r["proto"] == "tcp" and r["resp_pkts"] == 0 and int(r["win_orig_flow_count_60s"]) >= 3,
    )

    # Helper for sklearn pipelines fitted ONLY on TRAIN and tuned ONLY on VALIDATION
    def _fit_and_eval_sklearn(name: str, cols: tuple[str, ...], candidates: list[tuple[str, object]]):
        x_tr = _to_frame(x_tr_rows, cols)
        x_va = _to_frame(x_va_rows, cols)
        best = None
        for tag, est in candidates:
            pipe = _make_pipeline(cols, est)
            pipe.fit(x_tr, y_tr)
            va_probs = pipe.predict_proba(x_va)[:, 1]
            thresh = _select_threshold(y_va, va_probs)
            va_m = _scores(y_va, va_probs, thresh)
            score_key = (va_m["f1"], -va_m["fp"], thresh)
            if best is None or score_key > best[0]:
                best = (score_key, tag, pipe, thresh)
        assert best is not None
        _, chosen_tag, chosen_pipe, chosen_thresh = best
        cohort_out = {}
        for cname, (crows, clabels) in eval_cohorts.items():
            xc = _to_frame(crows, cols)
            probs = chosen_pipe.predict_proba(xc)[:, 1]
            assert clabels is not None
            if len(set(clabels)) < 2:
                fp = int(np.sum(probs >= chosen_thresh))
                cohort_out[cname] = {
                    "selected_threshold": chosen_thresh,
                    "support": len(clabels),
                    "fp": fp,
                    "tn": len(clabels) - fp,
                    "false_positive_rate": fp / len(clabels),
                }
            else:
                cohort_out[cname] = _eval_scores(clabels, probs, chosen_thresh)
        models[name] = {
            "family": "ml_pipeline",
            "selected_config": chosen_tag,
            "feature_count": len(cols),
            "feature_columns": list(cols),
            "cohorts": cohort_out,
        }

    # 3. Baseline LR 9 features
    _fit_and_eval_sklearn("lr_v1_9feat_balanced", LAB_FEATURE_COLUMNS, [
        ("C=1.0,class_weight=balanced", LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000, random_state=42)),
    ])
    # 4. Portless LR 7 features
    _fit_and_eval_sklearn("lr_v1_7feat_portless_balanced", PORTLESS_BASE_COLUMNS, [
        ("C=1.0,class_weight=balanced", LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000, random_state=42)),
    ])
    # 5. Tuned LR + 6 causal 60s window features (13 total, portless)
    _fit_and_eval_sklearn("lr_causal_window_13feat_tuned", CAUSAL_13_COLUMNS, [
        (f"C={c},cw={cw}", LogisticRegression(C=c, class_weight=cw, max_iter=2000, random_state=42))
        for c in (0.05, 0.2, 1.0)
        for cw in ("balanced", {0: 1, 1: 10}, {0: 1, 1: 5})
    ])
    # 6. Random Forest + 6 causal 60s window features (13 total, portless)
    _fit_and_eval_sklearn("rf_causal_window_13feat_tuned", CAUSAL_13_COLUMNS, [
        (f"cw={cw}", RandomForestClassifier(n_estimators=200, min_samples_leaf=5, class_weight=cw, random_state=42, n_jobs=1))
        for cw in ("balanced", "balanced_subsample", {0: 1, 1: 10})
    ])

    return {
        "report_version": 1,
        "gate": "G2_OFFLINE_MODEL_OPTIMIZATION",
        "sklearn_version": sklearn.__version__,
        "manifest_sha256": manifest_sha,
        "split_sizes": {"train": len(y_tr), "validation": len(y_va), "test": len(y_te)},
        "external_8_1_metadata": external_meta,
        "vmware_benign_unique_snapshots_checked": len(seen_vm_shas),
        "test_used_for_selection": False,
        "models": models,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--external-8-1", type=Path, default=None)
    parser.add_argument("--vmware-log", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    report = run_g2_study(
        corpus_dir=args.corpus.resolve(strict=True),
        external_8_1_path=args.external_8_1.resolve(strict=True) if args.external_8_1 else None,
        vmware_benign_logs=[p.resolve(strict=True) for p in args.vmware_log],
    )
    payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    corpus_root = str(args.corpus.resolve())
    corpus_parent = str(args.corpus.resolve().parent)
    for forbidden in (corpus_root, corpus_parent, "192.168.77."):
        if forbidden and forbidden.lower() in payload.lower():
            raise ValueError("Refused output containing sensitive private path or IP")
    out_path = args.output.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(payload, encoding="utf-8")
    for name, info in report["models"].items():
        te = info["cohorts"]["test"]
        ex = info["cohorts"].get("external_8_1", {})
        vm = info["cohorts"].get("vmware_benign_domain_shift", {})
        print(
            f"{name}: TEST F1={te['f1']:.4f} P={te['precision']:.4f} R={te['recall']:.4f} FPR={te['false_positive_rate']:.4f}"
            + (f" | 8-1 F1={ex['f1']:.4f}" if ex else "")
            + (f" | VMware FP={vm['fp']}/{vm['support']}" if vm else "")
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
