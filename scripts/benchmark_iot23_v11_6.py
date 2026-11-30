"""Capture-disjoint V11-6 benchmark: behavioral/causal features, sqrt weighting & calibration."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import platform
import sqlite3
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, log_loss
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from blue_team_ai.behavioral_features import (
    BEHAVIORAL_PORTLESS_COLUMNS,
    extract_behavioral_portless_features,
)
from blue_team_ai.causal_model_artifact import score_causal_zeek_rows
from blue_team_ai.features import (
    LAB_FEATURE_COLUMNS,
    ZEEK_MISSING_CATEGORY_TOKEN,
    extract_zeek_features,
)
from blue_team_ai.model_artifact import score_zeek_research_rows
from blue_team_ai.sensor_health import combine_zeek_record_frames
from blue_team_ai.temporal_window import (
    TEMPORAL_WINDOW_FEATURE_COLUMNS,
    CausalWindowState,
    extract_causal_window_features,
)
from blue_team_ai.v11_inference import checked, decide, decompose, registered_scorer, tempered
from blue_team_ai.zeek import parse_zeek_conn_log
from evaluate_zeek_g2_optimization import CAUSAL_13_COLUMNS, _make_pipeline
from evaluate_zeek_v8_comparison import load_models, load_protocol
from prepare_iot23_v11 import canonical, sha

MANIFEST = ROOT / "reports/v11_6_iot23_manifest.json"
SCHEMAS = {
    "flow_v1": LAB_FEATURE_COLUMNS,
    "behavioral_portless_v3": BEHAVIORAL_PORTLESS_COLUMNS,
    "behavioral_causal_v3": BEHAVIORAL_PORTLESS_COLUMNS + TEMPORAL_WINDOW_FEATURE_COLUMNS,
}
MODEL_SPECS = {
    "flow_v1": ("lr_balanced", "hgb_balanced"),
    "behavioral_portless_v3": ("lr_balanced", "hgb_balanced", "hgb_sqrt", "rf_sqrt"),
    "behavioral_causal_v3": ("lr_balanced", "hgb_balanced", "hgb_sqrt", "rf_sqrt"),
}
ARCHITECTURES = ("binary", "direct", "two_stage")
NORMAL, OTHER, UNKNOWN = "Normal", "Other Attack", "Unknown/Unclassified"
TEMPERATURES = (0.5, 1.0, 1.5, 2.0, 3.0)
THRESHOLDS = (0.2, 0.35, 0.5, 0.65, 0.8)
REJECTION = (0.35, 0.5, 0.65, 0.8)
SEED = 1106
SAFE_SKOPS_PREFIXES = ("numpy.", "scipy.", "sklearn.")
V11_6_WINDOW_MAX_FLOWS_PER_HOST = 256


def get_manifest(corpus: Path) -> tuple[dict, str]:
    payload = canonical(json.loads(MANIFEST.read_bytes()))
    return json.loads(checked(corpus / "manifest.json", sha(payload))), sha(payload)


def taxonomy(manifest: dict) -> tuple[dict[str, str], list[str]]:
    counts = manifest["support"]["train"]
    mapping = {label: (OTHER if label != NORMAL and n < 25 else label) for label, n in counts.items()}
    classes = [NORMAL, *sorted(set(mapping.values()) - {NORMAL})]
    return mapping, classes


def build_feature_rows_for_flows(
    flows: list[dict],
    *,
    causal_reset: bool = True,
    max_flows_per_host: int = V11_6_WINDOW_MAX_FLOWS_PER_HOST,
) -> list[dict]:
    window = CausalWindowState(max_flows_per_host=max_flows_per_host)
    base_list = [extract_zeek_features(f) for f in flows]
    beh_list = [extract_behavioral_portless_features(f) for f in flows]
    if causal_reset:
        win_list = [window.observe(f) for f in flows]
    else:
        win_list = extract_causal_window_features(flows)
    rows = []
    for base, beh, win in zip(base_list, beh_list, win_list, strict=True):
        merged = {**base, **beh, **win}
        for col in ("proto", "service"):
            if merged.get(col) is None:
                merged[col] = ZEEK_MISSING_CATEGORY_TOKEN
        rows.append(merged)
    return rows


def load_split(corpus: Path, manifest: dict, split: str, mapping: dict[str, str], classes: list[str], frozen=None):
    frames, labels, capture_ids, baselines = [], [], [], [[], []]
    raw_rows_for_v11_2: list[dict] = []
    for cid, meta in manifest["captures"].items():
        if meta["split"] != split:
            continue
        data = checked(corpus / cid / "conn.log", meta["clean_log_sha256"])
        flows = parse_zeek_conn_log(data, max_records=meta["rows_clean"])
        rows = build_feature_rows_for_flows(flows, causal_reset=True)
        if frozen:
            raw_v1_rows = [extract_zeek_features(f) for f in flows]
            v2_default_win = extract_causal_window_features(flows)
            v2_rows = [{k: ({**raw, **win}[k]) for k in CAUSAL_13_COLUMNS} for raw, win in zip(raw_v1_rows, v2_default_win, strict=True)]
            for j, (src_rows, scorer) in enumerate(zip((raw_v1_rows, v2_rows), (score_zeek_research_rows, score_causal_zeek_rows), strict=True)):
                for i in range(0, len(src_rows), 2048):
                    scores = scorer(frozen[j], src_rows[i:i + 2048])
                    baselines[j].extend(r["attack_probability"] for r in scores)
            raw_rows_for_v11_2.extend(raw_v1_rows)
        frame = pd.DataFrame(rows)
        frames.append(frame)
        annotation = checked(corpus / cid / "labels.csv", meta["labels_sha256"]).decode()
        for row, flow in zip(csv.DictReader(io.StringIO(annotation)), flows, strict=True):
            if row["uid"] != flow["uid"]:
                raise ValueError("Misaligned ground truth")
            label = mapping.get(row["category"], UNKNOWN)
            labels.append(classes.index(label) if label in classes else len(classes))
        capture_ids.extend([cid] * len(flows))
    if len(labels) != manifest["rows_by_split"][split]:
        raise ValueError("Unexpected split support")
    return pd.concat(frames, ignore_index=True), np.array(labels), np.array(capture_ids), baselines, raw_rows_for_v11_2


def compute_sample_weights(targets: np.ndarray, mode: str, cap: float = 20.0) -> np.ndarray | None:
    if mode == "balanced":
        return None
    classes, counts = np.unique(targets, return_counts=True)
    total = float(len(targets))
    k = float(len(classes))
    weight_map = {}
    for cls, cnt in zip(classes, counts, strict=True):
        w = (total / (k * float(cnt))) ** 0.5
        weight_map[int(cls)] = min(cap, w)
    return np.array([weight_map[int(y)] for y in targets], dtype=float)


def build_estimator(family: str):
    if family == "lr_balanced":
        return LogisticRegression(max_iter=400, C=0.5, class_weight="balanced", random_state=SEED), "balanced"
    if family == "hgb_balanced":
        return HistGradientBoostingClassifier(
            max_iter=80, max_leaf_nodes=31, min_samples_leaf=30, l2_regularization=1.0,
            class_weight="balanced", early_stopping=False, random_state=SEED,
        ), "balanced"
    if family == "hgb_sqrt":
        return HistGradientBoostingClassifier(
            max_iter=80, max_leaf_nodes=31, min_samples_leaf=30, l2_regularization=1.0,
            class_weight=None, early_stopping=False, random_state=SEED,
        ), "sqrt"
    if family == "rf_sqrt":
        return RandomForestClassifier(
            n_estimators=48, max_depth=14, min_samples_leaf=5,
            class_weight=None, n_jobs=2, random_state=SEED,
        ), "sqrt"
    raise ValueError(f"Unknown family: {family}")


def fit_pipeline(family: str, columns: tuple[str, ...], frame: pd.DataFrame, targets: np.ndarray):
    est, weight_mode = build_estimator(family)
    pipe = _make_pipeline(columns, est)
    pipe.set_params(preprocessing__sparse_threshold=0.0)
    sw = compute_sample_weights(targets, weight_mode)
    X = frame.loc[:, list(columns)]
    if sw is not None:
        return pipe.fit(X, targets, classifier__sample_weight=sw)
    return pipe.fit(X, targets)


def calibrate(p: np.ndarray, target: np.ndarray) -> float:
    losses = [log_loss(target, tempered(p, t), labels=np.arange(p.shape[1])) for t in TEMPERATURES]
    return float(TEMPERATURES[int(np.argmin(losses))])


def counts_cm(y: np.ndarray, pred: np.ndarray, size: int) -> np.ndarray:
    return np.bincount(size * y + pred, minlength=size * size).reshape(size, size)


def safe_div(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    return np.divide(a, b, out=np.zeros_like(a, dtype=float), where=b != 0)


def summarize(y: np.ndarray, pred: np.ndarray, size: int) -> dict:
    cm = counts_cm(y, pred, size)
    support = cm.sum(axis=1)
    tp = cm.diagonal()
    prec = safe_div(tp, cm.sum(axis=0))
    recall = safe_div(tp, support)
    f1 = safe_div(2 * tp, support + cm.sum(axis=0))
    present = support > 0
    attack_n = int(support[1:].sum())
    return {
        "accuracy": float(tp.sum() / len(y)) if len(y) else None,
        "balanced_accuracy": float(recall[present].mean()) if present.any() else None,
        "macro_precision": float(prec[present].mean()) if present.any() else None,
        "macro_recall": float(recall[present].mean()) if present.any() else None,
        "macro_f1": float(f1[present].mean()) if present.any() else None,
        "weighted_f1": float(np.average(f1, weights=support)) if support.sum() else None,
        "benign_fpr": float(cm[0, 1:].sum() / support[0]) if support[0] else None,
        "attack_recall": float(cm[1:, 1:].sum() / attack_n) if attack_n else None,
        "confusion_matrix": cm.tolist(),
        "per_class": [
            {"precision": float(p), "recall": float(r), "f1": float(f), "support": int(n)}
            for p, r, f, n in zip(prec, recall, f1, support, strict=True)
        ],
    }


def reliability(prob: np.ndarray, truth: np.ndarray) -> dict:
    bins = []
    bucket = np.minimum((prob * 10).astype(int), 9)
    for i in range(10):
        mask = bucket == i
        if mask.any():
            bins.append({
                "bin": i, "support": int(mask.sum()),
                "mean_score": float(prob[mask].mean()),
                "observed_rate": float(truth[mask].mean()),
            })
    return {
        "brier": float(np.mean((prob - truth) ** 2)),
        "bins": bins,
        "ece_10_bins": sum(b["support"] * abs(b["mean_score"] - b["observed_rate"]) for b in bins) / len(truth),
    }


def evaluate_predictions(y: np.ndarray, attack: np.ndarray, cond: np.ndarray | None, policy: dict, classes: list[str]) -> dict:
    binary = cond is None
    truth = (y > 0).astype(int) if binary else y
    names = [NORMAL, "Attack"] if binary else classes + [UNKNOWN]
    pred = decide(attack, cond, policy["threshold"], policy["reject"])
    res = summarize(truth, pred, len(names))
    res["class_order"] = names
    res["per_class"] = dict(zip(names, res["per_class"], strict=True))
    res["coverage"] = 1.0 if binary else float(np.mean(pred != len(classes)))
    res["unknown"] = 0 if binary else int(np.sum(pred == len(classes)))
    res["binary_average_precision"] = (
        float(average_precision_score(y > 0, attack)) if len(np.unique(y > 0)) == 2 else None
    )
    res["detector_reliability"] = reliability(attack, (y > 0).astype(float))
    if not binary:
        joint = np.column_stack((1 - attack, attack[:, None] * cond))
        res["average_precision_ovr"] = {
            name: float(average_precision_score(y == i, joint[:, i])) if 0 < (y == i).sum() < len(y) else None
            for i, name in enumerate(classes)
        }
    return res


def predict_models(models: list, frame: pd.DataFrame, policy: dict) -> tuple[np.ndarray, np.ndarray | None]:
    projected = frame.loc[:, policy["features"]]
    probs = [m.predict_proba(projected) for m in models]
    return decompose(policy["architecture"], probs, policy["temperatures"])


def selection_rank(stat: dict, coverage: float, *, binary: bool) -> tuple:
    fpr = stat["benign_fpr"] if stat["benign_fpr"] is not None else 1.0
    rec = stat["attack_recall"] if stat["attack_recall"] is not None else 0.0
    mf1 = stat["macro_f1"] if stat["macro_f1"] is not None else 0.0
    if binary:
        return (int(fpr <= 0.15), int(fpr <= 0.25), mf1, -fpr, rec)
    return (int(fpr <= 0.15 and coverage >= 0.65), int(fpr <= 0.25 and coverage >= 0.60), mf1, -fpr, coverage, rec)


def choose_policy(y: np.ndarray, attack: np.ndarray, cond: np.ndarray | None, classes: list[str]) -> tuple[tuple, dict]:
    binary = cond is None
    truth = (y > 0).astype(int) if binary else y
    size = 2 if binary else len(classes) + 1
    best = None
    for threshold in THRESHOLDS:
        for reject in ((0.0,) if binary else REJECTION):
            pred = decide(attack, cond, threshold, reject)
            stat = summarize(truth, pred, size)
            coverage = 1.0 if binary else float(np.mean(pred != len(classes)))
            rank = selection_rank(stat, coverage, binary=binary)
            if best is None or rank > best[0]:
                best = rank, {"threshold": threshold, "reject": reject}
    assert best is not None
    return best


def load_skops_pinned(directory: Path, name: str, policy: dict):
    import skops.io as sio

    data = checked(directory / (name + ".skops"), policy["artifact_sha256"])
    untrusted = sorted(set(sio.get_untrusted_types(data=data)))
    bad = [t for t in untrusted if not t.startswith(SAFE_SKOPS_PREFIXES)]
    if bad:
        raise ValueError(f"Unsafe skops types: {bad}")
    return sio.loads(data, trusted=untrusted)


def selection(corpus: Path, output: Path) -> str:
    import skops.io as sio

    manifest, pin = get_manifest(corpus)
    mapping, classes = taxonomy(manifest)
    tr, y, _, _, _ = load_split(corpus, manifest, "train", mapping, classes)
    va, v, _, _, _ = load_split(corpus, manifest, "validation", mapping, classes)
    winners: dict[str, tuple[tuple, dict]] = {}
    candidates = []
    with TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "lock"
        stage.mkdir()
        for schema, families in MODEL_SPECS.items():
            columns = SCHEMAS[schema]
            for family in families:
                print("fit", schema, family, flush=True)
                models = [
                    fit_pipeline(family, columns, tr, (y > 0).astype(int)),
                    fit_pipeline(family, columns, tr, y),
                    fit_pipeline(family, columns, tr[y > 0], y[y > 0] - 1),
                ]
                probs = [m.predict_proba(va.loc[:, list(columns)]) for m in models]
                temps = [
                    calibrate(probs[0], (v > 0).astype(int)),
                    calibrate(probs[1], v),
                    calibrate(probs[2][v > 0], v[v > 0] - 1),
                ]
                for arch, indices in zip(ARCHITECTURES, ((0,), (1,), (0, 2)), strict=True):
                    t = [temps[i] for i in indices]
                    attack, cond = decompose(arch, [probs[i] for i in indices], t)
                    rank, cutoffs = choose_policy(v, attack, cond, classes)
                    policy = {"architecture": arch, "schema": schema, "family": family, "temperatures": t, **cutoffs}
                    metrics = evaluate_predictions(v, attack, cond, policy, classes)
                    candidates.append({"policy": policy, "validation": metrics})
                    if arch not in winners or rank > winners[arch][0]:
                        payload = sio.dumps([models[i] for i in indices], compression=ZIP_DEFLATED)
                        (stage / (arch + ".skops")).write_bytes(payload)
                        winners[arch] = rank, {
                            **policy,
                            "artifact_sha256": sha(payload),
                            "features": list(columns),
                            "validation": metrics,
                        }
        selected = max(("direct", "two_stage"), key=lambda name: winners[name][0])
        lock = {
            "version": "DA005-V11.6",
            "maturity": "experimental_research_only",
            "taxonomy_version": manifest["taxonomy_version"] + "-train-min25",
            "corpus_manifest_sha256": pin,
            "classes": classes,
            "source_to_model": mapping,
            "seed": SEED,
            "window_max_flows_per_host": V11_6_WINDOW_MAX_FLOWS_PER_HOST,
            "sklearn": sklearn.__version__,
            "python": platform.python_version(),
            "selection_rule": "Maximize macro_f1 subject to benign_fpr<=0.15 and coverage>=0.65 (fallback<=0.25/0.60)",
            "selected_multiclass": selected,
            "representatives": {k: v[1] for k, v in winners.items()},
            "candidates": candidates,
        }
        payload = canonical(lock)
        (stage / "lock.json").write_bytes(payload)
        stage.rename(output)
    return sha(payload)


def eval_vmware_benign(
    reps: dict, policies: dict, v1, v2, v11_2_scorer, *, heldout_log: Path, live_journal: Path
) -> dict:
    cohorts = {}
    for label, kind, src in (
        ("vmware_strictly_heldout_benign_03", "conn_log", heldout_log),
        ("vmware_live_v11_benign_vmnet2", "sqlite", live_journal),
    ):
        if kind == "conn_log":
            flows = parse_zeek_conn_log(src.read_bytes())
        else:
            db = sqlite3.connect(src.resolve().as_uri() + "?mode=ro", uri=True)
            raw_rows = [r[0] for r in db.execute("SELECT raw FROM records ORDER BY id").fetchall()]
            db.close()
            flows = parse_zeek_conn_log(combine_zeek_record_frames(raw_rows))
        rows = build_feature_rows_for_flows(flows, causal_reset=True)
        raw_v1 = [extract_zeek_features(f) for f in flows]
        v2_win = extract_causal_window_features(flows)
        v2_rows = [{k: ({**r, **w}[k]) for k in CAUSAL_13_COLUMNS} for r, w in zip(raw_v1, v2_win, strict=True)]
        frame = pd.DataFrame(rows)
        scores_v1 = [r["attack_probability"] for r in score_zeek_research_rows(v1, raw_v1)]
        scores_v2 = [r["attack_probability"] for r in score_causal_zeek_rows(v2, v2_rows)]
        fp_v1 = sum(1 for p in scores_v1 if p >= v1["selected_threshold"])
        fp_v2 = sum(1 for p in scores_v2 if p >= v2["selected_threshold"])
        v11_2_cats = []
        fp_v11_2 = 0
        for row in raw_v1:
            res = v11_2_scorer.score(row)
            fp_v11_2 += int(res["predicted_attack"])
            v11_2_cats.append(res["classification"]["predicted_category"])
        out = {
            "support": len(flows),
            "attack_recall_status": "PENDING_STUDENT_EVIDENCE",
            "frozen_v1": {"threshold": v1["selected_threshold"], "fp": fp_v1, "fpr": fp_v1 / len(flows)},
            "frozen_v2": {"threshold": v2["selected_threshold"], "fp": fp_v2, "fpr": fp_v2 / len(flows)},
            "v11_2_direct": {"threshold": v11_2_scorer.metadata["selected_threshold"], "fp": fp_v11_2, "fpr": fp_v11_2 / len(flows), "categories": {c: v11_2_cats.count(c) for c in set(v11_2_cats)}},
        }
        for name, models in reps.items():
            pol = policies[name]
            a, c = predict_models(models, frame, pol)
            pred = decide(a, c, pol["threshold"], pol["reject"])
            fp = int(np.sum(pred > 0))
            out[f"v11_6_{name}"] = {
                "schema": pol["schema"], "family": pol["family"],
                "threshold": pol["threshold"], "reject": pol["reject"],
                "fp": fp, "fpr": fp / len(flows), "max_score": float(np.max(a)),
            }
        cohorts[label] = out
    return cohorts


def test_locked(
    corpus: Path,
    directory: Path,
    lock_sha: str,
    v1_path: Path,
    v2_path: Path,
    v11_2_dir: Path,
    vmware_heldout_log: Path,
    vmware_live_journal: Path,
) -> dict:
    lock = json.loads(checked(directory / "lock.json", lock_sha))
    manifest, pin = get_manifest(corpus)
    if pin != lock["corpus_manifest_sha256"] or sklearn.__version__ != lock["sklearn"]:
        raise ValueError("Corpus or sklearn version differs from the selection lock")
    reps = {k: load_skops_pinned(directory, k, policy) for k, policy in lock["representatives"].items()}
    frozen = load_models(v1_path, v2_path, load_protocol())
    v11_2_scorer = registered_scorer(
        v11_2_dir / "direct.skops",
        json.loads((v11_2_dir / "lock.json").read_text(encoding="utf-8"))["representatives"]["direct"]["artifact_sha256"],
    )
    classes = lock["classes"]
    va, v, _, _, _ = load_split(corpus, manifest, "validation", lock["source_to_model"], classes)
    for name, models in reps.items():
        pol = lock["representatives"][name]
        a, c = predict_models(models, va, pol)
        repro = evaluate_predictions(v, a, c, pol, classes)
        if repro["confusion_matrix"] != pol["validation"]["confusion_matrix"] or not np.isclose(
            repro["detector_reliability"]["brier"], pol["validation"]["detector_reliability"]["brier"], atol=1e-12, rtol=0
        ):
            raise ValueError(f"Reloaded artifact {name} differs from VALIDATION lock")
    del va
    frame, truth, cids, base_scores, v11_2_rows = load_split(corpus, manifest, "test", lock["source_to_model"], classes, frozen)
    results = {}
    for name in (*ARCHITECTURES, "v1", "v2", "v11_2_direct"):
        timing = {}
        if name in reps:
            pol = lock["representatives"][name]
            t0 = time.perf_counter()
            attack, conditional = predict_models(reps[name], frame, pol)
            decide(attack, conditional, pol["threshold"], pol["reject"])
            elapsed = time.perf_counter() - t0
            latencies = []
            for idx in np.linspace(0, len(frame) - 1, 128, dtype=int):
                row_df = frame.iloc[idx:idx + 1]
                ts = time.perf_counter()
                a, c = predict_models(reps[name], row_df, pol)
                decide(a, c, pol["threshold"], pol["reject"])
                latencies.append(1000.0 * (time.perf_counter() - ts))
            timing = {
                "batch_flows_per_s": len(frame) / elapsed,
                "batch_size": len(frame),
                "single_median_ms": float(np.median(latencies)),
                "single_p95_ms": float(np.percentile(latencies, 95)),
            }
        elif name in ("v1", "v2"):
            idx = ("v1", "v2").index(name)
            attack, conditional = np.array(base_scores[idx]), None
            pol = {"threshold": frozen[idx]["selected_threshold"], "reject": 0.0}
        else:
            # Score V11-2 direct.skops over the same TEST flows mapped onto V11-6 class order
            v11_2_df = pd.DataFrame(v11_2_rows)
            for col in ("proto", "service"):
                v11_2_df[col] = v11_2_df[col].fillna(ZEEK_MISSING_CATEGORY_TOKEN)
            attack, cond_v11_2 = predict_models(v11_2_scorer.models, v11_2_df, v11_2_scorer.policy)
            pol = v11_2_scorer.policy
            # V11-2 classes: ['Normal', 'C&C', 'DoS/DDoS', 'Other Attack', 'Port Scan'] -> matches taxonomy v2!
            if v11_2_scorer.classes != classes:
                raise ValueError(f"Class order mismatch between V11-2 and V11-6: {v11_2_scorer.classes} vs {classes}")
            conditional = cond_v11_2
        results[name] = {
            "overall": evaluate_predictions(truth, attack, conditional, pol, classes),
            "by_capture": {},
            "feature_to_decision_timing": timing,
        }
        for cid in np.unique(cids):
            keep = cids == cid
            results[name]["by_capture"][str(cid)] = evaluate_predictions(
                truth[keep], attack[keep], conditional[keep] if conditional is not None else None, pol, classes
            )
    vmware_benign = eval_vmware_benign(
        reps,
        lock["representatives"],
        frozen[0],
        frozen[1],
        v11_2_scorer,
        heldout_log=vmware_heldout_log,
        live_journal=vmware_live_journal,
    )
    return {
        "version": "DA005-V11.6",
        "lock_sha256": lock_sha,
        "corpus_manifest_sha256": pin,
        "split": "test",
        "classes": classes,
        "selected_multiclass": lock["selected_multiclass"],
        "results": results,
        "vmware_benign_domain_shift": vmware_benign,
        "validation_reload_confusion_and_brier": "PASS",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("select", "evaluate"):
        p = sub.add_parser(command)
        p.add_argument("--corpus", type=Path, required=True)
        p.add_argument("--artifacts", type=Path, required=True)
        if command == "evaluate":
            p.add_argument("--lock-sha256", required=True)
            p.add_argument("--v1", type=Path, required=True)
            p.add_argument("--v2", type=Path, required=True)
            p.add_argument("--v11-2-dir", type=Path, required=True)
            p.add_argument("--vmware-heldout-log", type=Path, required=True)
            p.add_argument("--vmware-live-journal", type=Path, required=True)
            p.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.artifacts.resolve().is_relative_to(ROOT):
        parser.error("Store private research artifacts outside Git")
    with threadpool_limits(limits=2):
        if args.command == "select":
            if args.artifacts.exists():
                parser.error("Selection requires a fresh artifact directory")
            print(selection(args.corpus, args.artifacts))
        else:
            report = test_locked(
                args.corpus,
                args.artifacts,
                args.lock_sha256,
                args.v1,
                args.v2,
                args.v11_2_dir,
                args.vmware_heldout_log,
                args.vmware_live_journal,
            )
            with args.report.open("xb") as out:
                out.write(canonical(report))


if __name__ == "__main__":
    main()
