"""Target-domain benign adaptation & multiclass benchmark V11-7.

Trains strictly on DA005-IoT23-V11.6 TRAIN + explicitly authorized target VMware
benign calibration logs (--target-cal-logs), selects policies solely on
VALIDATION + target calibration in-train FPR under strict recall preservation,
and evaluates locked .skops artifacts once via `evaluate`.
"""
from __future__ import annotations

import argparse
import hashlib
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
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from benchmark_iot23_v11_6 import (
    ARCHITECTURES,
    NORMAL,
    SEED,
    V11_6_WINDOW_MAX_FLOWS_PER_HOST,
    calibrate,
    evaluate_predictions,
    get_manifest,
    load_skops_pinned,
    load_split,
    predict_models,
    safe_div,
    taxonomy,
)
from blue_team_ai.behavioral_features import (
    BEHAVIORAL_PORTLESS_COLUMNS,
    FLOW_BEHAVIORAL_V4_COLUMNS,
    extract_behavioral_portless_features,
    extract_flow_behavioral_v4_features,
)
from blue_team_ai.causal_model_artifact import score_causal_zeek_rows
from blue_team_ai.features import LAB_FEATURE_COLUMNS, ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_features
from blue_team_ai.flow_identity import flow_identity
from blue_team_ai.model_artifact import score_zeek_research_rows
from blue_team_ai.sensor_health import combine_zeek_record_frames
from blue_team_ai.temporal_window import (
    TEMPORAL_WINDOW_FEATURE_COLUMNS,
    CausalWindowState,
    extract_causal_window_features,
)
from blue_team_ai.v11_inference import checked, decide, decompose, registered_scorer
from blue_team_ai.zeek import parse_zeek_conn_log
from evaluate_zeek_g2_optimization import CAUSAL_13_COLUMNS, _make_pipeline
from evaluate_zeek_v8_comparison import load_models, load_protocol
from prepare_iot23_v11 import canonical, sha

SCHEMAS_V7 = {
    "flow_v1": LAB_FEATURE_COLUMNS,
    "flow_behavioral_v4": FLOW_BEHAVIORAL_V4_COLUMNS,
    "portless_behavioral_v3": BEHAVIORAL_PORTLESS_COLUMNS,
    "portless_causal_v3": BEHAVIORAL_PORTLESS_COLUMNS + TEMPORAL_WINDOW_FEATURE_COLUMNS,
}
GRID_V7 = (
    ("flow_v1", "hgb_balanced", (0.0, 0.05, 0.15)),
    ("flow_v1", "hgb_sqrt", (0.05, 0.15)),
    ("flow_behavioral_v4", "hgb_balanced", (0.0, 0.05, 0.15)),
    ("flow_behavioral_v4", "hgb_sqrt", (0.05, 0.15)),
    ("portless_behavioral_v3", "hgb_sqrt", (0.0, 0.05, 0.15)),
    ("portless_causal_v3", "hgb_sqrt", (0.0, 0.05, 0.15)),
)
TEMPERATURES_V7 = (0.5, 1.0, 1.5, 2.0, 3.0)
THRESHOLDS_V7 = (0.2, 0.35, 0.5, 0.65, 0.8)
REJECTION_V7 = (0.35, 0.5, 0.65)


def rows_for_flows_v7(flows: list[dict], *, causal_reset: bool = True) -> list[dict]:
    window = CausalWindowState(max_flows_per_host=V11_6_WINDOW_MAX_FLOWS_PER_HOST)
    win_list = [window.observe(f) for f in flows] if causal_reset else extract_causal_window_features(flows)
    rows = []
    for f, win in zip(flows, win_list, strict=True):
        beh_v4 = extract_flow_behavioral_v4_features(f)
        merged = {**beh_v4, **win}
        for col in ("proto", "service"):
            if merged.get(col) is None:
                merged[col] = ZEEK_MISSING_CATEGORY_TOKEN
        rows.append(merged)
    return rows


def load_target_calibration(paths: list[Path], manifest: dict) -> tuple[pd.DataFrame, list[str]]:
    known_hashes = {
        meta["clean_log_sha256"] for meta in manifest["captures"].values()
    } | {meta["source_sha256_downloaded"] for meta in manifest["captures"].values()}
    seen_identities: set[tuple[object, ...]] = set()
    all_flows: list[dict] = []
    shas: list[str] = []
    for p in sorted(paths):
        raw = p.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest in known_hashes:
            raise ValueError(f"Target calibration log overlaps IoT-23 corpus: {p.name}")
        shas.append(digest)
        for flow in parse_zeek_conn_log(raw):
            ident = flow_identity(flow)[1:]
            if ident in seen_identities:
                continue
            seen_identities.add(ident)
            all_flows.append(flow)
    if not all_flows:
        raise ValueError("Target calibration logs contain no flows")
    return pd.DataFrame(rows_for_flows_v7(all_flows, causal_reset=True)), shas


def compute_sample_weights_v7(
    targets: np.ndarray,
    mode: str,
    *,
    n_target: int = 0,
    alpha: float = 0.0,
    cap: float = 20.0,
) -> np.ndarray:
    n_base = len(targets) - n_target
    base_y = targets[:n_base]
    classes, counts = np.unique(base_y, return_counts=True)
    total = float(len(base_y))
    k = float(len(classes))
    base_weights: dict[int, float] = {}
    for cls, cnt in zip(classes, counts, strict=True):
        ratio = total / (k * float(cnt))
        base_weights[int(cls)] = ratio if mode == "balanced" else min(cap, ratio ** 0.5)
    weights = [base_weights[int(y)] for y in base_y]
    if n_target > 0:
        normal_count = max(1, int(np.sum(base_y == 0)))
        normal_total_mass = base_weights.get(0, 1.0) * float(normal_count)
        w_target = (float(alpha) * normal_total_mass) / float(n_target) if alpha > 0 else 0.0
        weights.extend([w_target] * n_target)
    return np.array(weights, dtype=float)


def fit_pipeline_v7(
    family: str,
    columns: tuple[str, ...],
    base_frame: pd.DataFrame,
    base_targets: np.ndarray,
    *,
    target_frame: pd.DataFrame | None = None,
    alpha: float = 0.0,
):
    mode = "balanced" if family == "hgb_balanced" else "sqrt"
    est = HistGradientBoostingClassifier(
        max_iter=80, max_leaf_nodes=31, min_samples_leaf=30,
        l2_regularization=1.0, class_weight=None, early_stopping=False, random_state=SEED,
    )
    pipe = _make_pipeline(columns, est)
    pipe.set_params(preprocessing__sparse_threshold=0.0)
    if target_frame is not None and alpha > 0:
        frame = pd.concat([base_frame, target_frame], ignore_index=True)
        targets = np.concatenate([base_targets, np.zeros(len(target_frame), dtype=int)])
        n_target = len(target_frame)
    else:
        frame = base_frame
        targets = base_targets
        n_target = 0
    sw = compute_sample_weights_v7(targets, mode, n_target=n_target, alpha=alpha)
    return pipe.fit(frame.loc[:, list(columns)], targets, classifier__sample_weight=sw)


def selection_rank_v7(stat: dict, coverage: float, target_fpr: float, *, binary: bool) -> tuple:
    fpr = stat["benign_fpr"] if stat["benign_fpr"] is not None else 1.0
    rec = stat["attack_recall"] if stat["attack_recall"] is not None else 0.0
    mf1 = stat["macro_f1"] if stat["macro_f1"] is not None else 0.0
    if binary:
        return (
            int(fpr <= 0.15 and rec >= 0.85 and target_fpr <= 0.05),
            int(fpr <= 0.20 and rec >= 0.80 and target_fpr <= 0.10),
            mf1, -fpr, rec, -target_fpr,
        )
    return (
        int(fpr <= 0.15 and rec >= 0.85 and coverage >= 0.65 and target_fpr <= 0.05),
        int(fpr <= 0.25 and rec >= 0.80 and coverage >= 0.60 and target_fpr <= 0.10),
        mf1, -fpr, rec, coverage, -target_fpr,
    )


def choose_policy_v7(
    y: np.ndarray,
    attack: np.ndarray,
    cond: np.ndarray | None,
    t_attack: np.ndarray,
    t_cond: np.ndarray | None,
    classes: list[str],
) -> tuple[tuple, dict, float]:
    binary = cond is None
    truth = (y > 0).astype(int) if binary else y
    size = 2 if binary else len(classes) + 1
    best = None
    for threshold in THRESHOLDS_V7:
        for reject in ((0.0,) if binary else REJECTION_V7):
            pred = decide(attack, cond, threshold, reject)
            stat = evaluate_predictions_light(truth, pred, size)
            coverage = 1.0 if binary else float(np.mean(pred != len(classes)))
            t_pred = decide(t_attack, t_cond, threshold, reject)
            t_fpr = float(np.mean(t_pred > 0))
            rank = selection_rank_v7(stat, coverage, t_fpr, binary=binary)
            if best is None or rank > best[0]:
                best = rank, {"threshold": threshold, "reject": reject}, t_fpr
    assert best is not None
    return best


def evaluate_predictions_light(y: np.ndarray, pred: np.ndarray, size: int) -> dict:
    cm = np.bincount(size * y + pred, minlength=size * size).reshape(size, size)
    support = cm.sum(axis=1)
    tp = cm.diagonal()
    f1 = safe_div(2 * tp, support + cm.sum(axis=0))
    present = support > 0
    attack_n = int(support[1:].sum())
    return {
        "macro_f1": float(f1[present].mean()) if present.any() else 0.0,
        "benign_fpr": float(cm[0, 1:].sum() / support[0]) if support[0] else 1.0,
        "attack_recall": float(cm[1:, 1:].sum() / attack_n) if attack_n else 0.0,
    }


def selection(corpus: Path, target_cal_logs: list[Path], output: Path) -> str:
    import skops.io as sio

    manifest, pin = get_manifest(corpus)
    mapping, classes = taxonomy(manifest)
    tr_raw, y, _, _, _ = load_split(corpus, manifest, "train", mapping, classes)
    va_raw, v, _, _, _ = load_split(corpus, manifest, "validation", mapping, classes)
    # Build extended columns (v4 derived columns added once cleanly on top of load_split's frame)
    for col_df in (tr_raw, va_raw):
        orig_p = col_df["orig_pkts"].fillna(0).astype(float)
        resp_p = col_df["resp_pkts"].fillna(0).astype(float)
        col_df["orig_zero_resp"] = (resp_p == 0.0).astype(float)
        col_df["tcp_zero_resp"] = ((col_df["proto"].astype(str).str.lower() == "tcp") & (resp_p == 0.0)).astype(float)
        col_df["pkt_ratio_resp_orig"] = resp_p / (orig_p + 1.0)
        col_df["bytes_per_orig_pkt"] = col_df["orig_bytes"].fillna(0).astype(float) / (orig_p + 1.0)
    target_df, target_shas = load_target_calibration(target_cal_logs, manifest)

    winners: dict[str, tuple[tuple, dict]] = {}
    candidates = []
    with TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "lock"
        stage.mkdir()
        for schema, family, alphas in GRID_V7:
            columns = SCHEMAS_V7[schema]
            print("fit stage2", schema, family, flush=True)
            stage2_model = fit_pipeline_v7(family, columns, tr_raw[y > 0], y[y > 0] - 1)
            stage2_val_prob = stage2_model.predict_proba(va_raw.loc[:, list(columns)])
            t_stage2 = calibrate(stage2_val_prob[v > 0], v[v > 0] - 1)
            stage2_tgt_prob = stage2_model.predict_proba(target_df.loc[:, list(columns)])

            for alpha in alphas:
                print("fit binary+direct", schema, family, f"alpha={alpha}", flush=True)
                bin_model = fit_pipeline_v7(
                    family, columns, tr_raw, (y > 0).astype(int), target_frame=target_df, alpha=alpha,
                )
                dir_model = fit_pipeline_v7(
                    family, columns, tr_raw, y, target_frame=target_df, alpha=alpha,
                )
                models = [bin_model, dir_model, stage2_model]
                probs_val = [
                    bin_model.predict_proba(va_raw.loc[:, list(columns)]),
                    dir_model.predict_proba(va_raw.loc[:, list(columns)]),
                    stage2_val_prob,
                ]
                probs_tgt = [
                    bin_model.predict_proba(target_df.loc[:, list(columns)]),
                    dir_model.predict_proba(target_df.loc[:, list(columns)]),
                    stage2_tgt_prob,
                ]
                temps = [
                    calibrate(probs_val[0], (v > 0).astype(int)),
                    calibrate(probs_val[1], v),
                    t_stage2,
                ]
                for arch, indices in zip(ARCHITECTURES, ((0,), (1,), (0, 2)), strict=True):
                    t = [temps[i] for i in indices]
                    attack, cond = decompose(arch, [probs_val[i] for i in indices], t)
                    t_attack, t_cond = decompose(arch, [probs_tgt[i] for i in indices], t)
                    rank, cutoffs, tgt_fpr = choose_policy_v7(v, attack, cond, t_attack, t_cond, classes)
                    policy = {
                        "architecture": arch, "schema": schema, "family": family,
                        "alpha": alpha, "temperatures": t, **cutoffs,
                    }
                    metrics = evaluate_predictions(v, attack, cond, policy, classes)
                    metrics["target_cal_in_train_fpr"] = tgt_fpr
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
            "version": "DA005-V11.7",
            "maturity": "experimental_research_only",
            "taxonomy_version": manifest["taxonomy_version"] + "-train-min25",
            "corpus_manifest_sha256": pin,
            "target_calibration_source_sha256": target_shas,
            "target_calibration_flows": len(target_df),
            "classes": classes,
            "source_to_model": mapping,
            "seed": SEED,
            "window_max_flows_per_host": V11_6_WINDOW_MAX_FLOWS_PER_HOST,
            "sklearn": sklearn.__version__,
            "python": platform.python_version(),
            "selection_rule": (
                "Maximize validation macro_f1 subject to benign_fpr<=0.15, attack_recall>=0.85, "
                "coverage>=0.65, and target_cal_in_train_fpr<=0.05"
            ),
            "selected_multiclass": selected,
            "representatives": {k: v[1] for k, v in winners.items()},
            "candidates": candidates,
        }
        payload = canonical(lock)
        (stage / "lock.json").write_bytes(payload)
        stage.rename(output)
    return sha(payload)


def _augment_v4_frame(frame: pd.DataFrame) -> pd.DataFrame:
    out = frame.copy()
    orig_p = out["orig_pkts"].fillna(0).astype(float)
    resp_p = out["resp_pkts"].fillna(0).astype(float)
    out["orig_zero_resp"] = (resp_p == 0.0).astype(float)
    out["tcp_zero_resp"] = ((out["proto"].astype(str).str.lower() == "tcp") & (resp_p == 0.0)).astype(float)
    out["pkt_ratio_resp_orig"] = resp_p / (orig_p + 1.0)
    out["bytes_per_orig_pkt"] = out["orig_bytes"].fillna(0).astype(float) / (orig_p + 1.0)
    return out


def _score_vmware_flows(
    flows: list[dict], reps: dict, policies: dict, v1, v2, v11_2_scorer, v11_6_reps: dict, v11_6_policies: dict,
    *, provenance_status: str,
) -> dict:
    v7_df = pd.DataFrame(rows_for_flows_v7(flows, causal_reset=True))
    raw_v1 = [extract_zeek_features(f) for f in flows]
    v2_win = extract_causal_window_features(flows)
    v2_rows = [{k: ({**r, **w}[k]) for k in CAUSAL_13_COLUMNS} for r, w in zip(raw_v1, v2_win, strict=True)]
    scores_v1 = [r["attack_probability"] for r in score_zeek_research_rows(v1, raw_v1)]
    scores_v2 = [r["attack_probability"] for r in score_causal_zeek_rows(v2, v2_rows)]
    fp_v1 = sum(1 for p in scores_v1 if p >= v1["selected_threshold"])
    fp_v2 = sum(1 for p in scores_v2 if p >= v2["selected_threshold"])
    fp_v11_2 = sum(int(v11_2_scorer.score(r)["predicted_attack"]) for r in raw_v1)
    out: dict[str, object] = {
        "provenance_status": provenance_status,
        "support": len(flows),
        "attack_recall_status": "PENDING_STUDENT_EVIDENCE",
        "frozen_v1": {"threshold": v1["selected_threshold"], "fp": fp_v1, "fpr": fp_v1 / len(flows)},
        "frozen_v2": {"threshold": v2["selected_threshold"], "fp": fp_v2, "fpr": fp_v2 / len(flows)},
        "v11_2_direct": {"fp": fp_v11_2, "fpr": fp_v11_2 / len(flows)},
    }
    for prefix, rmap, pmap in (("v11_6", v11_6_reps, v11_6_policies), ("v11_7", reps, policies)):
        for name, models in rmap.items():
            pol = pmap[name]
            a, c = predict_models(models, v7_df, pol)
            pred = decide(a, c, pol["threshold"], pol["reject"])
            fp = int(np.sum(pred > 0))
            out[f"{prefix}_{name}"] = {
                "schema": pol["schema"],
                "family": pol["family"],
                "alpha": pol.get("alpha"),
                "threshold": pol["threshold"],
                "reject": pol["reject"],
                "fp": fp,
                "fpr": fp / len(flows),
                "max_score": float(np.max(a)),
            }
    return out


def _read_sqlite_flows(path: Path) -> list[dict]:
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    raw_rows = [r[0] for r in db.execute("SELECT raw FROM records ORDER BY id").fetchall()]
    db.close()
    return parse_zeek_conn_log(combine_zeek_record_frames(raw_rows))


def test_locked(
    corpus: Path,
    directory: Path,
    lock_sha: str,
    v1_path: Path,
    v2_path: Path,
    v11_2_dir: Path,
    v11_6_dir: Path,
    vmware_heldout_log: Path,
    vmware_live_journal: Path,
    vmware_prior_logs: list[Path],
    vmware_prior_journals: list[Path],
) -> dict:
    lock = json.loads(checked(directory / "lock.json", lock_sha))
    manifest, pin = get_manifest(corpus)
    if pin != lock["corpus_manifest_sha256"] or sklearn.__version__ != lock["sklearn"]:
        raise ValueError("Corpus or sklearn version differs from V11-7 lock")
    reps = {k: load_skops_pinned(directory, k, pol) for k, pol in lock["representatives"].items()}
    v11_6_lock = json.loads((v11_6_dir / "lock.json").read_text(encoding="utf-8"))
    v11_6_reps = {k: load_skops_pinned(v11_6_dir, k, pol) for k, pol in v11_6_lock["representatives"].items()}
    v11_2_lock = json.loads((v11_2_dir / "lock.json").read_text(encoding="utf-8"))
    v11_2_scorer = registered_scorer(v11_2_dir / "direct.skops", v11_2_lock["representatives"]["direct"]["artifact_sha256"])
    frozen = load_models(v1_path, v2_path, load_protocol())
    classes = lock["classes"]

    # 1. Reload parity check on VALIDATION
    va_raw, v, va_cids, _, _ = load_split(corpus, manifest, "validation", lock["source_to_model"], classes)
    va_df = _augment_v4_frame(va_raw)
    val_dos_reference: dict[str, object] = {}
    mask_17_1 = va_cids == "malware-17-1"
    for name, models in reps.items():
        pol = lock["representatives"][name]
        a, c = predict_models(models, va_df, pol)
        repro = evaluate_predictions(v, a, c, pol, classes)
        if repro["confusion_matrix"] != pol["validation"]["confusion_matrix"] or not np.isclose(
            repro["detector_reliability"]["brier"], pol["validation"]["detector_reliability"]["brier"], atol=1e-12, rtol=0
        ):
            raise ValueError(f"Reloaded artifact {name} differs from VALIDATION lock")
        # Validation split 17-1 DoS/DDoS reference (explicitly labeled validation_split_reference)
        c_eval = evaluate_predictions(v[mask_17_1], a[mask_17_1], c[mask_17_1] if c is not None else None, pol, classes)
        val_dos_reference[name] = c_eval["per_class"].get("DoS/DDoS") if "DoS/DDoS" in c_eval["per_class"] else None
    del va_raw, va_df

    # 2. Evaluate once on TEST cohort (with explicit separation of 39-1 & 49-1 exploratory subset)
    te_raw, truth, te_cids, base_scores, v11_2_rows = load_split(corpus, manifest, "test", lock["source_to_model"], classes, frozen)
    te_df = _augment_v4_frame(te_raw)
    v11_2_df = pd.DataFrame(v11_2_rows)
    for col in ("proto", "service"):
        v11_2_df[col] = v11_2_df[col].fillna(ZEEK_MISSING_CATEGORY_TOKEN)
    unseen_mask = np.isin(te_cids, ["malware-39-1", "malware-49-1"])

    results_all = {}
    results_39_49 = {}
    for name in (*ARCHITECTURES, "v1", "v2", "v11_2_direct", "v11_6_binary", "v11_6_direct", "v11_6_two_stage"):
        timing = {}
        if name in reps:
            pol = lock["representatives"][name]
            t0 = time.perf_counter()
            attack, cond = predict_models(reps[name], te_df, pol)
            decide(attack, cond, pol["threshold"], pol["reject"])
            elapsed = time.perf_counter() - t0
            latencies = []
            for idx in np.linspace(0, len(te_df) - 1, 128, dtype=int):
                row_df = te_df.iloc[idx:idx + 1]
                ts = time.perf_counter()
                a1, c1 = predict_models(reps[name], row_df, pol)
                decide(a1, c1, pol["threshold"], pol["reject"])
                latencies.append(1000.0 * (time.perf_counter() - ts))
            timing = {
                "batch_flows_per_s": len(te_df) / elapsed,
                "single_median_ms": float(np.median(latencies)),
                "single_p95_ms": float(np.percentile(latencies, 95)),
            }
        elif name in ("v1", "v2"):
            idx = ("v1", "v2").index(name)
            attack, cond = np.array(base_scores[idx]), None
            pol = {"threshold": frozen[idx]["selected_threshold"], "reject": 0.0}
        elif name == "v11_2_direct":
            pol = v11_2_lock["representatives"]["direct"]
            attack, cond = predict_models(v11_2_scorer.models, v11_2_df, pol)
        else:
            k6 = name.replace("v11_6_", "")
            pol = v11_6_lock["representatives"][k6]
            attack, cond = predict_models(v11_6_reps[k6], te_df, pol)

        overall = evaluate_predictions(truth, attack, cond, pol, classes)
        by_capture = {}
        for cid in np.unique(te_cids):
            keep = te_cids == cid
            by_capture[str(cid)] = evaluate_predictions(
                truth[keep], attack[keep], cond[keep] if cond is not None else None, pol, classes
            )
        results_all[name] = {"overall": overall, "by_capture": by_capture, "feature_to_decision_timing": timing}
        results_39_49[name] = evaluate_predictions(
            truth[unseen_mask], attack[unseen_mask], cond[unseen_mask] if cond is not None else None, pol, classes
        )

    # 3. VMware benign domain-shift cohorts
    prior_flows: list[dict] = []
    for p in vmware_prior_logs:
        prior_flows.extend(parse_zeek_conn_log(p.read_bytes()))
    for j in vmware_prior_journals:
        prior_flows.extend(_read_sqlite_flows(j))
    vmware = {
        "vmware_benign_heldout_03_exploratory": _score_vmware_flows(
            parse_zeek_conn_log(vmware_heldout_log.read_bytes()),
            reps, lock["representatives"], frozen[0], frozen[1], v11_2_scorer, v11_6_reps, v11_6_lock["representatives"],
            provenance_status="exploratory_previously_observed_vmware_benign",
        ),
        "vmware_benign_live_v11_exploratory": _score_vmware_flows(
            _read_sqlite_flows(vmware_live_journal),
            reps, lock["representatives"], frozen[0], frozen[1], v11_2_scorer, v11_6_reps, v11_6_lock["representatives"],
            provenance_status="exploratory_previously_observed_vmware_benign",
        ),
        "vmware_benign_prior_sessions_untrained": _score_vmware_flows(
            prior_flows,
            reps, lock["representatives"], frozen[0], frozen[1], v11_2_scorer, v11_6_reps, v11_6_lock["representatives"],
            provenance_status="untrained_prior_vmware_benign_sessions",
        ),
    }

    return {
        "version": "DA005-V11.7",
        "lock_sha256": lock_sha,
        "corpus_manifest_sha256": pin,
        "target_calibration_source_sha256": lock["target_calibration_source_sha256"],
        "classes": classes,
        "selected_multiclass": lock["selected_multiclass"],
        "validation_reload_confusion_and_brier": "PASS",
        "validation_17_1_dos_reference": val_dos_reference,
        "iot23_v11_6_test_all_exploratory": {
            "provenance_note": "Excludes V11-6/V11-7 TRAIN & VALIDATION; includes V3 TEST honeypot-5-1 and V3 TRAIN malware-44-1; DoS/DDoS support=1.",
            "results": results_all,
        },
        "iot23_39_1_and_49_1_exploratory": {
            "provenance_note": "41,192 flows excluded from V3 & V11 TRAIN (seen only after V11-6 evaluate).",
            "results": results_39_49,
        },
        "vmware_benign_domain_shift": vmware,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("select", "evaluate"):
        p = sub.add_parser(command)
        p.add_argument("--corpus", type=Path, required=True)
        p.add_argument("--artifacts", type=Path, required=True)
        if command == "select":
            p.add_argument("--target-cal-logs", type=Path, nargs="+", required=True)
        else:
            p.add_argument("--lock-sha256", required=True)
            p.add_argument("--v1", type=Path, required=True)
            p.add_argument("--v2", type=Path, required=True)
            p.add_argument("--v11-2-dir", type=Path, required=True)
            p.add_argument("--v11-6-dir", type=Path, required=True)
            p.add_argument("--vmware-heldout-log", type=Path, required=True)
            p.add_argument("--vmware-live-journal", type=Path, required=True)
            p.add_argument("--vmware-prior-logs", type=Path, nargs="*", default=[])
            p.add_argument("--vmware-prior-journals", type=Path, nargs="*", default=[])
            p.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.artifacts.resolve().is_relative_to(ROOT):
        parser.error("Store private research artifacts outside Git")
    with threadpool_limits(limits=2):
        if args.command == "select":
            if args.artifacts.exists():
                parser.error("Selection requires a fresh artifact directory")
            print(selection(args.corpus, args.target_cal_logs, args.artifacts))
        else:
            report = test_locked(
                args.corpus, args.artifacts, args.lock_sha256,
                args.v1, args.v2, args.v11_2_dir, args.v11_6_dir,
                args.vmware_heldout_log, args.vmware_live_journal,
                args.vmware_prior_logs, args.vmware_prior_journals,
            )
            with args.report.open("xb") as out:
                out.write(canonical(report))


if __name__ == "__main__":
    main()
