"""Capture-ordered V11 benchmark. Selection and held-out evaluation are separate commands."""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime
import io
import json
import platform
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
sys.path.insert(0, str(ROOT / "scripts"))
from prepare_iot23_v11 import canonical, sha
from evaluate_zeek_g2_optimization import CAUSAL_13_COLUMNS, _make_pipeline
from evaluate_zeek_v8_comparison import load_models, load_protocol
from blue_team_ai.causal_model_artifact import score_causal_zeek_rows
from blue_team_ai.features import LAB_FEATURE_COLUMNS, ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_features
from blue_team_ai.model_artifact import score_zeek_research_rows
from blue_team_ai.temporal_window import CausalWindowState
from blue_team_ai.zeek import parse_zeek_conn_log

MANIFEST = ROOT / "reports/v11_iot23_manifest.json"
SCHEMAS = {"flow_v1": LAB_FEATURE_COLUMNS, "causal_v2": CAUSAL_13_COLUMNS}
ARCHITECTURES = ("binary", "direct", "two_stage")
NORMAL, OTHER, UNKNOWN = "Normal", "Other Attack", "Unknown/Unclassified"
TEMPERATURES = (0.5, 1.0, 2.0, 4.0)
THRESHOLDS = (0.15, 0.4, 0.5, 0.7)
REJECTION = (0.5, 0.7, 0.85)
SEED = 1102


def checked(path, digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Expected regular input file")
    data = path.read_bytes()
    if sha(data) != digest:
        raise ValueError(f"Input SHA-256 mismatch for {path.name}")
    return data


def get_manifest(corpus):
    # Canonical LF manifest bytes are portable across Windows/Unix checkouts.
    payload = canonical(json.loads(MANIFEST.read_bytes()))
    return json.loads(checked(corpus / "manifest.json", sha(payload))), sha(payload)


def taxonomy(manifest):
    counts = manifest["support"]["train"]
    mapping = {label: (OTHER if label != NORMAL and n < 25 else label) for label, n in counts.items()}
    classes = [NORMAL, *sorted(set(mapping.values()) - {NORMAL})]
    return mapping, classes


def load_split(corpus, manifest, split, mapping, classes, frozen=None, evidence_index=None):
    frames, labels, capture_ids, baselines = [], [], [], [[], []]
    for cid, meta in manifest["captures"].items():
        if meta["split"] != split:
            continue
        data = checked(corpus / cid / "conn.log", meta["clean_log_sha256"])
        flows = parse_zeek_conn_log(data, max_records=meta["rows_clean"])
        window = CausalWindowState()
        rows = []
        for flow in flows:
            rows.append({**extract_zeek_features(flow), **window.observe(flow)})
            if evidence_index is not None:
                minute = int(datetime.fromisoformat(flow["event_time_utc"]).timestamp()) // 60
                group = sha(canonical([cid, flow["src_ip"], flow["dst_ip"], minute]))
                evidence_index.append({"capture": cid, "uid": flow["uid"], "event_time": flow["event_time_utc"],
                                       "source_sha256": meta["clean_log_sha256"], "correlation_group": group})
        if frozen:
            for j, (columns, scorer) in enumerate(zip(SCHEMAS.values(),
                    (score_zeek_research_rows, score_causal_zeek_rows), strict=True)):
                for i in range(0, len(rows), 2048):
                    selected = [{k: row[k] for k in columns} for row in rows[i:i+2048]]
                    scores = scorer(frozen[j], selected)
                    baselines[j].extend(r["attack_probability"] for r in scores)
        frame = pd.DataFrame(rows)
        for col in ("service", "proto"):
            frame[col] = frame[col].fillna(ZEEK_MISSING_CATEGORY_TOKEN)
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
    return pd.concat(frames, ignore_index=True), np.array(labels), np.array(capture_ids), baselines


def estimator(family):
    if family == "lr":
        return LogisticRegression(max_iter=300, C=1.0, class_weight="balanced", random_state=SEED)
    if family == "rf":
        return RandomForestClassifier(n_estimators=32, max_depth=12, min_samples_leaf=3,
                                      class_weight="balanced_subsample", n_jobs=2, random_state=SEED)
    if family == "hgb":
        return HistGradientBoostingClassifier(max_iter=40, max_leaf_nodes=15, min_samples_leaf=20,
                                              class_weight="balanced", early_stopping=False, random_state=SEED)
    raise ValueError("Unknown estimator")


def fit(family, columns, frame, targets):
    pipe = _make_pipeline(columns, estimator(family))
    pipe.set_params(preprocessing__sparse_threshold=0.0)
    return pipe.fit(frame.loc[:, list(columns)], targets)


def tempered(p, temperature):
    if temperature == 1:
        return p
    z = np.maximum(p, 1e-15) ** (1 / temperature)
    return z / z.sum(axis=1, keepdims=True)


def calibrate(p, target):
    losses = [log_loss(target, tempered(p, t), labels=np.arange(p.shape[1])) for t in TEMPERATURES]
    return TEMPERATURES[int(np.argmin(losses))]


def decompose(architecture, probs, ts):
    p = tempered(probs[0], ts[0])
    if architecture == "binary":
        return p[:, 1], None
    if architecture == "direct":
        attack = p[:, 1:].sum(axis=1)
        return attack, p[:, 1:] / np.maximum(attack[:, None], 1e-15)
    return p[:, 1], tempered(probs[1], ts[1])


def decide(attack, conditional, threshold, reject):
    positive = attack >= threshold
    if conditional is None:
        return positive.astype(int)
    top = conditional.argmax(axis=1)
    label = np.where(conditional[np.arange(len(top)), top] >= reject, top + 1, conditional.shape[1] + 1)
    return np.where(positive, label, 0)


def counts(y, pred, size):
    return np.bincount(size*y + pred, minlength=size*size).reshape(size, size)


def divide(a, b):
    return np.divide(a, b, out=np.zeros_like(a, dtype=float), where=b != 0)


def summary(y, pred, size):
    cm = counts(y, pred, size)
    support = cm.sum(axis=1)
    tp = cm.diagonal()
    prec = divide(tp, cm.sum(axis=0))
    recall = divide(tp, support)
    f1 = divide(2*tp, support + cm.sum(axis=0))
    present = support > 0
    attack_n = support[1:].sum()
    return {"accuracy": float(tp.sum()/len(y)), "balanced_accuracy": float(recall[present].mean()),
            "macro_precision": float(prec[present].mean()), "macro_recall": float(recall[present].mean()),
            "macro_f1": float(f1[present].mean()), "weighted_f1": float(np.average(f1, weights=support)),
            "benign_fpr": float(cm[0, 1:].sum()/support[0]) if support[0] else None,
            "attack_recall": float(cm[1:, 1:].sum()/attack_n) if attack_n else None,
            "confusion_matrix": cm.tolist(), "per_class": [
                {"precision": float(p), "recall": float(r), "f1": float(f), "support": int(n)}
                for p,r,f,n in zip(prec, recall, f1, support, strict=True)]}


def reliability(prob, truth):
    bins = []
    bucket = np.minimum((prob * 10).astype(int), 9)
    for i in range(10):
        mask = bucket == i
        if mask.any():
            bins.append({"bin": i, "support": int(mask.sum()), "mean_score": float(prob[mask].mean()),
                         "observed_rate": float(truth[mask].mean())})
    return {"brier": float(np.mean((prob - truth)**2)), "bins": bins,
            "ece_10_bins": sum(b["support"]*abs(b["mean_score"]-b["observed_rate"]) for b in bins)/len(truth)}


def evaluate(y, attack, cond, policy, classes):
    binary = cond is None
    truth = (y > 0).astype(int) if binary else y
    names = [NORMAL, "Attack"] if binary else classes + [UNKNOWN]
    pred = decide(attack, cond, policy["threshold"], policy["reject"])
    result = summary(truth, pred, len(names))
    result["class_order"] = names
    result["per_class"] = dict(zip(names, result["per_class"], strict=True))
    result["coverage"] = 1.0 if binary else float(np.mean(pred != len(classes)))
    result["unknown"] = 0 if binary else int(np.sum(pred == len(classes)))
    result["binary_average_precision"] = (float(average_precision_score(y > 0, attack))
                                           if len(np.unique(y > 0)) == 2 else None)
    result["detector_reliability"] = reliability(attack, (y > 0).astype(float))
    if not binary:
        joint = np.column_stack((1 - attack, attack[:, None] * cond))
        result["average_precision_ovr"] = {
            name: float(average_precision_score(y == i, joint[:, i])) if 0 < (y == i).sum() < len(y) else None
            for i, name in enumerate(classes)}
        hits = pred > 0
        if hits.any():
            best = cond[hits].argmax(axis=1) + 1
            result["category_reliability_on_candidates"] = reliability(cond[hits].max(axis=1), best == y[hits])
    return result


def choose_policy(y, attack, cond, classes):
    binary = cond is None
    truth = (y > 0).astype(int) if binary else y
    size = 2 if binary else len(classes)+1
    best = None
    for threshold in THRESHOLDS:
        for reject in ((0.0,) if binary else REJECTION):
            pred = decide(attack, cond, threshold, reject)
            stat = summary(truth, pred, size)
            coverage = 1.0 if binary else float(np.mean(pred != len(classes)))
            rank = (stat["macro_f1"], -stat["benign_fpr"], coverage)
            if best is None or rank > best[0]:
                best = rank, {"threshold": threshold, "reject": reject}
    return best


def selection(corpus, output):
    import skops.io as sio
    manifest, pin = get_manifest(corpus)
    mapping, classes = taxonomy(manifest)
    tr, y, _, _ = load_split(corpus, manifest, "train", mapping, classes)
    va, v, _, _ = load_split(corpus, manifest, "validation", mapping, classes)
    winners, candidates = {}, []
    with TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "lock"
        stage.mkdir()
        for schema, columns in SCHEMAS.items():
            for family in ("lr", "rf", "hgb"):
                print("fit", schema, family, flush=True)
                models = [fit(family, columns, tr, y > 0), fit(family, columns, tr, y),
                          fit(family, columns, tr[y > 0], y[y > 0])]
                probs = [m.predict_proba(va.loc[:, list(columns)]) for m in models]
                temps = [calibrate(probs[0], v > 0), calibrate(probs[1], v),
                         calibrate(probs[2][v > 0], v[v > 0]-1)]
                for arch, indices in zip(ARCHITECTURES, ((0,), (1,), (0, 2)), strict=True):
                    t = [temps[i] for i in indices]
                    attack, cond = decompose(arch, [probs[i] for i in indices], t)
                    rank, cutoffs = choose_policy(v, attack, cond, classes)
                    policy = {"architecture": arch, "schema": schema, "family": family,
                              "temperatures": t, **cutoffs}
                    metrics = evaluate(v, attack, cond, policy, classes)
                    candidates.append({"policy": policy, "validation": metrics})
                    if arch not in winners or rank > winners[arch][0]:
                        payload = sio.dumps([models[i] for i in indices], compression=ZIP_DEFLATED)
                        (stage / (arch + ".skops")).write_bytes(payload)
                        winners[arch] = rank, {**policy, "artifact_sha256": sha(payload),
                                               "features": list(columns), "validation": metrics}
        selected = max(("direct", "two_stage"), key=lambda name: winners[name][0])
        lock = {"version": "DA005-V11.2", "maturity": "experimental_opt_in",
                "taxonomy_version": manifest["taxonomy_version"] + "-train-min25",
                "corpus_manifest_sha256": pin, "classes": classes, "source_to_model": mapping,
                "seed": SEED, "sklearn": sklearn.__version__, "python": platform.python_version(),
                "selected_multiclass": selected, "representatives": {k: v[1] for k,v in winners.items()},
                "candidates": candidates}
        payload = canonical(lock)
        (stage / "lock.json").write_bytes(payload)
        stage.rename(output)
    return sha(payload)


# Fitted encoder dtype and tree representations checked on the three local model families.
ALLOWED_TYPES = {"numpy.dtype", "sklearn.tree._tree.Tree",
                 "sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor"}


def load_representative(directory, name, policy):
    import skops.io as sio
    data = checked(directory / (name + ".skops"), policy["artifact_sha256"])
    types = set(sio.get_untrusted_types(data=data))
    if types - ALLOWED_TYPES:
        raise ValueError(f"Unsupported types in pinned local artifact: {sorted(types - ALLOWED_TYPES)}")
    return sio.loads(data, trusted=sorted(types))


def predict(models, frame, policy):
    projected = frame.loc[:, policy["features"]]
    probs = [m.predict_proba(projected) for m in models]
    return decompose(policy["architecture"], probs, policy["temperatures"])


def export_evidence(output, index, attack, cond, policy, classes, lock_sha):
    pred = decide(attack, cond, policy["threshold"], policy["reject"])
    names = classes + [UNKNOWN]
    with TemporaryDirectory(dir=output.parent) as temp:
        folder = Path(temp) / "evidence"
        folder.mkdir()
        path = folder / "scores.jsonl"
        with path.open("wb") as stream:
            for i, source in enumerate(index):
                positive = bool(attack[i] >= policy["threshold"])
                row = {**source, "source_kind": "offline_public_capture", "model_version": "DA005-V11.2",
                       "model_sha256": policy["artifact_sha256"], "selection_sha256": lock_sha,
                       "detection_score": float(attack[i]), "candidate": positive,
                       "predicted_category": names[pred[i]], "unknown": bool(pred[i] == len(classes)),
                       "conditional_category_score": float(cond[i].max()) if positive else None,
                       "manual_verdict": None}
                stream.write((json.dumps(row, sort_keys=True, allow_nan=False) + "\n").encode())
        groups = Counter()
        with path.open(encoding="utf-8") as stream:
            for line, source, score, idx in zip(stream, index, attack, pred, strict=True):
                row = json.loads(line)
                if (row["uid"] != source["uid"] or row["source_sha256"] != source["source_sha256"]
                        or row["predicted_category"] != names[idx] or row["detection_score"] != score
                        or row["candidate"] != (score >= policy["threshold"])):
                    raise ValueError("Persisted offline evidence differs from predictions")
                if row["candidate"]:
                    groups[row["correlation_group"]] += 1
        summary = {"scored": len(index), "candidates": groups.total(), "candidate_groups": len(groups),
                   "evidence_sha256": sha(path.read_bytes()), "verified_after_readback": True,
                   "group_clock": "source event minute within capture", "source_kind": "offline_public_capture"}
        (folder / "summary.json").write_bytes(canonical(summary))
        folder.rename(output)
    return summary


def test_locked(corpus, directory, lock_sha, v1, v2, evidence_dir=None):
    lock = json.loads(checked(directory / "lock.json", lock_sha))
    manifest, pin = get_manifest(corpus)
    if pin != lock["corpus_manifest_sha256"] or sklearn.__version__ != lock["sklearn"]:
        raise ValueError("Corpus or sklearn version differs from the selection lock")
    reps = {k: load_representative(directory, k, policy) for k, policy in lock["representatives"].items()}
    frozen = load_models(v1, v2, load_protocol())
    classes = lock["classes"]
    va, v, _, _ = load_split(corpus, manifest, "validation", lock["source_to_model"], classes)
    for name, models in reps.items():
        policy = lock["representatives"][name]
        a, c = predict(models, va, policy)
        reproduced = evaluate(v, a, c, policy, classes)
        if reproduced["confusion_matrix"] != policy["validation"]["confusion_matrix"] or not np.isclose(
                reproduced["detector_reliability"]["brier"], policy["validation"]["detector_reliability"]["brier"],
                atol=1e-12, rtol=0):
            raise ValueError("Reloaded artifact differs from VALIDATION decisions or scores")
    del va
    index = [] if evidence_dir else None
    frame, truth, cids, base_scores = load_split(corpus, manifest, "test", lock["source_to_model"], classes, frozen, index)
    results, evidence = {}, None
    for name in (*ARCHITECTURES, "v1", "v2"):
        timing = {}
        if name in reps:
            policy = lock["representatives"][name]
            start = time.perf_counter()
            attack, conditional = predict(reps[name], frame, policy)
            decide(attack, conditional, policy["threshold"], policy["reject"])
            elapsed = time.perf_counter()-start
            latencies = []
            for i in np.linspace(0, len(frame)-1, 128, dtype=int):
                row = frame.iloc[i:i+1]
                start = time.perf_counter()
                a, c = predict(reps[name], row, policy)
                decide(a, c, policy["threshold"], policy["reject"])
                latencies.append(1000*(time.perf_counter()-start))
            timing = {"batch_flows_per_s": len(frame)/elapsed, "batch_size": len(frame),
                      "single_median_ms": float(np.median(latencies)), "single_p95_ms": float(np.percentile(latencies,95)),
                      "single_samples": len(latencies)}
        else:
            idx = ("v1", "v2").index(name)
            attack, conditional = np.array(base_scores[idx]), None
            policy = {"threshold": frozen[idx]["selected_threshold"], "reject": 0.0}
        results[name] = {"overall": evaluate(truth, attack, conditional, policy, classes),
                         "by_capture": {}, "feature_to_decision_timing": timing}
        if evidence_dir and name == lock["selected_multiclass"]:
            evidence = export_evidence(evidence_dir, index, attack, conditional, policy, classes, lock_sha)
        for cid in np.unique(cids):
            keep = cids == cid
            results[name]["by_capture"][cid] = evaluate(truth[keep], attack[keep],
                conditional[keep] if conditional is not None else None, policy, classes)
    return {"lock_sha256": lock_sha, "corpus_manifest_sha256": pin, "split": "test",
            "classes": classes, "selected_multiclass": lock["selected_multiclass"], "results": results,
            "validation_reload_confusion_and_brier": "PASS", "offline_evidence": evidence}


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
            p.add_argument("--report", type=Path, required=True)
            p.add_argument("--evidence-dir", type=Path, help="Fresh private directory for label-free TEST decisions")
    args = parser.parse_args()
    if args.artifacts.resolve().is_relative_to(ROOT):
        parser.error("Store private research artifacts outside Git")
    with threadpool_limits(limits=2):
        if args.command == "select":
            if args.artifacts.exists():
                parser.error("Selection requires a fresh artifact directory")
            print(selection(args.corpus, args.artifacts))
        else:
            if args.evidence_dir and (args.evidence_dir.exists() or args.evidence_dir.resolve().is_relative_to(ROOT)):
                parser.error("Choose a fresh evidence directory outside Git")
            report = test_locked(args.corpus, args.artifacts, args.lock_sha256, args.v1, args.v2, args.evidence_dir)
            with args.report.open("xb") as out:
                out.write(canonical(report))


if __name__ == "__main__":
    main()
