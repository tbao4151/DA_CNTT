"""Paired, capture-grouped subtype ablation on previously observed validation data."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import time
from pathlib import Path
from zipfile import ZIP_DEFLATED

import numpy as np
import pandas as pd
import sklearn
import skops.io
from threadpoolctl import threadpool_limits

from benchmark_iot23_v11_7 import (
    BEHAVIORAL_PORTLESS_COLUMNS, ROOT, SEED, _augment_v4_frame, calibrate, checked,
    decide, fit_pipeline_v7, get_manifest, load_split, rows_for_flows_v7,
)
from benchmark_iot23_v11_6 import summarize
from blue_team_ai.v11_inference import V11_7_LOCK, V11_7_LOCK_SHA256, predict, registered_scorer, tempered
from blue_team_ai.zeek import parse_zeek_conn_log

PROTOCOL_SHA = "8600519017e8c8c9b4698e8b0a9dbbbe3ebab9cf2df9cbab324535db296cc108"


def metrics(y, pred, classes):
    names = [*classes, "Unknown/Unclassified"]
    result = summarize(y, pred, len(names))
    result["class_order"] = names
    result["per_class"] = dict(zip(names, result["per_class"], strict=True))
    result["unknown"] = int(np.sum(pred == len(classes)))
    result["coverage"] = float(np.mean(pred != len(classes)))
    return result


def historical_baseline(classes):
    historical = json.loads((ROOT / "reports/v11_7_heldout_evaluation.json").read_bytes())
    dos = json.loads((ROOT / "reports/v11_8_dos_root_cause_analysis.json").read_bytes())
    result = {}
    for arch in ("direct", "two_stage"):
        saved = historical["iot23_v11_6_test_all_exploratory"]["results"][arch]["overall"]
        cm = np.array(saved["confusion_matrix"])
        truth, pred = np.indices(cm.shape)
        measured = metrics(np.repeat(truth.ravel(), cm.ravel()), np.repeat(pred.ravel(), cm.ravel()), classes)
        for key in ("macro_f1", "weighted_f1", "attack_recall", "benign_fpr", "coverage", "unknown"):
            np.testing.assert_allclose(measured[key], saved[key], atol=1e-12, rtol=0)
        for name, row in saved["per_class"].items():
            for key, val in row.items():
                np.testing.assert_allclose(measured["per_class"][name][key], val)
        detail = dos["malware_17_1_validation_dos_predictions"][arch]
        assert cm.sum() == 42803 and measured["per_class"]["DoS/DDoS"]["support"] == 1
        assert sum(detail["predicted_categories"].values()) == detail["binary_attack_detected"] == 7040
        assert detail["dos_f1"] == historical["validation_17_1_dos_reference"][arch]["f1"] == 0
        result[arch] = measured
    return result


def run(corpus, artifacts, vmware_log, output_dir):
    protocol = json.loads(checked(ROOT / "reports/v11_rc_subtype_protocol.json", PROTOCOL_SHA))
    lock = json.loads(checked(V11_7_LOCK, V11_7_LOCK_SHA256))
    manifest, digest = get_manifest(corpus)
    if (digest != protocol["manifest_sha256"] or lock["corpus_manifest_sha256"] != digest
            or sklearn.__version__ != lock["sklearn"] or SEED != lock["seed"]):
        raise ValueError("Corpus, estimator version or seed differs from protocol")
    classes = lock["classes"]
    historical = historical_baseline(classes)
    scorers = {}
    for arch in ("direct", "two_stage"):
        pin = lock["representatives"][arch]["artifact_sha256"]
        scorers[arch] = registered_scorer(artifacts / f"{arch}.skops", pin, lock_path=V11_7_LOCK,
                                         lock_sha256=V11_7_LOCK_SHA256, arch=arch)
    two = scorers["two_stage"]
    policy = two.policy
    assert (policy["threshold"], policy["reject"]) == (0.5, 0.35)
    train, train_y, _, _, _ = load_split(corpus, manifest, "train", lock["source_to_model"], classes)
    x, y, groups, _, _ = load_split(corpus, manifest, "validation", lock["source_to_model"], classes)
    x = _augment_v4_frame(x)
    attack_train = train_y > 0
    subtype = fit_pipeline_v7("hgb_balanced", BEHAVIORAL_PORTLESS_COLUMNS, train[attack_train],
                              train_y[attack_train] - 1)
    del train
    vmware = pd.DataFrame(rows_for_flows_v7(parse_zeek_conn_log(checked(vmware_log, protocol["vmware_archived_16_sha256"]))))
    assert len(vmware) == 16
    payload = skops.io.dumps(subtype, compression=ZIP_DEFLATED)
    with (output_dir / "subtype.skops").open("xb") as artifact:
        artifact.write(payload)
    artifact_sha = hashlib.sha256(payload).hexdigest()
    report = {"protocol_sha256": PROTOCOL_SHA, "manifest_sha256": digest, "selection_sha256": V11_7_LOCK_SHA256,
              "historical_test_from_confusion_matrix": historical, "classes": classes,
              "train_attack_rows": int(attack_train.sum()), "validation_rows": len(y),
              "seed": SEED, "sklearn": sklearn.__version__, "python": platform.python_version(),
              "threads": 2, "candidate_subtype_sha256": artifact_sha, "candidate_subtype_bytes": len(payload),
              "shared_originator_addresses": manifest["shared_originator_addresses"], "results": {}}
    captures = np.unique(groups)
    assert len(captures) == 4
    for name in ("direct", "two_stage", "paired_control", "portless_subtype"):
        scorer = scorers.get(name, two)
        attack, cond = predict(scorer.models, x, scorer.policy)
        stage = subtype if name == "portless_subtype" else two.models[1]
        stage_cols = list(stage.feature_names_in_)
        temps = {}
        if name in ("paired_control", "portless_subtype"):
            raw = stage.predict_proba(x[stage_cols])
            for cid in captures:
                held = groups == cid
                train_temp = (~held) & (y > 0)
                temp = calibrate(raw[train_temp], y[train_temp] - 1)
                cond[held] = tempered(raw[held], temp)
                temps[cid] = temp
        pred = decide(attack, cond, scorer.policy["threshold"], scorer.policy["reject"])
        per_capture = {cid: metrics(y[groups == cid], pred[groups == cid], classes) for cid in captures}
        domain_attack, _ = predict(scorer.models, vmware, scorer.policy)
        vm_fp = int(sum(domain_attack >= scorer.policy["threshold"]))
        times, differences = [], []
        for idx in np.linspace(0, len(x) - 1, 64, dtype=int):
            row = x.iloc[idx:idx + 1]
            start = time.perf_counter()
            if temps:
                a = tempered(two.models[0].predict_proba(row[policy["features"]]), policy["temperatures"][0])[:, 1]
                c = tempered(stage.predict_proba(row[stage_cols]), temps[groups[idx]])
            else:
                a, c = predict(scorer.models, row, scorer.policy)
            label = decide(a, c, scorer.policy["threshold"], scorer.policy["reject"])
            times.append(1000 * (time.perf_counter() - start))
            differences.append(max(abs(a[0] - attack[idx]), np.max(np.abs(c[0] - cond[idx]))))
            assert label[0] == pred[idx]
        report["results"][name] = {
            "pooled": metrics(y, pred, classes), "by_capture": per_capture,
            "mean_capture_macro_f1": float(np.mean([r["macro_f1"] for r in per_capture.values()])),
            "fold_subtype_temperatures": temps, "vmware_benign": {"support": len(vmware), "fp": vm_fp, "fpr": vm_fp/len(vmware)},
            "single_precomputed_feature_ms_64_rows": dict(zip(("p50","p95"), np.percentile(times,[50,95]), strict=True)),
            "single_batch_max_probability_delta": float(max(differences)),
        }
        assert max(differences) <= 1e-12
    old, new = (report["results"][k] for k in ("paired_control", "portless_subtype"))
    report["screen_passed"] = bool(
        new["pooled"]["macro_f1"] > old["pooled"]["macro_f1"]
        and new["mean_capture_macro_f1"] > old["mean_capture_macro_f1"]
        and new["pooled"]["benign_fpr"] <= old["pooled"]["benign_fpr"]
        and new["vmware_benign"]["fpr"] <= old["vmware_benign"]["fpr"]
        and all(new["pooled"][k] >= old["pooled"][k] for k in ("attack_recall", "coverage"))
    )
    report["promoted"] = False
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("corpus", "artifacts", "vmware-log", "output-dir"):
        parser.add_argument("--" + argument, required=True, type=Path)
    args = parser.parse_args()
    if args.output_dir.resolve().is_relative_to(ROOT):
        parser.error("Keep fitted artifacts outside the repository")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    with threadpool_limits(limits=2):
        result = run(args.corpus, args.artifacts, args.vmware_log, args.output_dir)
    (args.output_dir / "benchmark.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
