"""Reproduce the pre-specified, capture-level IoT-23 transfer comparison."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier

from prepare_iot23_zeek_experiment import convert_iot23_labeled_conn_log
from evaluate_zeek_lab import load_experiment_manifest
from blue_team_ai.cross_split_overlap import screen_uid_independent_cross_split_overlap
from blue_team_ai.features import LAB_FEATURE_COLUMNS, extract_zeek_feature_rows
from blue_team_ai.flow_identity import flow_identity
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from blue_team_ai.model_artifact import score_zeek_research_rows
from blue_team_ai.offline_baseline import THRESHOLDS, _frame, _scores, make_zeek_research_pipeline
from blue_team_ai.ranking_metrics import summarize_binary_ranking
from blue_team_ai.trusted_model import load_pinned_zeek_research_model
from blue_team_ai.uncertainty import summarize_detection_uncertainty
from blue_team_ai.zeek import parse_zeek_conn_log

MANIFEST = "940d97442723c0d9da1a3eb937ebf405d93bae0ebd9ff080922265637d07c087"
MODEL = "6b301da05c7c25a5b56df31018731b860788da8a184f7980afc4890849996fd3"
EXTERNAL = "4877ca8f0f01902fbd18d28b7d06cb3d0be082355b7f2c8862c9deef1782eb8a"
EXTERNAL_ROWS = 10_403


def metrics(labels, scores, threshold):
    counts = _scores(labels, np.asarray(scores), threshold)
    return {**counts, "threshold": threshold,
            "ranking": summarize_binary_ranking(list(map(float, scores)), labels),
            "uncertainty": summarize_detection_uncertainty(counts)}


def evaluate(corpus: Path, external: Path):
    captures, _ = load_experiment_manifest(
        corpus / "manifest.json", require_label_sha256=True, expected_manifest_sha256=MANIFEST,
    )
    screen_uid_independent_cross_split_overlap(captures)
    data = build_labeled_lab_dataset(captures)
    logistic = load_pinned_zeek_research_model(
        corpus / "zeek-iot23-research-model.json", expected_sha256=MODEL,
    )
    if logistic["input_manifest_sha256"] != MANIFEST:
        raise ValueError("Model lineage mismatch")
    forest = make_zeek_research_pipeline().set_params(classifier=RandomForestClassifier(
        n_estimators=200, min_samples_leaf=5, class_weight="balanced", random_state=42, n_jobs=1,
    ))
    forest.fit(_frame(data.features["train"]), data.labels["train"])
    validation = forest.predict_proba(_frame(data.features["validation"]))[:, 1]
    grid = {t: _scores(data.labels["validation"], validation, t) for t in THRESHOLDS}
    threshold = max(grid, key=lambda t: (grid[t]["f1"], -grid[t]["fp"], t))

    with external.open("rb") as stream:
        raw = stream.read(1_431_001)
    if hashlib.sha256(raw).hexdigest() != EXTERNAL:
        raise ValueError("Expected complete pinned 8-1 labeled connection log")
    clean, by_uid, counts = convert_iot23_labeled_conn_log(raw, max_records=EXTERNAL_ROWS)
    flows = parse_zeek_conn_log(clean, max_records=EXTERNAL_ROWS)
    if len(flows) != EXTERNAL_ROWS:
        raise ValueError("Incomplete transfer cohort")
    prior = [flow for capture in captures for flow in parse_zeek_conn_log(capture["log_bytes"])]
    old_keys = {flow_identity(f)[1:] for f in prior}
    if any(flow_identity(f)[1:] in old_keys for f in flows):
        raise ValueError("External timestamp/five-tuple overlap")
    rows = extract_zeek_feature_rows(flows)
    results = {}
    for split, features, labels in (
        ("validation", data.features["validation"], data.labels["validation"]),
        ("external_8_1", rows, [by_uid[f["uid"]] for f in flows]),
    ):
        results[split] = {
            "tcp_zero_reply": metrics(labels, [
                float(r["proto"] == "tcp" and r["resp_pkts"] == 0) for r in features
            ], 0.5),
            "logistic": metrics(labels, [
                p["attack_probability"] for p in score_zeek_research_rows(logistic, features)
            ], logistic["selected_threshold"]),
            "forest": metrics(labels, forest.predict_proba(_frame(features))[:, 1], threshold),
        }
    return {
        "mode": "offline_external_capture_transfer", "sklearn": sklearn.__version__,
        "model_sha256": MODEL, "manifest_sha256": MANIFEST, "raw_sha256": EXTERNAL,
        "clean_sha256": hashlib.sha256(clean).hexdigest(), "raw_rows": len(by_uid),
        "clean_rows": len(rows), "counts": counts, "overlapping_flow_keys": 0,
        "shared_originator_addresses": len({f["src_ip"] for f in prior} & {f["src_ip"] for f in flows}),
        "external_missing_features": {k: sum(r[k] is None for r in rows) for k in LAB_FEATURE_COLUMNS},
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True, type=Path)
    parser.add_argument("--external", required=True, type=Path)
    args = parser.parse_args()
    json.dump(evaluate(args.corpus, args.external), sys.stdout, indent=2, allow_nan=False)
    print()
