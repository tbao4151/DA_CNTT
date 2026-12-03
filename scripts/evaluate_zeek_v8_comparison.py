"""Run the preregistered V8.1 paired flow comparison; output aggregate metrics only."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from verify_frozen_v2_artifact import _eval_binary, _features_from_flows
from blue_team_ai.causal_model_artifact import score_causal_zeek_rows
from blue_team_ai.flow_identity import flow_identity
from blue_team_ai.model_artifact import score_zeek_research_rows
from blue_team_ai.trusted_model import load_pinned_zeek_research_model
from blue_team_ai.zeek import parse_zeek_conn_log
from evaluate_zeek_lab import load_experiment_manifest
from prepare_iot23_zeek_experiment import convert_iot23_labeled_conn_log

PROTOCOL = Path(__file__).resolve().parents[1] / "reports/zeek_v8_comparison_protocol.json"
PROTOCOL_SHA = "9e75dc501a645f06008d22ad436f4ba043f140b69ead92f7de7aa0ba336089d9"


def load_protocol():
    payload = PROTOCOL.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(payload).hexdigest() != PROTOCOL_SHA:
        raise ValueError("Comparison protocol differs from the registered version")
    return json.loads(payload)


def load_models(v1_path, v2_path, protocol):
    models = []
    for name, path in (("v1", v1_path), ("v2", v2_path)):
        spec = protocol["models"][name]
        model = load_pinned_zeek_research_model(
            path, expected_sha256=spec["sha256"], allow_experimental_v2=name == "v2",
        )
        if (model["input_manifest_sha256"] != protocol["training_manifest_sha256"]
                or model["selected_threshold"] != spec["threshold"]):
            raise ValueError("Unexpected model provenance or cutoff")
        models.append(model)
    return models


def compare_flows(flows, labels_by_uid, models, *, journal_records=None):
    """Score the same label-free ordered flows, then join ground truth for metrics."""
    v1, v2 = models
    base, context = _features_from_flows(flows, v2["window_seconds"])
    singleton = [_features_from_flows([flow], v2["window_seconds"])[1][0] for flow in flows]
    p1 = [row["attack_probability"] for row in score_zeek_research_rows(v1, base)]
    p2 = [row["attack_probability"] for row in score_causal_zeek_rows(v2, context)]
    single = [row["attack_probability"] for row in score_causal_zeek_rows(v2, singleton)]
    rule = [float(row["proto"] == "tcp" and row["resp_pkts"] == 0) for row in base]
    confirmed = [min(b, a * 0.15 / 0.40) for a, b in zip(p1, p2, strict=True)]
    policies = {
        "v1": (p1, 0.40), "v2": (p2, 0.15), "rule": (rule, 0.5),
        "higher_threshold": (p2, 0.25), "flow_corroborated_v8_1": (confirmed, 0.15),
        "singleton_window": (single, 0.15),
    }
    if journal_records is not None:
        pins = load_protocol()["models"]
        for flow, rec, a, b in zip(flows, journal_records, p1, p2, strict=True):
            if rec["model_sha256"] == pins["v1"]["sha256"]:
                score, threshold = a, pins["v1"]["threshold"]
            elif rec["model_sha256"] == pins["v2"]["sha256"]:
                score, threshold = b, pins["v2"]["threshold"]
            else:
                raise ValueError("Live model differs from both registered models")
            if (flow["uid"] != rec["uid"] or threshold != rec["threshold"]
                    or abs(score - rec["score"]) > 1e-12 or (score >= threshold) != rec["candidate"]):
                raise ValueError("Offline reconstruction differs from the recorded live prediction")
    if set(labels_by_uid) != {row["uid"] for row in flows}:
        raise ValueError("Capture and annotation UID sets differ")
    labels = [labels_by_uid[row["uid"]] for row in flows]
    results = {}
    for name, (scores, threshold) in policies.items():
        predicted = [p >= threshold for p in scores]
        result = _eval_binary(labels, scores, predicted, threshold)
        if len(set(labels)) < 2:
            result["pr_auc_average_precision"] = None
            result["roc_auc"] = None
        paired = list(zip(labels, (p >= 0.15 for p in p2), predicted, strict=True))
        result["changes_vs_v2"] = {
            "fp_removed": sum(y == 0 and old and not new for y, old, new in paired),
            "fp_added": sum(y == 0 and not old and new for y, old, new in paired),
            "tp_lost": sum(y == 1 and old and not new for y, old, new in paired),
            "tp_gained": sum(y == 1 and not old and new for y, old, new in paired),
        }
        results[name] = result
    return results


def evaluate(corpus, v2_path, exploratory, heldout):
    protocol = load_protocol()
    captures, _ = load_experiment_manifest(
        corpus / "manifest.json", require_label_sha256=True,
        expected_manifest_sha256=protocol["training_manifest_sha256"],
    )
    models = load_models(corpus / "zeek-iot23-research-model.json", v2_path, protocol)
    somfy = (corpus / "captures/iot23-honeypot-somfy-7-1/conn.log").read_bytes()
    if hashlib.sha256(somfy).hexdigest() != "66aa574eee71692871fddbfa94a15088a77dd1c0c3d9755cfb2efb545ad37c65":
        raise ValueError("Somfy reference capture digest mismatch")
    prior = [f for raw in [*(c["log_bytes"] for c in captures), somfy] for f in parse_zeek_conn_log(raw)]
    seen = {flow_identity(f)[1:] for f in prior}
    origins = {f["src_ip"] for f in prior}
    report = {"protocol_version": protocol["version"], "protocol_sha256_lf": PROTOCOL_SHA,
              "unit": "offline_network_flow", "g6_status": "PENDING_STUDENT_EVIDENCE", "captures": {}}
    for role, path in (("exploratory_capture", exploratory), ("heldout_capture", heldout)):
        spec = protocol[role]
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != spec["sha256"]:
            raise ValueError(f"Unexpected {role} digest")
        clean, labels, counts = convert_iot23_labeled_conn_log(raw, max_records=30_000)
        flows = parse_zeek_conn_log(clean, max_records=30_000)
        keys = {flow_identity(f)[1:] for f in flows}
        if seen & keys:
            raise ValueError(f"Cross-capture normalized flow overlap in {role}")
        hosts = {f["src_ip"] for f in flows}
        report["captures"][role] = {
            "id": spec["id"], "source_sha256": spec["sha256"],
            "clean_sha256": hashlib.sha256(clean).hexdigest(), "counts": counts,
            "overlapping_flow_keys": 0, "shared_originator_addresses_with_prior": len(origins & hosts),
            "results": compare_flows(flows, labels, models),
        }
        seen.update(keys)
        origins.update(hosts)
    results = report["captures"]["heldout_capture"]["results"]
    candidate, baseline = results["flow_corroborated_v8_1"], results["v2"]
    report["prespecified_primary_criterion_met"] = candidate["fp"] < baseline["fp"] and candidate["fn"] <= baseline["fn"]
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("corpus", "v2-model", "exploratory", "heldout", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = evaluate(args.corpus, args.v2_model, args.exploratory, args.heldout)
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(report, out, indent=2, allow_nan=False)
        out.write("\n")
