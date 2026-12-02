"""Pinned V11 research scorer shared by the benchmark and the continuous monitor."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn

from .behavioral_features import (
    BEHAVIORAL_PORTLESS_COLUMNS,
    FLOW_BEHAVIORAL_V4_COLUMNS,
    augment_v1_feature_row,
)
from .features import LAB_FEATURE_COLUMNS, ZEEK_MISSING_CATEGORY_TOKEN, validate_zeek_model_features
from .flow_identity import flow_identity
from .zeek import parse_zeek_conn_log

RESEARCH_LOCK = Path(__file__).resolve().parents[2] / "reports/v11_selection_lock.json"
LOCK_SHA256 = "4fb48997e498b8e04a7d5abef7df65e53f1d81290c52dad9e97d432c12f3a215"
V11_7_LOCK = Path(__file__).resolve().parents[2] / "reports/v11_7_selection_lock.json"
V11_7_LOCK_SHA256 = "16dd9c3ba27cbda47d4e5f29b66cd110e3a15a6b767d1317c7ffab920391b462"
REGISTERED_LOCKS = {
    LOCK_SHA256: RESEARCH_LOCK,
    V11_7_LOCK_SHA256: V11_7_LOCK,
}
SUPPORTED_V11_FEATURE_SETS = {
    tuple(LAB_FEATURE_COLUMNS),
    tuple(FLOW_BEHAVIORAL_V4_COLUMNS),
    tuple(BEHAVIORAL_PORTLESS_COLUMNS),
}


def checked(path, digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Expected regular input file")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Input SHA-256 mismatch for {path.name}")
    return data


def tempered(p, temperature):
    if temperature == 1:
        return p
    z = np.maximum(p, 1e-15) ** (1 / temperature)
    return z / z.sum(axis=1, keepdims=True)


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


@dataclass
class V11Scorer:
    models: list
    policy: dict
    classes: list
    metadata: dict

    def score(self, features):
        validate_zeek_model_features(features)
        row = augment_v1_feature_row(features)
        if row["service"] is None:
            row["service"] = ZEEK_MISSING_CATEGORY_TOKEN
        a, c = predict(self.models, pd.DataFrame([row]), self.policy)
        label = int(decide(a, c, self.policy["threshold"], self.policy["reject"])[0])
        candidate = bool(a[0] >= self.policy["threshold"])
        unknown = label == len(self.classes)
        return {"attack_probability": float(a[0]), "predicted_attack": candidate,
                "classification": {"predicted_binary_class": "Suspicious" if candidate else "Normal",
                    "predicted_category": "Unknown/Unclassified" if unknown else self.classes[label],
                    "conditional_category_score": float(c[0].max()) if candidate else None,
                    "unknown": unknown}}


def registered_scorer(model_path, model_pin, *, lock_path=None, lock_sha256=None, arch=None):
    chosen_lock = Path(lock_path) if lock_path else RESEARCH_LOCK
    chosen_sha = lock_sha256 or LOCK_SHA256
    if chosen_sha not in REGISTERED_LOCKS:
        raise ValueError("Unregistered V11 selection lock SHA-256")
    lock = json.loads(checked(chosen_lock, chosen_sha))
    chosen_arch = arch or lock["selected_multiclass"]
    if chosen_arch not in ("direct", "two_stage"):
        raise ValueError("Unsupported V11 multiclass architecture")
    policy = lock["representatives"][chosen_arch]
    if model_path.is_symlink() or not model_path.is_file():
        raise FileNotFoundError("Cannot read private Zeek model")
    if model_pin != policy["artifact_sha256"] or model_path.name != chosen_arch + ".skops":
        raise ValueError("V11 model path or SHA-256 differs from validation lock")
    if sklearn.__version__ != lock["sklearn"] or tuple(policy["features"]) not in SUPPORTED_V11_FEATURE_SETS:
        raise ValueError("Unsupported V11 sklearn or feature schema")
    models = load_representative(model_path.parent, chosen_arch, policy)
    classes = lock["classes"]
    expected_len = 1 if chosen_arch == "direct" else 2
    if len(models) != expected_len:
        raise ValueError("Unsupported multiclass estimator count")
    if chosen_arch == "direct":
        if list(models[0].classes_) != list(range(len(classes))) or list(models[0].feature_names_in_) != policy["features"]:
            raise ValueError("Unsupported multiclass schema or class order")
    else:
        if (
            list(models[0].classes_) != [0, 1]
            or list(models[1].classes_) != list(range(len(classes) - 1))
            or list(models[0].feature_names_in_) != policy["features"]
            or list(models[1].feature_names_in_) != policy["features"]
        ):
            raise ValueError("Unsupported two_stage schema or class order")
    metadata = {"model_version": lock["version"], "input_manifest_sha256": lock["corpus_manifest_sha256"],
                "selected_threshold": policy["threshold"], "feature_schema_version": 1,
                "model_maturity": lock["maturity"], "taxonomy_version": lock["taxonomy_version"],
                "selection_sha256": chosen_sha, "artifact_sha256": model_pin,
                "architecture": chosen_arch, "feature_count": len(policy["features"])}
    return V11Scorer(models, policy, classes, metadata)


def partition_keys(manifest_path, pin, scorer, require_disjoint_origins):
    if scorer.metadata["input_manifest_sha256"] != pin:
        raise ValueError("V11 training manifest SHA-256 mismatch")
    manifest = json.loads(checked(manifest_path, pin))
    if require_disjoint_origins and any(manifest["shared_originator_addresses"].values()):
        raise ValueError("Declared originator-disjoint policy excludes this corpus")
    keys = set()
    for cid, spec in manifest["captures"].items():
        path = manifest_path.parent / cid / "conn.log"
        if not path.resolve().is_relative_to(manifest_path.parent.resolve()):
            raise ValueError("Unexpected V11 partition path")
        data = checked(path, spec["clean_log_sha256"])
        flows = parse_zeek_conn_log(data, max_records=spec["rows_clean"])
        if len(flows) != spec["rows_clean"]:
            raise ValueError("V11 partition count mismatch")
        keys.update(flow_identity(flow)[1:] for flow in flows)
    if len(keys) != manifest["rows_clean"]:
        raise ValueError("V11 partition identities differ from manifest")
    return keys
