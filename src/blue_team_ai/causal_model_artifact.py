"""Experimental JSON-only Zeek v2 artifact for 13-feature causal-window LR.

Non-executable parameters exported purely from TRAIN + VALIDATION without ever
reading TEST labels. Remains experimental (opt-in only) until G6 lab attack
evidence confirms target operational calibration; v1 stays the default fallback.
"""
from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence

import numpy as np
import pandas as pd

from .features import LAB_FEATURE_COLUMNS, ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_feature_rows
from .flow_identity import flow_identity
from .labeled_dataset import LabeledLabDataset
from .model_artifact import _digest, _finite
from .offline_baseline import CATEGORICAL, _scores, _validate_dataset
from .temporal_window import (
    TEMPORAL_WINDOW_FEATURE_COLUMNS,
    TEMPORAL_WINDOW_SCHEMA_VERSION,
    extract_causal_window_features,
)
from .zeek import parse_zeek_conn_log

CAUSAL_ARTIFACT_VERSION = 2
CAUSAL_FEATURE_SCHEMA_VERSION = TEMPORAL_WINDOW_SCHEMA_VERSION
PORTLESS_BASE_COLUMNS = tuple(col for col in LAB_FEATURE_COLUMNS if col not in ("src_port", "dst_port"))
CAUSAL_13_FEATURE_COLUMNS = PORTLESS_BASE_COLUMNS + TEMPORAL_WINDOW_FEATURE_COLUMNS
CAUSAL_NUMERIC = tuple(col for col in CAUSAL_13_FEATURE_COLUMNS if col not in CATEGORICAL)
EXPERIMENTAL_THRESHOLDS = (0.15, 0.25, 0.40, 0.50, 0.60, 0.75)

_V2_KEYS = frozenset({
    "artifact_version", "mode", "model_maturity", "feature_schema_version",
    "feature_columns", "window_seconds", "input_manifest_sha256",
    "train_source_sha256", "validation_source_sha256", "model_type",
    "selected_threshold", "intercept", "categorical_adjustments",
    "numeric_parameters", "label_authenticity", "test_scored",
    "live_capture", "automated_alerts", "executable_serialization",
})
_V2_OPTIONAL_KEYS = frozenset({"target_calibration_source_sha256"})
_NUMERIC_KEYS = frozenset({"median", "mean", "scale", "weight"})


def _causal_frame(rows: Sequence[Mapping[str, object]]) -> pd.DataFrame:
    frame = pd.DataFrame([{col: row[col] for col in CAUSAL_13_FEATURE_COLUMNS} for row in rows])
    for cat in CATEGORICAL:
        frame[cat] = frame[cat].map(lambda v: ZEEK_MISSING_CATEGORY_TOKEN if v is None else v)
    for col in CAUSAL_NUMERIC:
        frame[col] = pd.to_numeric(frame[col], errors="raise")
    return frame.loc[:, list(CAUSAL_13_FEATURE_COLUMNS)]


def _encoded(encoder: object, proto: str, service: str) -> np.ndarray:
    row = pd.DataFrame([{"proto": proto, "service": service}])
    result = encoder.transform(row.loc[:, list(CATEGORICAL)])
    return np.asarray(result.toarray() if hasattr(result, "toarray") else result)[0]


def validate_causal_13_row(row: Mapping[str, object]) -> None:
    if not isinstance(row, Mapping) or set(row) != set(CAUSAL_13_FEATURE_COLUMNS):
        raise ValueError("Unexpected causal Zeek v2 feature columns")
    proto = row["proto"]
    if not isinstance(proto, str) or not 0 < len(proto) <= 32 or proto == ZEEK_MISSING_CATEGORY_TOKEN:
        raise ValueError("Invalid categorical Zeek proto")
    service = row["service"]
    if service is not None and (not isinstance(service, str) or len(service) > 256 or service == ZEEK_MISSING_CATEGORY_TOKEN):
        raise ValueError("Invalid categorical Zeek service")
    for field in CAUSAL_NUMERIC:
        value = row[field]
        if value is not None and (isinstance(value, bool) or not _finite(value) or value < 0 or value > 1e12):
            raise ValueError(f"Invalid numeric causal Zeek feature {field}")


def build_causal_zeek_artifact(
    dataset: LabeledLabDataset,
    captures: Sequence[Mapping[str, object]],
    *,
    input_manifest_sha256: str,
    window_seconds: float = 60.0,
    c_value: float = 0.2,
    target_benign_logs: Sequence[bytes] | None = None,
    max_target_cal_fpr: float = 0.05,
) -> dict[str, object]:
    """Fit 13-feature causal-window LR on TRAIN (+ optional target benign calibration)."""
    from sklearn.compose import ColumnTransformer
    from sklearn.impute import SimpleImputer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import OneHotEncoder, StandardScaler

    if not _digest(input_manifest_sha256):
        raise ValueError("Invalid private experiment manifest digest")
    _validate_dataset(dataset)
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if not 0.0 <= max_target_cal_fpr <= 1.0:
        raise ValueError("max_target_cal_fpr must be in [0, 1]")

    by_split_rows: dict[str, list[dict[str, object]]] = {"train": [], "validation": []}
    by_split_labels: dict[str, list[int]] = {"train": [], "validation": []}
    expected_sources = {
        split: {row["source_sha256"] for row in dataset.provenance[split]}
        for split in ("train", "validation")
    }
    for cap in captures:
        split = cap.get("split")
        if split not in ("train", "validation"):
            continue
        flows = parse_zeek_conn_log(cap["log_bytes"])
        if flows[0]["source_sha256"] not in expected_sources[split]:
            raise ValueError("Capture provenance does not match LabeledLabDataset")
        base_rows = extract_zeek_feature_rows(flows)
        win_rows = extract_causal_window_features(flows, window_seconds=window_seconds)
        labels = cap["labels_by_uid"]
        for flow, b, w in zip(flows, base_rows, win_rows, strict=True):
            combined = {k: v for k, v in {**b, **w}.items() if k in CAUSAL_13_FEATURE_COLUMNS}
            by_split_rows[split].append(combined)
            by_split_labels[split].append(int(labels[flow["uid"]]))

    target_rows: list[dict[str, object]] = []
    target_shas: set[str] = set()
    if target_benign_logs:
        seen_identities: set[tuple[object, ...]] = set()
        for raw_log in target_benign_logs:
            log_sha = hashlib.sha256(raw_log).hexdigest()
            if log_sha in expected_sources["train"] or log_sha in expected_sources["validation"]:
                raise ValueError("Target benign calibration log overlaps train/validation split")
            target_shas.add(log_sha)
            t_flows = parse_zeek_conn_log(raw_log)
            t_base = extract_zeek_feature_rows(t_flows)
            t_win = extract_causal_window_features(t_flows, window_seconds=window_seconds)
            for flow, b, w in zip(t_flows, t_base, t_win, strict=True):
                ident = flow_identity(flow)[1:]
                if ident in seen_identities:
                    continue
                seen_identities.add(ident)
                target_rows.append({k: v for k, v in {**b, **w}.items() if k in CAUSAL_13_FEATURE_COLUMNS})

    train_rows = list(by_split_rows["train"]) + target_rows
    train_labels = list(by_split_labels["train"]) + ([0] * len(target_rows))
    if target_rows:
        orig_n = len(by_split_rows["train"])
        target_w = max(1.0, (0.25 * orig_n) / len(target_rows))
        sample_weights: list[float] | None = ([1.0] * orig_n) + ([target_w] * len(target_rows))
    else:
        sample_weights = None

    pre = ColumnTransformer(
        transformers=[
            ("categorical", OneHotEncoder(handle_unknown="ignore", max_categories=32), list(CATEGORICAL)),
            ("numeric", Pipeline([("imputer", SimpleImputer(strategy="median")), ("scale", StandardScaler())]), list(CAUSAL_NUMERIC)),
        ],
        sparse_threshold=1.0,
    )
    pipe = Pipeline([
        ("preprocessing", pre),
        ("classifier", LogisticRegression(C=c_value, class_weight="balanced", max_iter=1000, random_state=42)),
    ])
    fit_kwargs = {"classifier__sample_weight": sample_weights} if sample_weights is not None else {}
    pipe.fit(_causal_frame(train_rows), train_labels, **fit_kwargs)
    clf = pipe.named_steps["classifier"]
    if list(clf.classes_) != [0, 1] or clf.coef_.shape[0] != 1:
        raise ValueError("Expected binary causal Zeek classifier")

    val_probs = pipe.predict_proba(_causal_frame(by_split_rows["validation"]))[:, 1]
    candidates = {t: _scores(by_split_labels["validation"], val_probs, t) for t in EXPERIMENTAL_THRESHOLDS}
    if target_rows:
        cal_probs = pipe.predict_proba(_causal_frame(target_rows))[:, 1]
        cal_fpr = {t: float(np.mean(cal_probs >= t)) for t in EXPERIMENTAL_THRESHOLDS}
        feasible = [t for t in EXPERIMENTAL_THRESHOLDS if cal_fpr[t] <= max_target_cal_fpr]
        if not feasible:
            min_fpr = min(cal_fpr.values())
            feasible = [t for t in EXPERIMENTAL_THRESHOLDS if cal_fpr[t] == min_fpr]
        selected = max(feasible, key=lambda t: (candidates[t]["f1"], -cal_fpr[t], -candidates[t]["fp"], t))
    else:
        selected = max(EXPERIMENTAL_THRESHOLDS, key=lambda t: (candidates[t]["f1"], -candidates[t]["fp"], t))

    pre_fitted = pipe.named_steps["preprocessing"]
    encoder = pre_fitted.named_transformers_["categorical"]
    num_pipe = pre_fitted.named_transformers_["numeric"]
    imputer = num_pipe.named_steps["imputer"]
    scaler = num_pipe.named_steps["scale"]
    cat_width = len(encoder.get_feature_names_out())
    weights = np.asarray(clf.coef_[0], dtype=float)

    sentinel = "__DA005_UNSEEN_CATEGORY__"
    while any(sentinel in cats for cats in encoder.categories_):
        sentinel += "_"
    baseline = _encoded(encoder, sentinel, sentinel)
    cat_weights = weights[:cat_width]
    adjustments: dict[str, dict[str, float]] = {}
    for index, field in enumerate(CATEGORICAL):
        deltas: dict[str, float] = {}
        for value in encoder.categories_[index]:
            encoded = _encoded(encoder, value if index == 0 else sentinel, value if index == 1 else sentinel)
            deltas[str(value)] = float(np.dot(encoded - baseline, cat_weights))
        adjustments[field] = deltas

    numeric_parameters = {
        field: {
            "median": float(imputer.statistics_[idx]),
            "mean": float(scaler.mean_[idx]),
            "scale": float(scaler.scale_[idx]),
            "weight": float(weights[cat_width + idx]),
        }
        for idx, field in enumerate(CAUSAL_NUMERIC)
    }

    artifact = {
        "artifact_version": CAUSAL_ARTIFACT_VERSION,
        "mode": "experimental_zeek_causal_window_v2",
        "model_maturity": "experimental_causal_window_v2",
        "feature_schema_version": CAUSAL_FEATURE_SCHEMA_VERSION,
        "feature_columns": list(CAUSAL_13_FEATURE_COLUMNS),
        "window_seconds": float(window_seconds),
        "input_manifest_sha256": input_manifest_sha256,
        "train_source_sha256": sorted(expected_sources["train"]),
        "validation_source_sha256": sorted(expected_sources["validation"]),
        "model_type": f"LogisticRegression(C={c_value},class_weight=balanced,random_state=42)",
        "selected_threshold": float(selected),
        "intercept": float(clf.intercept_[0] + np.dot(baseline, cat_weights)),
        "categorical_adjustments": adjustments,
        "numeric_parameters": numeric_parameters,
        "label_authenticity": "operator_supplied_not_verified",
        "test_scored": False,
        "live_capture": False,
        "automated_alerts": False,
        "executable_serialization": False,
        **({"target_calibration_source_sha256": sorted(target_shas)} if target_shas else {}),
    }
    validate_causal_zeek_artifact(artifact)
    return artifact


def validate_causal_zeek_artifact(artifact: object) -> None:
    if (
        not isinstance(artifact, Mapping)
        or not _V2_KEYS.issubset(artifact)
        or not set(artifact).issubset(_V2_KEYS | _V2_OPTIONAL_KEYS)
    ):
        raise ValueError("Unexpected causal Zeek v2 artifact fields")
    if (
        type(artifact["artifact_version"]) is not int
        or artifact["artifact_version"] != CAUSAL_ARTIFACT_VERSION
        or artifact["mode"] != "experimental_zeek_causal_window_v2"
        or artifact["model_maturity"] != "experimental_causal_window_v2"
        or type(artifact["feature_schema_version"]) is not int
        or artifact["feature_schema_version"] != CAUSAL_FEATURE_SCHEMA_VERSION
        or artifact["feature_columns"] != list(CAUSAL_13_FEATURE_COLUMNS)
        or not _finite(artifact["window_seconds"])
        or float(artifact["window_seconds"]) <= 0
        or not _digest(artifact["input_manifest_sha256"])
        or not isinstance(artifact["model_type"], str)
        or not artifact["model_type"].startswith("LogisticRegression(")
        or artifact["label_authenticity"] != "operator_supplied_not_verified"
        or artifact["test_scored"] is not False
        or artifact["live_capture"] is not False
        or artifact["automated_alerts"] is not False
        or artifact["executable_serialization"] is not False
        or not _finite(artifact["selected_threshold"])
        or not 0 < float(artifact["selected_threshold"]) < 1
        or not _finite(artifact["intercept"])
    ):
        raise ValueError("Unsupported or unsafe causal Zeek v2 artifact")
    for key in ("train_source_sha256", "validation_source_sha256"):
        sources = artifact[key]
        if (
            not isinstance(sources, list) or not 1 <= len(sources) <= 30
            or any(not _digest(s) for s in sources)
            or sources != sorted(set(sources))
        ):
            raise ValueError("Invalid causal Zeek v2 source provenance")
    if set(artifact["train_source_sha256"]) & set(artifact["validation_source_sha256"]):
        raise ValueError("Train/validation sources overlap")
    if "target_calibration_source_sha256" in artifact:
        cal_sources = artifact["target_calibration_source_sha256"]
        if (
            not isinstance(cal_sources, list) or not 1 <= len(cal_sources) <= 30
            or any(not _digest(s) for s in cal_sources)
            or cal_sources != sorted(set(cal_sources))
        ):
            raise ValueError("Invalid target calibration source provenance")
        if set(cal_sources) & (set(artifact["train_source_sha256"]) | set(artifact["validation_source_sha256"])):
            raise ValueError("Target calibration sources overlap train/validation")
    categorical = artifact["categorical_adjustments"]
    numeric = artifact["numeric_parameters"]
    if not isinstance(categorical, Mapping) or set(categorical) != set(CATEGORICAL):
        raise ValueError("Invalid categorical causal Zeek parameters")
    for field in CATEGORICAL:
        entries = categorical[field]
        if (
            not isinstance(entries, Mapping) or len(entries) > 1024
            or any(not isinstance(k, str) or len(k) > 256 or not _finite(v) for k, v in entries.items())
        ):
            raise ValueError("Invalid causal Zeek category weights")
    if not isinstance(numeric, Mapping) or set(numeric) != set(CAUSAL_NUMERIC):
        raise ValueError("Invalid numeric causal Zeek parameters")
    for field in CAUSAL_NUMERIC:
        params = numeric[field]
        if (
            not isinstance(params, Mapping) or set(params) != _NUMERIC_KEYS
            or any(not _finite(v) for v in params.values())
            or params["median"] < 0 or params["scale"] <= 0
        ):
            raise ValueError("Invalid fitted causal Zeek numeric parameters")


def score_causal_zeek_rows(
    artifact: Mapping[str, object], rows: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    validate_causal_zeek_artifact(artifact)
    if (
        not isinstance(rows, Sequence) or isinstance(rows, (str, bytes, bytearray))
        or not 1 <= len(rows) <= 30_000
    ):
        raise ValueError("Expected bounded causal Zeek v2 feature rows")
    results: list[dict[str, object]] = []
    for row in rows:
        validate_causal_13_row(row)
        logit = float(artifact["intercept"])
        for field in CATEGORICAL:
            value = row[field]
            normalized = ZEEK_MISSING_CATEGORY_TOKEN if value is None else value
            logit += float(artifact["categorical_adjustments"][field].get(normalized, 0.0))
        for field in CAUSAL_NUMERIC:
            value = row[field]
            params = artifact["numeric_parameters"][field]
            measurement = float(params["median"]) if value is None else float(value)
            logit += ((measurement - float(params["mean"])) / float(params["scale"])) * float(params["weight"])
        if not math.isfinite(logit):
            raise ValueError("Non-finite causal Zeek research score")
        prob = (
            1.0 / (1.0 + math.exp(-logit)) if logit >= 0
            else math.exp(logit) / (1.0 + math.exp(logit))
        )
        results.append({
            "attack_probability": prob,
            "predicted_attack": prob >= float(artifact["selected_threshold"]),
        })
    return results
