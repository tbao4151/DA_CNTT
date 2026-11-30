"""Optional research scoring for a capture with a separately pinned model and manifest."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from blue_team_ai.causal_model_artifact import (
    CAUSAL_13_FEATURE_COLUMNS,
    CAUSAL_FEATURE_SCHEMA_VERSION,
)
from blue_team_ai.features import LAB_FEATURE_COLUMNS, LAB_FEATURE_SCHEMA_VERSION
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from blue_team_ai.new_log_inference import score_new_zeek_log
from blue_team_ai.new_log_review import MAX_NEW_LOG_REPORT_BYTES
from blue_team_ai.originator_split import screen_originator_ip_disjoint_splits
from blue_team_ai.partition_guard import verify_declared_partition_exclusion
from blue_team_ai.research_alerts import (
    MAX_RESEARCH_ALERT_BUNDLE_BYTES,
    build_verified_research_alert_bundle,
)
from blue_team_ai.trusted_model import load_pinned_zeek_research_model
from evaluate_zeek_lab import load_experiment_manifest
from run_hostonly_benign_traffic import OperatorStopRequested
from score_zeek_new_log import _write_new_report_atomically

MODEL_FAILURE_REASONS = {
    "library_error": "Lỗi nạp thư viện suy luận trên hệ thống; giữ nguyên snapshot.",
    "missing_model": "Thiếu hoặc không đọc được tệp model Zeek hoặc manifest phân hoạch riêng tư.",
    "hash_mismatch": "SHA-256 của model hoặc manifest không khớp bản ghim độc lập.",
    "schema_mismatch": "Schema đặc trưng của model không tương thích với hợp đồng Zeek v1.",
    "invalid_model": "Artifact model JSON không hợp lệ hoặc bị hỏng.",
    "scoring_refused": "Từ chối chấm điểm do vi phạm phân hoạch, trùng UID hoặc lỗi kiểm chứng chứng cứ.",
}


class ResearchFailure(RuntimeError):
    """Sanitized conditional scoring failure preserving the collected snapshot."""

    def __init__(self, status: str, reason: str | None = None):
        if status not in MODEL_FAILURE_REASONS:
            status = "scoring_refused"
        self.status = status
        self.reason = reason or MODEL_FAILURE_REASONS[status]
        super().__init__(self.reason)


def classify_failure(exc: BaseException) -> ResearchFailure:
    """Map low-level verification errors to safe public status codes without private data."""
    if isinstance(exc, ResearchFailure):
        return exc
    if isinstance(exc, ImportError):
        return ResearchFailure("library_error")
    text = str(exc)
    lower = text.lower()
    if (
        isinstance(exc, FileNotFoundError)
        or "cannot read private zeek model" in lower
        or "missing private manifest" in lower
        or "manifest must be a regular file" in lower
        or "input must be a regular file" in lower
        or "manifest symlink" in lower
    ):
        return ResearchFailure("missing_model")
    if (
        "sha-256" in lower
        or "sha256" in lower
        or "digest" in lower
        or "lineage" in lower
        or "different experiment manifest" in lower
        or "lowercase" in lower
        or "manifest changed" in lower
    ):
        return ResearchFailure("hash_mismatch")
    if (
        "schema" in lower
        or "feature" in lower
        or "categorical" in lower
        or "numeric" in lower
        or "columns" in lower
    ):
        return ResearchFailure("schema_mismatch")
    if (
        "zeek research artifact" in lower
        or "zeek model" in lower
        or "duplicate key" in lower
        or "non-standard numeric" in lower
        or "nonfinite" in lower
        or isinstance(exc, json.JSONDecodeError)
    ):
        return ResearchFailure("invalid_model")
    return ResearchFailure("scoring_refused")


def _check_model_schema(
    model_path: Path, expected_sha256: str, *, allow_experimental_v2: bool = False,
) -> None:
    """Detect schema incompatibility after verifying the exact pinned digest."""
    try:
        raw_bytes = model_path.read_bytes()
    except OSError:
        return
    if hashlib.sha256(raw_bytes).hexdigest() != expected_sha256:
        return
    try:
        obj = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except (ValueError, UnicodeError):
        return
    if not isinstance(obj, dict):
        return
    ver = obj.get("feature_schema_version")
    if allow_experimental_v2 and ver == CAUSAL_FEATURE_SCHEMA_VERSION:
        if obj.get("feature_columns") != list(CAUSAL_13_FEATURE_COLUMNS):
            raise ResearchFailure("schema_mismatch")
        return
    if "feature_schema_version" in obj and ver != LAB_FEATURE_SCHEMA_VERSION:
        raise ResearchFailure("schema_mismatch")
    if "feature_columns" in obj and obj["feature_columns"] != list(LAB_FEATURE_COLUMNS):
        raise ResearchFailure("schema_mismatch")


def _private_manifest_pin() -> tuple[Path, str]:
    raw_path = os.environ.get("DA005_ZEEK_MANIFEST", "").strip()
    pin = os.environ.get("DA005_MANIFEST_SHA256", "").strip()
    if not raw_path or not pin:
        raise ResearchFailure("missing_model")
    manifest = Path(raw_path)
    repo_root = Path(__file__).resolve().parents[2]
    if not manifest.is_absolute() or manifest.is_symlink() or not manifest.is_file():
        raise ResearchFailure("missing_model")
    resolved = manifest.resolve(strict=True)
    if resolved.is_relative_to(repo_root):
        raise ResearchFailure("missing_model")
    if len(pin) != 64 or any(ch not in "0123456789abcdef" for ch in pin):
        raise ResearchFailure("hash_mismatch")
    return resolved, pin


def prepare(profile):
    """Validate optional Zeek model + declared partition manifest before network capture."""
    if profile["model_path"] is None:
        return None
    try:
        manifest, pin = _private_manifest_pin()
        model_path = Path(profile["model_path"])
        if not model_path.is_file():
            raise ResearchFailure("missing_model")
        allow_v2 = os.environ.get("DA005_ALLOW_EXPERIMENTAL_V2_MODEL") == "1"
        _check_model_schema(
            model_path, profile["expected_model_sha256"],
            allow_experimental_v2=allow_v2,
        )
        model = load_pinned_zeek_research_model(
            model_path, expected_sha256=profile["expected_model_sha256"],
            allow_experimental_v2=allow_v2,
        )
        if model["input_manifest_sha256"] != pin:
            raise ResearchFailure("hash_mismatch")
        public_corpus = os.environ.get("DA005_MANIFEST_PUBLIC_CORPUS") == "1"
        captures, _ = load_experiment_manifest(
            manifest, lab_cidrs=None if public_corpus else [profile["cidr"]],
            require_label_sha256=True, expected_manifest_sha256=pin,
        )
        if os.environ.get("DA005_REQUIRE_ORIGINATOR_DISJOINT") == "1":
            screen_originator_ip_disjoint_splits(captures)
        dataset = build_labeled_lab_dataset(captures)
        return model, dataset, captures, public_corpus
    except OperatorStopRequested:
        raise
    except Exception as exc:
        raise classify_failure(exc) from exc


def prepare_monitor(profile):
    """Opt in to the registered V11 model only for continuous research sessions."""
    if os.environ.get("DA005_ALLOW_EXPERIMENTAL_V11_MODEL") != "1":
        return prepare(profile)
    if os.environ.get("DA005_MANIFEST_PUBLIC_CORPUS") != "1":
        raise ResearchFailure("invalid_model")
    try:
        from blue_team_ai.v11_inference import REGISTERED_LOCKS, partition_keys, registered_scorer
        manifest, pin = _private_manifest_pin()
        if not profile.get("model_path"):
            raise ResearchFailure("missing_model")
        lock_sha = os.environ.get("DA005_V11_LOCK_SHA256")
        lock_path = REGISTERED_LOCKS.get(lock_sha) if lock_sha else None
        if lock_sha and lock_path is None:
            raise ResearchFailure("hash_mismatch")
        scorer = registered_scorer(
            Path(profile["model_path"]),
            profile["expected_model_sha256"],
            lock_path=lock_path,
            lock_sha256=lock_sha,
            arch=os.environ.get("DA005_V11_ARCH") or None,
        )
        keys = partition_keys(manifest, pin, scorer, os.environ.get("DA005_REQUIRE_ORIGINATOR_DISJOINT") == "1")
        return scorer.metadata, scorer, keys, True
    except Exception as exc:
        raise classify_failure(exc) from exc


def score(prepared, profile, raw, digest, uids, directory, stopped=None):
    """Score verified snapshot bytes with a pinned Zeek model and publish research artifacts."""
    try:
        if stopped is not None and stopped():
            raise OperatorStopRequested("Operator requested a cooperative stop")
        model, dataset, captures = prepared[:3]
        if model.get("feature_schema_version") != LAB_FEATURE_SCHEMA_VERSION:
            raise ResearchFailure("schema_mismatch")
        public_corpus = (
            bool(prepared[3])
            if len(prepared) > 3
            else (os.environ.get("DA005_MANIFEST_PUBLIC_CORPUS") == "1")
        )
        manifest_sha = model["input_manifest_sha256"]
        started_ns = time.perf_counter_ns()
        verify_declared_partition_exclusion(
            model, dataset, manifest_sha256=manifest_sha,
            new_capture_sha256=digest, declared_captures=captures, new_source_data=raw,
        )
        report = score_new_zeek_log(
            raw, model, expected_log_sha256=digest,
            lab_cidrs=[profile["cidr"]], model_sha256=profile["expected_model_sha256"],
        )
        predictions_by_uid = {row["uid"]: row for row in report["predictions"]}
        if not uids.issubset(predictions_by_uid):
            raise ValueError("Missing linked UID in scored report")
        report_payload = (json.dumps(report, allow_nan=False) + "\n").encode("utf-8")
        if len(report_payload) > MAX_NEW_LOG_REPORT_BYTES:
            raise ValueError("Research report too large for manual review")

        bundle = build_verified_research_alert_bundle(
            raw, model, report_payload,
            expected_log_sha256=digest, model_sha256=profile["expected_model_sha256"],
            lab_cidrs=[profile["cidr"]], manifest_sha256=manifest_sha,
            declared_dataset=dataset, declared_captures=captures,
        )
        finished_ns = time.perf_counter_ns()
        bundle_payload = (json.dumps(bundle, allow_nan=False) + "\n").encode("utf-8")
        if len(bundle_payload) > MAX_RESEARCH_ALERT_BUNDLE_BYTES:
            raise ValueError("Research alert bundle too large for manual review")

        ref_by_uid = {
            row["uid"]: row["research_alert_ref"]
            for row in bundle["research_alerts"]
        }
        seen_uids: set[str] = set()
        candidates = []
        for index, row in enumerate(report["predictions"]):
            uid = row["uid"]
            if uid in uids and row["research_candidate"] is True and uid not in seen_uids:
                seen_uids.add(uid)
                candidates.append({
                    "index": index,
                    "uid": uid,
                    "probability": row["attack_probability"],
                    "alert_ref": ref_by_uid.get(uid),
                })
        candidates.sort(key=lambda item: (-item["probability"], item["index"]))

        if stopped is not None and stopped():
            raise OperatorStopRequested("Operator requested a cooperative stop")
        _write_new_report_atomically(directory / "predictions.json", report_payload.decode("utf-8"))
        _write_new_report_atomically(directory / "research-alerts.json", bundle_payload.decode("utf-8"))
        return {
            "model_sha256": profile["expected_model_sha256"],
            "manifest_sha256": manifest_sha,
            "report_sha256": hashlib.sha256(report_payload).hexdigest(),
            "bundle_sha256": hashlib.sha256(bundle_payload).hexdigest(),
            "threshold": model["selected_threshold"],
            "scored": len(uids),
            "snapshot_scored": report["flow_count"],
            "inference_ms": round((finished_ns - started_ns) / 1_000_000, 3),
            "model_origin": (
                "public_corpus_research_domain_shift"
                if public_corpus else "pinned_lab_manifest"
            ),
            "candidates": candidates,
        }
    except OperatorStopRequested:
        raise
    except Exception as exc:
        raise classify_failure(exc) from exc
