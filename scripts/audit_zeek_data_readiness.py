"""Read-only private Zeek data readiness audit without exposing raw telemetry.

Inspects bounded offline Zeek conn.log files and annotation-v1 labels outside
Git, deduplicates identical SHA-256 captures, inspects public-corpus/raw file
compatibility in-repo if requested, and emits an anonymized readiness summary.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from blue_team_ai.zeek import MAX_LOG_BYTES, parse_zeek_conn_log

MAX_LABEL_BYTES = 2 * 1024 * 1024
MAX_FILES = 256


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> None:
    raise ValueError("Invalid JSON numeric constant")


def _read_bounded_regular(path: Path, limit: int) -> bytes:
    if path.is_symlink():
        raise ValueError("Symlink input refused")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Regular file required")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Input exceeds bounded limit")
    return data


def _categorize_relative_location(rel: Path) -> str:
    parts = rel.parts
    if not parts:
        return "private_log"
    head = parts[0].lower()
    if head == "zeek-experiment":
        sub = parts[1].lower() if len(parts) > 2 else ""
        if "review" in sub:
            return "zeek_experiment_reviewed"
        if "staging" in sub:
            return "zeek_experiment_staging"
        return "zeek_experiment_other"
    if head == "captures":
        return "vmware_capture_archive"
    if "session" in [p.lower() for p in parts]:
        return "vmware_session_snapshot"
    return "private_zeek_log"


def _inspect_sibling_labels(
    log_path: Path, *, source_sha256: str, expected_uids: set[str],
) -> dict[str, object]:
    label_path = log_path.parent / "labels.json"
    if not label_path.exists():
        return {
            "annotation_status": "none",
            "class_0_count": 0,
            "class_1_count": 0,
            "null_label_count": 0,
            "rejection_reasons": ["missing_sibling_labels_json"],
        }
    try:
        raw = _read_bounded_regular(label_path, MAX_LABEL_BYTES)
        obj = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_invalid_constant,
        )
    except (OSError, ValueError, UnicodeError) as exc:
        return {
            "annotation_status": "invalid",
            "class_0_count": 0,
            "class_1_count": 0,
            "null_label_count": 0,
            "rejection_reasons": [f"invalid_labels_json:{type(exc).__name__}"],
        }
    if not isinstance(obj, dict) or set(obj) != {"source_sha256", "labels_by_uid"}:
        return {
            "annotation_status": "invalid",
            "class_0_count": 0,
            "class_1_count": 0,
            "null_label_count": 0,
            "rejection_reasons": ["unexpected_annotation_v1_schema"],
        }
    if obj["source_sha256"] != source_sha256:
        return {
            "annotation_status": "invalid",
            "class_0_count": 0,
            "class_1_count": 0,
            "null_label_count": 0,
            "rejection_reasons": ["annotation_source_sha256_mismatch"],
        }
    labels_by_uid = obj["labels_by_uid"]
    if not isinstance(labels_by_uid, dict) or set(labels_by_uid) != expected_uids:
        return {
            "annotation_status": "invalid",
            "class_0_count": 0,
            "class_1_count": 0,
            "null_label_count": 0,
            "rejection_reasons": ["annotation_uid_set_mismatch"],
        }
    c0 = 0
    c1 = 0
    cnull = 0
    for val in labels_by_uid.values():
        if val is None:
            cnull += 1
        elif type(val) is int and val == 0:
            c0 += 1
        elif type(val) is int and val == 1:
            c1 += 1
        else:
            return {
                "annotation_status": "invalid",
                "class_0_count": 0,
                "class_1_count": 0,
                "null_label_count": 0,
                "rejection_reasons": ["non_binary_label_value"],
            }
    if cnull == len(expected_uids) and cnull > 0:
        return {
            "annotation_status": "template_all_null",
            "class_0_count": 0,
            "class_1_count": 0,
            "null_label_count": cnull,
            "rejection_reasons": ["unpopulated_null_annotation_template"],
        }
    if cnull > 0:
        return {
            "annotation_status": "partial_nulls",
            "class_0_count": c0,
            "class_1_count": c1,
            "null_label_count": cnull,
            "rejection_reasons": ["incomplete_annotation_nulls_remaining"],
        }
    has_adjudication = any(
        (log_path.parent / name).is_file()
        for name in ("adjudication.json", "adjudication_report.json")
    )
    reasons = []
    if not has_adjudication:
        reasons.append("no_two_annotator_adjudication_chain")
    return {
        "annotation_status": "complete_adjudicated" if has_adjudication else "complete_single_file_unadjudicated",
        "class_0_count": c0,
        "class_1_count": c1,
        "null_label_count": 0,
        "rejection_reasons": reasons,
    }


def _inspect_repo_raw_datasets(repo_root: Path) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    ctu_binetflow = repo_root / "data" / "raw" / "ctu13_scenario_07" / "capture20110816-2.binetflow"
    if ctu_binetflow.is_file():
        with ctu_binetflow.open("rb") as stream:
            first_line = stream.readline(4096).decode("utf-8", errors="replace").strip()
        results.append({
            "dataset_alias": "repo_raw_ctu13_scenario_07",
            "relative_path": "data/raw/ctu13_scenario_07/capture20110816-2.binetflow",
            "format_detected": "argus_binetflow_csv",
            "compatible_with_zeek_v1": False,
            "rejection_reasons": [
                "not_zeek_ascii_conn_log",
                "missing_zeek_uid_service_and_resp_pkts",
            ],
            "header_has_zeek_separator": first_line.startswith("#separator"),
        })
    unsw_dir = repo_root / "data" / "raw" / "unsw_nb15"
    if unsw_dir.is_dir():
        csv_files = sorted(unsw_dir.glob("*.csv"))
        first_headers: list[str] = []
        if csv_files:
            with csv_files[0].open("rb") as stream:
                first_headers = (
                    stream.readline(4096).decode("utf-8", errors="replace").strip().split(",")
                )
        results.append({
            "dataset_alias": "repo_raw_unsw_nb15",
            "relative_path": "data/raw/unsw_nb15",
            "csv_file_count": len(csv_files),
            "format_detected": "unsw_nb15_tabular_csv",
            "compatible_with_zeek_v1": False,
            "rejection_reasons": [
                "separate_42_feature_unsw_contract",
                "missing_zeek_ascii_conn_headers_and_uid",
            ],
            "sample_column_count": len(first_headers),
        })
    return results


_ANNOTATION_PRIORITY = {
    "complete_adjudicated": 5,
    "complete_single_file_unadjudicated": 4,
    "partial_nulls": 3,
    "template_all_null": 2,
    "invalid": 1,
    "none": 0,
}


def audit_private_zeek_readiness(
    private_root: Path,
    *,
    include_repo_raw: bool = False,
    repo_root: Path = ROOT,
) -> dict[str, object]:
    """Audit offline Zeek logs in private_root without outputting raw PII/IPs/UIDs."""
    root = Path(private_root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Private root must be an existing directory")
    if root.is_relative_to(repo_root.resolve()):
        raise ValueError("Private Zeek root must reside outside the Git repository")

    discovered: list[Path] = []
    for path in sorted(root.rglob("*.log")):
        if len(discovered) >= MAX_FILES:
            raise ValueError("Too many log files under private root")
        if path.is_symlink() or not path.is_file():
            continue
        rel_parts = [part.lower() for part in path.relative_to(root).parts]
        if "iot23-zeek-benchmark" in rel_parts or "human-review-pending" in rel_parts:
            continue
        discovered.append(path)

    captures: list[dict[str, object]] = []
    for idx, log_path in enumerate(discovered, start=1):
        alias = f"private_zeek_{idx:02d}"
        rel = log_path.relative_to(root)
        category = _categorize_relative_location(rel)
        try:
            raw = _read_bounded_regular(log_path, MAX_LOG_BYTES)
        except (OSError, ValueError) as exc:
            captures.append({
                "capture_alias": alias,
                "category": category,
                "valid_zeek_conn_log": False,
                "accept_for_training": False,
                "rejection_reasons": [f"unreadable_or_oversized:{type(exc).__name__}"],
            })
            continue
        digest = hashlib.sha256(raw).hexdigest()
        try:
            events = parse_zeek_conn_log(raw)
        except (ValueError, TypeError, UnicodeError) as exc:
            captures.append({
                "capture_alias": alias,
                "category": category,
                "source_sha256": digest,
                "duplicate_of_alias": None,
                "byte_size": len(raw),
                "valid_zeek_conn_log": False,
                "accept_for_training": False,
                "rejection_reasons": [f"zeek_parse_failed:{type(exc).__name__}"],
            })
            continue

        uids = {ev["uid"] for ev in events}
        pair_count = len({(ev["src_ip"], ev["dst_ip"]) for ev in events})
        proto_counts: dict[str, int] = {}
        for ev in events:
            proto = str(ev["proto"])
            proto_counts[proto] = proto_counts.get(proto, 0) + 1

        label_info = _inspect_sibling_labels(
            log_path, source_sha256=digest, expected_uids=uids,
        )
        reasons = list(label_info["rejection_reasons"])
        if pair_count < 2:
            reasons.append("single_endpoint_pair_only_no_host_diversity")
        if len(events) < 100:
            reasons.append("below_100_flows_minimum_split_guideline")

        captures.append({
            "capture_alias": alias,
            "category": category,
            "source_sha256": digest,
            "duplicate_of_alias": None,
            "byte_size": len(raw),
            "valid_zeek_conn_log": True,
            "flow_count": len(events),
            "unique_endpoint_pairs": pair_count,
            "protocol_counts": proto_counts,
            "annotation_status": label_info["annotation_status"],
            "class_0_count": label_info["class_0_count"],
            "class_1_count": label_info["class_1_count"],
            "null_label_count": label_info["null_label_count"],
            "accept_for_training": False,
            "rejection_reasons": sorted(set(reasons)),
        })

    # Choose canonical entry per exact source_sha256 preferring richest annotations
    by_sha: dict[str, list[dict[str, object]]] = {}
    for entry in captures:
        if entry.get("valid_zeek_conn_log") and isinstance(entry.get("source_sha256"), str):
            by_sha.setdefault(str(entry["source_sha256"]), []).append(entry)

    canonical_entries: list[dict[str, object]] = []
    for group in by_sha.values():
        canonical = max(
            group,
            key=lambda item: (
                _ANNOTATION_PRIORITY.get(str(item.get("annotation_status")), 0),
                1 if str(item.get("category", "")).startswith("zeek_experiment") else 0,
            ),
        )
        canonical_entries.append(canonical)
        for item in group:
            if item is not canonical:
                item["duplicate_of_alias"] = canonical["capture_alias"]
                reasons = set(item["rejection_reasons"])
                reasons.add("duplicate_sha256_snapshot")
                item["rejection_reasons"] = sorted(reasons)

    valid_logs = sum(1 for entry in captures if entry.get("valid_zeek_conn_log"))
    unique_valid_logs = len(canonical_entries)
    unique_total_flows = sum(int(entry.get("flow_count", 0)) for entry in canonical_entries)
    unique_labeled_flows = 0
    unique_class_0 = 0
    unique_class_1 = 0
    unique_null_templates = 0
    unique_single_file_unadjudicated = 0
    for entry in canonical_entries:
        c0 = int(entry.get("class_0_count", 0))
        c1 = int(entry.get("class_1_count", 0))
        status = entry.get("annotation_status")
        if status in ("complete_single_file_unadjudicated", "complete_adjudicated"):
            unique_labeled_flows += c0 + c1
            unique_class_0 += c0
            unique_class_1 += c1
            if status == "complete_single_file_unadjudicated":
                unique_single_file_unadjudicated += 1
        elif status == "template_all_null":
            unique_null_templates += 1

    deficits: list[str] = []
    if unique_labeled_flows == 0 or unique_class_0 == 0 or unique_class_1 == 0:
        deficits.append("missing_both_binary_classes_in_labeled_private_captures")
    if unique_single_file_unadjudicated > 0:
        deficits.append("existing_labeled_capture_lacks_two_annotator_adjudication")
    # Evaluate whether labeled captures alone satisfy >=3 split host-disjoint rule
    labeled_unique_captures = [
        c for c in captures
        if c.get("valid_zeek_conn_log")
        and c.get("duplicate_of_alias") is None
        and c.get("annotation_status") in ("complete_single_file_unadjudicated", "complete_adjudicated")
    ]
    if len(labeled_unique_captures) < 3:
        deficits.append("fewer_than_3_unique_labeled_captures_for_train_validation_test_splits")
    if all(c.get("unique_endpoint_pairs", 0) < 2 for c in labeled_unique_captures):
        deficits.append("labeled_captures_span_only_one_host_pair_cannot_form_host_disjoint_splits")

    summary = {
        "audit_version": 1,
        "mode": "read_only_anonymized_private_zeek_readiness",
        "lab_labeled_training_readiness": "PENDING_STUDENT_EVIDENCE" if deficits else "READY_FOR_EVALUATION",
        "discovered_log_files": len(discovered),
        "valid_zeek_conn_logs": valid_logs,
        "unique_valid_zeek_conn_logs": unique_valid_logs,
        "unique_total_flows": unique_total_flows,
        "unique_labeled_flows": unique_labeled_flows,
        "unique_labeled_class_0": unique_class_0,
        "unique_labeled_class_1": unique_class_1,
        "unique_unpopulated_null_templates": unique_null_templates,
        "training_readiness_deficits": deficits,
        "captures": captures,
        "interpretation": (
            "Anonymized readiness audit of offline private Zeek conn.log files. "
            "Raw file paths, IPs, Zeek UIDs and guest outputs are omitted. "
            "A single labeled file or benign Host-only snapshots cannot form "
            "host-disjoint TRAIN/VALIDATION/TEST splits for Blue Team training."
        ),
    }
    if include_repo_raw:
        summary["repo_raw_dataset_checks"] = _inspect_repo_raw_datasets(repo_root)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-root", type=Path, required=True,
                        help="Private directory outside Git containing Zeek logs")
    parser.add_argument("--output", type=Path, required=True,
                        help="JSON path for anonymized readiness report")
    parser.add_argument("--check-repo-raw", action="store_true",
                        help="Also record schema checks of in-repo raw datasets")
    args = parser.parse_args(argv)
    try:
        report = audit_private_zeek_readiness(
            args.private_root,
            include_repo_raw=args.check_repo_raw,
        )
        payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        out_path = args.output.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
        print(
            f"readiness={report['lab_labeled_training_readiness']} "
            f"unique_logs={report['unique_valid_zeek_conn_logs']} "
            f"unique_labeled_flows={report['unique_labeled_flows']}"
        )
        return 0
    except (OSError, ValueError, TypeError, UnicodeError):
        print("Zeek readiness audit refused; inspect local arguments.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
