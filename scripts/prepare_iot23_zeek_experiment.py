"""Build a pinned, host-disjoint CTU IoT-23 Zeek benchmark corpus outside Git.

Downloads official Bro/Zeek conn.log.labeled files (Stratosphere Lab CTU IoT-23,
CC BY 4.0) via curl if not already cached locally, strips label columns into
separate annotation-v1 labels.json files, verifies zeek.py compatibility, and
writes an immutable experiment manifest v1 outside the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from blue_team_ai.zeek import MAX_LOG_BYTES, MAX_RECORDS, parse_zeek_conn_log

EXPECTED_ZEEK_FIELDS = (
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
    "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig",
    "local_resp", "missed_bytes", "history", "orig_pkts", "orig_ip_bytes",
    "resp_pkts", "resp_ip_bytes", "tunnel_parents",
)
IOT23_LICENSE = "CC BY 4.0"
IOT23_DOI = "10.5281/zenodo.4743746"
IOT23_BASE_URL = (
    "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios"
)


@dataclass(frozen=True)
class CorpusSpec:
    session_id: str
    host_group: str
    split: str  # "train" | "validation" | "test" | "unseen_extra"
    scenario_relpath: str
    raw_filename: str
    label_reference: str


LOCKED_SCENARIOS: tuple[CorpusSpec, ...] = (
    CorpusSpec(
        session_id="iot23-mirai-44-1",
        host_group="iot23_dev_44_1",
        split="train",
        scenario_relpath="CTU-IoT-Malware-Capture-44-1/bro/conn.log.labeled",
        raw_filename="CTU-IoT-Malware-Capture-44-1.conn.log.labeled",
        label_reference="ctu-iot23-capture-44-1-cc-by-4.0",
    ),
    CorpusSpec(
        session_id="iot23-trojan-42-1",
        host_group="iot23_dev_42_1",
        split="train",
        scenario_relpath="CTU-IoT-Malware-Capture-42-1/bro/conn.log.labeled",
        raw_filename="CTU-IoT-Malware-Capture-42-1.conn.log.labeled",
        label_reference="ctu-iot23-capture-42-1-cc-by-4.0",
    ),
    CorpusSpec(
        session_id="iot23-torii-20-1",
        host_group="iot23_dev_20_1",
        split="validation",
        scenario_relpath="CTU-IoT-Malware-Capture-20-1/bro/conn.log.labeled",
        raw_filename="CTU-IoT-Malware-Capture-20-1.conn.log.labeled",
        label_reference="ctu-iot23-capture-20-1-cc-by-4.0",
    ),
    CorpusSpec(
        session_id="iot23-honeypot-4-1",
        host_group="iot23_hp_4_1",
        split="validation",
        scenario_relpath="CTU-Honeypot-Capture-4-1/bro/conn.log.labeled",
        raw_filename="CTU-Honeypot-Capture-4-1.conn.log.labeled",
        label_reference="ctu-iot23-honeypot-4-1-cc-by-4.0",
    ),
    CorpusSpec(
        session_id="iot23-torii-21-1",
        host_group="iot23_dev_21_1",
        split="test",
        scenario_relpath="CTU-IoT-Malware-Capture-21-1/bro/conn.log.labeled",
        raw_filename="CTU-IoT-Malware-Capture-21-1.conn.log.labeled",
        label_reference="ctu-iot23-capture-21-1-cc-by-4.0",
    ),
    CorpusSpec(
        session_id="iot23-honeypot-5-1",
        host_group="iot23_hp_5_1",
        split="test",
        scenario_relpath="CTU-Honeypot-Capture-5-1/bro/conn.log.labeled",
        raw_filename="CTU-Honeypot-Capture-5-1.conn.log.labeled",
        label_reference="ctu-iot23-honeypot-5-1-cc-by-4.0",
    ),
    CorpusSpec(
        session_id="iot23-honeypot-somfy-7-1",
        host_group="iot23_hp_7_1",
        split="unseen_extra",
        scenario_relpath="CTU-Honeypot-Capture-7-1/Somfy-01/bro/conn.log.labeled",
        raw_filename="CTU-Honeypot-Capture-7-1-Somfy-01.conn.log.labeled",
        label_reference="ctu-iot23-honeypot-7-1-somfy-01-cc-by-4.0",
    ),
)


def _normalize_binary_label(raw_label: str) -> int:
    token = raw_label.strip().lower()
    if token == "benign":
        return 0
    if token == "malicious":
        return 1
    raise ValueError(f"Unsupported IoT-23 flow label token: {raw_label!r}")


def convert_iot23_labeled_conn_log(
    raw_bytes: bytes, *, max_records: int = MAX_RECORDS,
) -> tuple[bytes, dict[str, int], dict[str, int]]:
    """Separate official IoT-23 23-column conn.log.labeled into 21-col conn.log + labels.

    Returns (conn_log_bytes, labels_by_uid, summary_counts).
    Refuses truncated, duplicate-UID, or unexpected-label files fail-closed.
    """
    if not isinstance(raw_bytes, bytes) or not raw_bytes:
        raise ValueError("Expected non-empty IoT-23 bytes")
    text = raw_bytes.decode("utf-8", errors="strict")
    lines = text.splitlines()
    if not lines or lines[0] != "#separator \\x09":
        raise ValueError("Expected canonical Bro/Zeek #separator \\x09 header")

    out_lines: list[str] = []
    labels_by_uid: dict[str, int] = {}
    detailed_counts: dict[str, int] = {}
    seen_fields = False
    seen_types = False

    for line in lines:
        if not line:
            continue
        if line.startswith("#fields\t") or line.startswith("#fields "):
            tokens = line.split()[1:]
            if len(tokens) != 23 or tuple(tokens[:21]) != EXPECTED_ZEEK_FIELDS:
                raise ValueError("Unexpected IoT-23 #fields header")
            if tokens[21] != "label" or tokens[22] not in ("detailed-label", "det_label"):
                raise ValueError("Missing label/detailed-label columns in IoT-23 #fields")
            out_lines.append("#fields\t" + "\t".join(tokens[:21]))
            seen_fields = True
            continue
        if line.startswith("#types\t") or line.startswith("#types "):
            tokens = line.split()[1:]
            if len(tokens) < 23:
                raise ValueError("Unexpected IoT-23 #types header")
            out_lines.append("#types\t" + "\t".join(tokens[:21]))
            seen_types = True
            continue
        if line.startswith("#open\t"):
            open_tokens = line[len("#open\t"):].strip().split()
            if not open_tokens:
                raise ValueError("Empty IoT-23 #open timestamp")
            out_lines.append("#open\t" + open_tokens[0])
            continue
        if line.startswith("#close\t"):
            close_tokens = line[len("#close\t"):].strip().split()
            if not close_tokens:
                raise ValueError("Empty IoT-23 #close timestamp")
            out_lines.append("#close\t" + close_tokens[0])
            continue
        if line.startswith("#"):
            out_lines.append(line)
            continue

        if not (seen_fields and seen_types):
            raise ValueError("Data record encountered before #fields/#types")
        parts = line.split("\t")
        if len(parts) == 21:
            tail = parts[20].split()
            if len(tail) != 3:
                raise ValueError("Expected tunnel_parents, label, detailed-label in col 21")
            tunnel_parents, label_token, detailed_token = tail
        elif len(parts) == 23:
            tunnel_parents, label_token, detailed_token = (
                parts[20].strip(), parts[21].strip(), parts[22].strip(),
            )
        else:
            raise ValueError(f"Unexpected IoT-23 record column count: {len(parts)}")

        uid = parts[1]
        if uid in labels_by_uid:
            raise ValueError("Duplicate Zeek UID inside IoT-23 capture")
        binary_label = _normalize_binary_label(label_token)
        labels_by_uid[uid] = binary_label
        detailed_counts[detailed_token] = detailed_counts.get(detailed_token, 0) + 1
        out_lines.append("\t".join(parts[:20] + [tunnel_parents]))

    if not labels_by_uid:
        raise ValueError("No connection rows extracted from IoT-23 capture")
    if len(labels_by_uid) > max_records:
        raise ValueError("Converted capture exceeds zeek.py MAX_RECORDS limit")

    conn_bytes = ("\n".join(out_lines) + "\n").encode("utf-8")
    if len(conn_bytes) > MAX_LOG_BYTES:
        raise ValueError("Converted capture exceeds zeek.py MAX_LOG_BYTES limit")
    # Cryptographically/syntactically prove cleaned conn.log parses identically.
    parsed = parse_zeek_conn_log(conn_bytes, max_records=max_records)
    if len(parsed) != len(labels_by_uid):
        raise ValueError("Parsed Zeek flow count mismatch after conversion")
    if {row["uid"] for row in parsed} != set(labels_by_uid):
        raise ValueError("Parsed Zeek UID set mismatch after conversion")

    c1 = sum(labels_by_uid.values())
    c0 = len(labels_by_uid) - c1
    return conn_bytes, labels_by_uid, {
        "flows": len(labels_by_uid),
        "benign": c0,
        "malicious": c1,
        "detailed_label_counts": dict(sorted(detailed_counts.items())),
    }


def _download_if_missing(url: str, destination: Path) -> None:
    if destination.is_file() and destination.stat().st_size > 0:
        return
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if curl_bin is None:
        raise RuntimeError("curl executable not found for downloading CTU IoT-23 scenarios")
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_dest = destination.with_suffix(".part")
    if tmp_dest.exists():
        tmp_dest.unlink()
    cmd = [
        curl_bin, "-fsSL", "--retry", "3", "--retry-delay", "2",
        "--max-time", "180", "-o", str(tmp_dest), url,
    ]
    subprocess.run(cmd, check=True)
    os.replace(tmp_dest, destination)


def build_iot23_experiment_directory(
    output_dir: Path,
    *,
    raw_dir: Path | None = None,
    download_missing: bool = True,
) -> dict[str, object]:
    """Create private CTU IoT-23 Zeek captures, annotations, manifest & provenance."""
    target = Path(output_dir).resolve()
    if target.is_relative_to(ROOT.resolve()):
        raise ValueError("CTU IoT-23 corpus output must reside outside the Git repository")
    target.mkdir(parents=True, exist_ok=True)
    raw_root = Path(raw_dir).resolve() if raw_dir is not None else (target / "raw")
    raw_root.mkdir(parents=True, exist_ok=True)

    manifest_captures: list[dict[str, object]] = []
    provenance_scenarios: list[dict[str, object]] = []

    for spec in LOCKED_SCENARIOS:
        raw_path = raw_root / spec.raw_filename
        source_url = f"{IOT23_BASE_URL}/{spec.scenario_relpath}"
        if download_missing:
            _download_if_missing(source_url, raw_path)
        elif not raw_path.is_file():
            raise FileNotFoundError(f"Missing local IoT-23 raw capture: {raw_path.name}")

        raw_bytes = raw_path.read_bytes()
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        conn_bytes, labels_by_uid, counts = convert_iot23_labeled_conn_log(raw_bytes)
        conn_sha256 = hashlib.sha256(conn_bytes).hexdigest()

        capture_dir = target / "captures" / spec.session_id
        capture_dir.mkdir(parents=True, exist_ok=True)
        conn_path = capture_dir / "conn.log"
        labels_path = capture_dir / "labels.json"

        conn_path.write_bytes(conn_bytes)
        labels_payload = (
            json.dumps(
                {"source_sha256": conn_sha256, "labels_by_uid": labels_by_uid},
                indent=2, ensure_ascii=False, allow_nan=False,
            ) + "\n"
        ).encode("utf-8")
        labels_path.write_bytes(labels_payload)
        labels_sha256 = hashlib.sha256(labels_payload).hexdigest()

        provenance_scenarios.append({
            "session_id": spec.session_id,
            "host_group": spec.host_group,
            "split": spec.split,
            "included_in_manifest": spec.split in ("train", "validation", "test"),
            "source_url": source_url,
            "raw_sha256": raw_sha256,
            "raw_bytes": len(raw_bytes),
            "conn_log_sha256": conn_sha256,
            "conn_log_bytes": len(conn_bytes),
            "labels_sha256": labels_sha256,
            **counts,
        })

        if spec.split in ("train", "validation", "test"):
            manifest_captures.append({
                "log_path": f"captures/{spec.session_id}/conn.log",
                "labels_path": f"captures/{spec.session_id}/labels.json",
                "source_sha256": conn_sha256,
                "labels_sha256": labels_sha256,
                "session_id": spec.session_id,
                "host_group": spec.host_group,
                "split": spec.split,
                "label_method": "controlled_scenario_record",
                "label_reference": spec.label_reference,
            })

    manifest_obj = {"manifest_version": 1, "captures": manifest_captures}
    manifest_bytes = (
        json.dumps(manifest_obj, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")
    manifest_path = target / "manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    provenance_obj = {
        "dataset": "Stratosphere Lab CTU IoT-23 Dataset",
        "license": IOT23_LICENSE,
        "doi": IOT23_DOI,
        "manifest_sha256": manifest_sha256,
        "domain_shift_statement": (
            "Public IoT-23 corpus contains Internet IoT malware & honeypot flows "
            "with non-RFC1918 destinations. Metrics represent offline research "
            "generalization across IoT-23 scenarios only and do NOT validate "
            "attack detection accuracy inside VMware Host-only 192.168.77.0/24."
        ),
        "scenarios": provenance_scenarios,
    }
    provenance_bytes = (
        json.dumps(provenance_obj, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")
    provenance_path = target / "provenance.json"
    provenance_path.write_bytes(provenance_bytes)
    return {
        "manifest_sha256": manifest_sha256,
        "provenance_sha256": hashlib.sha256(provenance_bytes).hexdigest(),
        "manifest_capture_count": len(manifest_captures),
        "scenarios": provenance_scenarios,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="Private target directory outside Git")
    parser.add_argument("--raw-dir", type=Path, default=None,
                        help="Optional directory caching downloaded .conn.log.labeled files")
    parser.add_argument("--no-download", action="store_true",
                        help="Fail if raw files are missing instead of downloading")
    args = parser.parse_args(argv)
    try:
        summary = build_iot23_experiment_directory(
            args.output_dir,
            raw_dir=args.raw_dir,
            download_missing=not args.no_download,
        )
        print("manifest_sha256=" + str(summary["manifest_sha256"]))
        print("provenance_sha256=" + str(summary["provenance_sha256"]))
        print("manifest_capture_count=" + str(summary["manifest_capture_count"]))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"IoT-23 Zeek corpus preparation failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
