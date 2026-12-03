"""Offline unit tests for CTU IoT-23 conn.log.labeled preparation (zero network)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from evaluate_zeek_lab import load_experiment_manifest
from prepare_iot23_zeek_experiment import (
    LOCKED_SCENARIOS,
    build_iot23_experiment_directory,
    convert_iot23_labeled_conn_log,
)


def _synthetic_iot23_labeled(seed: int) -> bytes:
    return (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#open\t2019-01-10-15-05-44   \n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
        "service\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\t"
        "local_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\t"
        "resp_ip_bytes\ttunnel_parents   label   detailed-label\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\t"
        "count\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\t"
        "count\tset[string]   string   string\n"
        f"1547132744.{100 + seed}\tCSynNormal{seed}\t192.168.1.{10 + seed}\t{40000 + seed}\t"
        f"93.184.216.{30 + seed}\t443\ttcp\tssl\t1.25\t200\t400\tSF\t-\t-\t0\t"
        "ShADafF\t4\t328\t4\t560\t(empty)   Benign   -\n"
        f"1547132755.{200 + seed}\tCSynAttack{seed}\t192.168.1.{10 + seed}\t{41000 + seed}\t"
        f"198.51.100.{50 + seed}\t23\ttcp\t-\t0.02\t0\t0\tS0\t-\t-\t0\t"
        "S\t3\t180\t0\t0\t-   Malicious   PartOfAHorizontalPortScan\n"
        "#close\t2019-01-10-15-06-00   benign   -\n"
    ).encode("utf-8")


def test_convert_iot23_strips_labels_and_validates_strictly():
    conn_bytes, labels, summary = convert_iot23_labeled_conn_log(_synthetic_iot23_labeled(1))
    assert summary["flows"] == 2
    assert summary["benign"] == 1
    assert summary["malicious"] == 1
    assert labels == {"CSynNormal1": 0, "CSynAttack1": 1}
    text = conn_bytes.decode("utf-8")
    assert "Malicious" not in text
    assert "Benign" not in text
    assert "detailed-label" not in text
    assert text.splitlines()[-1] == "#close\t2019-01-10-15-06-00"


def test_convert_iot23_refuses_unknown_label_or_tab_corruption():
    bad = _synthetic_iot23_labeled(2).replace(b"   Malicious   ", b"   Suspicious   ")
    with pytest.raises(ValueError, match="Unsupported IoT-23 flow label"):
        convert_iot23_labeled_conn_log(bad)


def test_build_iot23_directory_offline_from_local_raw_cache(tmp_path: Path):
    raw_dir = tmp_path / "raw-cache"
    raw_dir.mkdir()
    for idx, spec in enumerate(LOCKED_SCENARIOS, start=1):
        (raw_dir / spec.raw_filename).write_bytes(_synthetic_iot23_labeled(idx))

    out_dir = tmp_path / "out-benchmark"
    result = build_iot23_experiment_directory(
        out_dir, raw_dir=raw_dir, download_missing=False,
    )
    assert result["manifest_capture_count"] == 6
    manifest = out_dir / "manifest.json"
    manifest_sha = hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert manifest_sha == result["manifest_sha256"]

    # Manifest has non-RFC1918 public IPs -> rejected under lab CIDR, accepted with lab_cidrs=None
    with pytest.raises(ValueError):
        load_experiment_manifest(manifest, lab_cidrs=["192.168.77.0/24"], require_label_sha256=True)

    captures, loaded_sha = load_experiment_manifest(
        manifest, lab_cidrs=None, require_label_sha256=True,
        expected_manifest_sha256=manifest_sha,
    )
    assert loaded_sha == manifest_sha
    assert len(captures) == 6
    dataset = build_labeled_lab_dataset(captures)
    assert len(dataset.labels["train"]) == 4
    assert len(dataset.labels["validation"]) == 4
    assert len(dataset.labels["test"]) == 4
    # Unseen 7th capture is written alongside but absent from manifest.json
    assert (out_dir / "captures" / "iot23-honeypot-somfy-7-1" / "conn.log").is_file()
    manifest_json = json.loads(manifest.read_text(encoding="utf-8"))
    assert all(c["session_id"] != "iot23-honeypot-somfy-7-1" for c in manifest_json["captures"])


def test_build_iot23_refuses_writing_inside_git_repo(tmp_path: Path):
    with pytest.raises(ValueError, match="outside the Git repository"):
        build_iot23_experiment_directory(ROOT / "reports" / "bad-iot23", download_missing=False)
