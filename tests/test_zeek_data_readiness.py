"""Offline unit tests for private Zeek readiness audit without leaking PII."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from audit_zeek_data_readiness import audit_private_zeek_readiness

_ZEEK_HEADER = (
    "#separator \\x09\n"
    "#set_separator\t,\n"
    "#empty_field\t(empty)\n"
    "#unset_field\t-\n"
    "#path\tconn\n"
    "#open\t2026-11-29-01-00-00\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
    "service\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\t"
    "local_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\t"
    "resp_ip_bytes\ttunnel_parents\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\t"
    "count\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\t"
    "count\tset[string]\n"
)


def _make_conn_log(rows: list[tuple[str, str]]) -> bytes:
    lines = [_ZEEK_HEADER.rstrip("\n")]
    for idx, (uid, port) in enumerate(rows):
        lines.append(
            f"176437800{idx}.100000\t{uid}\t192.168.77.1\t{50000 + idx}\t"
            f"192.168.77.20\t{port}\ttcp\tssh\t0.15\t120\t240\tSF\t-\t-\t0\t"
            "ShADadFf\t4\t328\t4\t448\t(empty)"
        )
    lines.append("#close\t2026-11-29-01-01-00")
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_audit_reports_pending_evidence_and_never_leaks_paths_ips_or_uids(tmp_path: Path):
    private_root = tmp_path / "private-lab"
    reviewed = private_root / "zeek-experiment" / "reviewed-scan-001"
    staging = private_root / "zeek-experiment" / "staging-normal-001"
    session_copy = private_root / "antigravity-run" / "sessions" / "sess1"
    reviewed.mkdir(parents=True)
    staging.mkdir(parents=True)
    session_copy.mkdir(parents=True)

    log_a = _make_conn_log([("CPrivateUidOne111", "22"), ("CPrivateUidTwo222", "8080")])
    sha_a = hashlib.sha256(log_a).hexdigest()
    (reviewed / "conn.log").write_bytes(log_a)
    (reviewed / "labels.json").write_text(
        json.dumps({
            "source_sha256": sha_a,
            "labels_by_uid": {"CPrivateUidOne111": 0, "CPrivateUidTwo222": 1},
        }),
        encoding="utf-8",
    )

    log_b = _make_conn_log([("CPrivateUidThree3", "22")])
    sha_b = hashlib.sha256(log_b).hexdigest()
    (staging / "conn.log").write_bytes(log_b)
    (staging / "labels.json").write_text(
        json.dumps({
            "source_sha256": sha_b,
            "labels_by_uid": {"CPrivateUidThree3": None},
        }),
        encoding="utf-8",
    )
    # Exact byte duplicate of log_b elsewhere
    (session_copy / "conn.log").write_bytes(log_b)

    report = audit_private_zeek_readiness(private_root, include_repo_raw=True)
    assert report["lab_labeled_training_readiness"] == "PENDING_STUDENT_EVIDENCE"
    assert report["discovered_log_files"] == 3
    assert report["unique_valid_zeek_conn_logs"] == 2
    assert report["unique_labeled_flows"] == 2
    assert report["unique_labeled_class_0"] == 1
    assert report["unique_labeled_class_1"] == 1
    assert report["unique_unpopulated_null_templates"] == 1
    assert any(c.get("duplicate_of_alias") is not None for c in report["captures"])

    serialized = json.dumps(report)
    assert str(private_root) not in serialized
    assert "CPrivateUid" not in serialized
    assert re.search(r"\b192\.168\.77\.", serialized) is None


def test_audit_refuses_directory_inside_git_repo():
    with pytest.raises(ValueError, match="outside the Git repository"):
        audit_private_zeek_readiness(ROOT / "tests")
