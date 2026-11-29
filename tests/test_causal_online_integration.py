"""Unit tests for V5-2 online 13-feature causal-window model v2 and continuous integration."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from api import vmware_research
from blue_team_ai.causal_model_artifact import (
    CAUSAL_13_FEATURE_COLUMNS,
    build_causal_zeek_artifact,
    score_causal_zeek_rows,
    validate_causal_zeek_artifact,
)
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.features import extract_zeek_feature_rows
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from blue_team_ai.temporal_window import CausalWindowState, extract_causal_window_features
from blue_team_ai.zeek import parse_zeek_conn_log
from evaluate_zeek_lab import load_experiment_manifest
from guest.read_current_conn import Reader
from test_zeek_lab_cli import _lab_files


def _header() -> bytes:
    return (
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
        b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tcount\tcount\n"
    )


def _row(ts: float, uid: str, orig_h: str, resp_h: str, dport: int, *, proto: str = "tcp", service: str = "-", ob: int = 100, rb: int = 0, op: int = 2, rp: int = 0) -> bytes:
    return f"{ts:.6f}\t{uid}\t{orig_h}\t50000\t{resp_h}\t{dport}\t{proto}\t{service}\t0.100000\t{ob}\t{rb}\t{op}\t{rp}\n".encode()


def _pinned_v2_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    corpus_dir = tmp_path / "corpus"
    manifest_path = _lab_files(corpus_dir)
    spec = json.loads(manifest_path.read_text(encoding="utf-8"))
    for i, entry in enumerate(spec["captures"]):
        log = corpus_dir / entry["log_path"]
        raw = log.read_bytes().replace(b"\t52344\t", f"\t{52344 + 10 * i}\t".encode()).replace(b"\t52345\t", f"\t{52345 + 10 * i}\t".encode())
        log.write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()
        entry["source_sha256"] = sha
        lbl = corpus_dir / entry["labels_path"]
        ann = json.loads(lbl.read_text(encoding="utf-8"))
        ann["source_sha256"] = sha
        lbl_bytes = json.dumps(ann).encode("utf-8")
        lbl.write_bytes(lbl_bytes)
        entry["labels_sha256"] = hashlib.sha256(lbl_bytes).hexdigest()
    manifest_bytes = json.dumps(spec).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    captures, _ = load_experiment_manifest(manifest_path, lab_cidrs=None, require_label_sha256=True, expected_manifest_sha256=manifest_sha)
    dataset = build_labeled_lab_dataset(captures)
    artifact = build_causal_zeek_artifact(dataset, captures, input_manifest_sha256=manifest_sha)
    validate_causal_zeek_artifact(artifact)
    model_path = tmp_path / "experimental-causal-v2.json"
    model_bytes = (json.dumps(artifact, sort_keys=True) + "\n").encode("utf-8")
    model_path.write_bytes(model_bytes)
    model_sha = hashlib.sha256(model_bytes).hexdigest()

    monkeypatch.setenv("DA005_ZEEK_MANIFEST", str(manifest_path))
    monkeypatch.setenv("DA005_MANIFEST_SHA256", manifest_sha)
    monkeypatch.setenv("DA005_MANIFEST_PUBLIC_CORPUS", "1")
    profile = {"cidr": "10.20.0.0/24", "model_path": str(model_path), "expected_model_sha256": model_sha}
    return profile, artifact


def test_causal_window_state_bounds_lru_and_out_of_order_no_future_leakage():
    state = CausalWindowState(window_seconds=60.0, max_tracked_hosts=2, max_flows_per_host=3)
    # Two newer events arrive first (Zeek close order)
    state.observe({"event_time_utc": "2026-11-29T00:01:00+00:00", "src_ip": "10.20.0.2", "dst_ip": "10.20.0.9", "dst_port": 80, "proto": "tcp", "orig_bytes": 50, "resp_pkts": 0})
    state.observe({"event_time_utc": "2026-11-29T00:01:10+00:00", "src_ip": "10.20.0.2", "dst_ip": "10.20.0.9", "dst_port": 81, "proto": "tcp", "orig_bytes": 50, "resp_pkts": 0})
    # Long-lived flow starting earlier (00:00:50) closes later: must NOT include 00:01:00 or 00:01:10!
    ooo = state.observe({"event_time_utc": "2026-11-29T00:00:50+00:00", "src_ip": "10.20.0.2", "dst_ip": "10.20.0.9", "dst_port": 22, "proto": "tcp", "orig_bytes": 120, "resp_pkts": 3})
    assert state.last_out_of_order is True
    assert state.out_of_order_count == 1
    assert ooo["win_orig_flow_count_60s"] == 1
    assert ooo["win_orig_mean_orig_bytes_60s"] == 120.0

    # Serialize and restore exact checkpoint state
    restored = CausalWindowState.from_state(state.to_state())
    assert restored.to_state() == state.to_state()

    # Cap hosts to 2 via LRU
    restored.observe({"event_time_utc": "2026-11-29T00:01:20+00:00", "src_ip": "10.20.0.3", "dst_ip": "10.20.0.9", "dst_port": 22, "proto": "tcp", "orig_bytes": 10, "resp_pkts": 1})
    restored.observe({"event_time_utc": "2026-11-29T00:01:21+00:00", "src_ip": "10.20.0.4", "dst_ip": "10.20.0.9", "dst_port": 22, "proto": "tcp", "orig_bytes": 10, "resp_pkts": 1})
    assert len(restored.to_state()["hosts"]) == 2
    assert "10.20.0.2" not in restored.to_state()["hosts"]

    # Cap flows per host to 3
    for idx in range(5):
        restored.observe({"event_time_utc": f"2026-11-29T00:01:3{idx}+00:00", "src_ip": "10.20.0.4", "dst_ip": "10.20.0.9", "dst_port": 22 + idx, "proto": "tcp", "orig_bytes": 10, "resp_pkts": 1})
    assert len(restored.to_state()["hosts"]["10.20.0.4"]["rows"]) == 3


def test_experimental_v2_requires_opt_in_and_matches_offline_online_parity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    profile, artifact = _pinned_v2_env(tmp_path, monkeypatch)

    # Without opt-in, prepare() fails closed as schema_mismatch (fallback-safe)
    monkeypatch.delenv("DA005_ALLOW_EXPERIMENTAL_V2_MODEL", raising=False)
    with pytest.raises(vmware_research.ResearchFailure) as exc_info:
        vmware_research.prepare(profile)
    assert exc_info.value.status == "schema_mismatch"

    # With explicit experimental opt-in, prepare() loads and validates v2 artifact
    monkeypatch.setenv("DA005_ALLOW_EXPERIMENTAL_V2_MODEL", "1")
    prepared = vmware_research.prepare(profile)
    assert prepared[0]["feature_schema_version"] == 2
    assert prepared[0]["model_maturity"] == "experimental_causal_window_v2"

    # Prepare streaming Zeek conn.log with normal, bursty, and out-of-order rows
    stream_path = tmp_path / "conn.log"
    hdr = _header()
    r1 = _row(1700000010.0, "Cv2a", "10.20.0.1", "10.20.0.20", 22, service="ssh", ob=300, rb=400, op=4, rp=5)
    r2 = _row(1700000020.0, "Cv2b", "10.20.0.1", "10.20.0.21", 80, ob=0, rb=0, op=2, rp=0)
    # Out-of-order late close at t=15 arriving after t=20
    r3 = _row(1700000015.0, "Cv2c", "10.20.0.1", "10.20.0.22", 443, ob=0, rb=0, op=2, rp=0)
    r4 = _row(1700000025.0, "Cv2d", "10.20.0.1", "10.20.0.23", 8080, ob=0, rb=0, op=3, rp=0)
    stream_path.write_bytes(hdr)

    db_path = tmp_path / "journal-v2.sqlite3"
    journal = Journal(db_path)
    journal.bind(prepared)
    reader = Reader(stream_path)
    journal.append(None, reader.poll(None), profile, prepared)

    with stream_path.open("ab") as fh:
        fh.write(r1 + r2)
    journal.append(journal.cursor(), reader.poll(journal.cursor()), profile, prepared)
    reader.close()

    # Restart Journal & Reader + simulate rotation before remaining rows arrive
    stream_path.rename(tmp_path / "conn.log.old")
    stream_path.write_bytes(hdr + r3 + r4)
    reader = Reader(stream_path)
    journal = Journal(db_path)
    journal.bind(prepared)
    journal.append(journal.cursor(), reader.poll(journal.cursor()), profile, prepared)
    reader.close()

    # Attempt bad scope append -> must rollback records AND window_state cleanly
    cursor_before_err = journal.cursor()
    with Journal(db_path).db() as conn:
        win_state_before = conn.execute("SELECT window_state FROM state").fetchone()[0]
    bad_row = _row(1700000030.0, "Cv2bad", "203.0.113.5", "10.20.0.20", 22)
    with stream_path.open("ab") as fh:
        fh.write(bad_row)
    reader = Reader(stream_path)
    with pytest.raises(ValueError, match="outside"):
        journal.append(cursor_before_err, reader.poll(cursor_before_err), profile, prepared)
    reader.close()
    assert journal.cursor() == cursor_before_err
    with Journal(db_path).db() as conn:
        win_state_after = conn.execute("SELECT window_state FROM state").fetchone()[0]
    assert win_state_after == win_state_before

    view = journal.view()
    assert view["scored"] == 4
    online_scores = [rec["score"] for rec in view["records"]]
    assert [rec["out_of_order_event"] for rec in view["records"]] == [False, False, True, False]
    assert all(rec["model_maturity"] == "experimental_causal_window_v2" for rec in view["records"])

    # Verify exact parity against offline batch computation in exact arrival sequence
    full_offline = parse_zeek_conn_log(hdr + r1 + r2 + r3 + r4)
    base_off = extract_zeek_feature_rows(full_offline)
    win_off = extract_causal_window_features(full_offline, window_seconds=60.0)
    combined_off = [{k: v for k, v in {**b, **w}.items() if k in CAUSAL_13_FEATURE_COLUMNS} for b, w in zip(base_off, win_off, strict=True)]
    offline_scores = [res["attack_probability"] for res in score_causal_zeek_rows(artifact, combined_off)]
    assert online_scores == pytest.approx(offline_scores, abs=1e-12)
