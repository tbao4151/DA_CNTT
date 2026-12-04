"""Verify real locked V11-7 .skops artifacts through FastAPI monitor runtime + SQLite Journal."""
from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time

from fastapi import FastAPI
from fastapi.testclient import TestClient
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from api import vmware_capture as capture
from api import vmware_monitor as monitor
from api import vmware_research
from blue_team_ai import v11_inference as v11
from blue_team_ai.behavioral_features import augment_v1_feature_row
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.features import ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_feature_rows
from blue_team_ai.zeek import parse_zeek_conn_log
from guest.read_current_conn import Reader
from prepare_iot23_v11 import canonical
from red_team_ai.fixture_service import HEADER


def _normalize_conn_lines(raw_bytes: bytes, *, max_records: int, start_ts: int, uid_prefix: str, indices: list[int] | None = None, limit: int = 6) -> bytes:
    events = parse_zeek_conn_log(raw_bytes, max_records=max_records)
    chosen = [events[i] for i in indices] if indices is not None else events[:limit]
    out = []
    for idx, ev in enumerate(chosen, 1):
        fields = [
            str(start_ts + idx),
            f"{uid_prefix}{idx:010d}",
            "192.168.77.10",
            str(ev["src_port"]),
            "192.168.77.20",
            str(ev["dst_port"]),
            str(ev["proto"]),
            ev["service"] if ev["service"] not in (None, "") else "-",
            repr(ev["duration_s"]) if ev["duration_s"] is not None else "-",
            str(ev["orig_bytes"]) if ev["orig_bytes"] is not None else "-",
            str(ev["resp_bytes"]) if ev["resp_bytes"] is not None else "-",
            str(ev["orig_pkts"]) if ev["orig_pkts"] is not None else "-",
            str(ev["resp_pkts"]) if ev["resp_pkts"] is not None else "-",
        ]
        out.append(("\t".join(fields) + "\n").encode("utf-8"))
    return b"".join(out)


def verify_runtime() -> dict:
    private_root = Path(os.environ.get("DA005_PRIVATE_ROOT") or ROOT.parent / "DA005_Private")
    v11_7_dir = private_root / "v11-7-iot23" / "selection-01"
    man_dir = private_root / "v11-6-iot23" / "90e931f6cd9936380ce79c4b078ca1dc51c995ff20ded45ca6333f26832bb2ea"
    manifest_path = man_dir / "manifest.json"
    manifest_sha = "90e931f6cd9936380ce79c4b078ca1dc51c995ff20ded45ca6333f26832bb2ea"
    lock = json.loads(v11.checked(v11.V11_7_LOCK, v11.V11_7_LOCK_SHA256))

    man = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Build a small normalized mixed telemetry stream outside V11-7 TRAIN:
    # 4 VMware benign flows (benign-heldout-03) + 6 honeypot-5-1 benign flows + 4 malware-39-1 attack flows
    benign_03 = _normalize_conn_lines(
        (private_root / "v5-benign-lab-sessions" / "benign-heldout-03" / "conn.log").read_bytes(),
        max_records=100, start_ts=1700300000, uid_prefix="CRTVmB", limit=4,
    )
    hp_spec = man["captures"]["honeypot-5-1"]
    hp_raw = (man_dir / "honeypot-5-1" / "conn.log").read_bytes()
    hp51 = _normalize_conn_lines(
        hp_raw, max_records=hp_spec["rows_clean"], start_ts=1700300100, uid_prefix="CRTHpN",
        indices=[0, 1, 2, 10, 50, 100],
    )
    m39_spec = man["captures"]["malware-39-1"]
    m391 = _normalize_conn_lines(
        (man_dir / "malware-39-1" / "conn.log").read_bytes(),
        max_records=m39_spec["rows_clean"], start_ts=1700300200, uid_prefix="CRTM39",
        indices=[7, 49, 64, 65],
    )
    stream_rows = benign_03 + hp51 + m391

    results = {}
    with threadpool_limits(limits=2), TemporaryDirectory(dir=private_root / "v11-7-iot23") as tmp:
        tmp_dir = Path(tmp)
        orig_env = {k: os.environ.get(k) for k in (
            "DA005_ALLOW_EXPERIMENTAL_V11_MODEL", "DA005_MANIFEST_PUBLIC_CORPUS",
            "DA005_ZEEK_MANIFEST", "DA005_MANIFEST_SHA256",
            "DA005_V11_LOCK_SHA256", "DA005_V11_ARCH",
            "DA005_ALLOW_EXPERIMENTAL_V2_MODEL", "DA005_REQUIRE_ORIGINATOR_DISJOINT",
        )}
        orig_cfg = capture.configuration
        orig_pre = capture.network_preflight
        orig_hlth = capture.inspect_guest_sensor_health
        orig_src = monitor.guest_source
        orig_dir = capture.os.environ.get("DA005_SESSION_DIR")

        try:
            for arch in ("direct", "two_stage"):
                policy = lock["representatives"][arch]
                arch_dir = tmp_dir / arch
                sessions_dir = arch_dir / "sessions"
                sessions_dir.mkdir(parents=True)
                live_log = arch_dir / "conn.log"
                live_log.write_bytes(HEADER)
                out_dir = arch_dir / "out"
                out_dir.mkdir()
                stop_file = out_dir / "DA005_STOP.flag"
                profile = {
                    "cidr": "192.168.77.0/24",
                    "stop_file": str(stop_file),
                    "output_dir": str(out_dir),
                    "model_path": str(v11_7_dir / f"{arch}.skops"),
                    "expected_model_sha256": policy["artifact_sha256"],
                }

                os.environ["DA005_SESSION_DIR"] = str(sessions_dir)
                os.environ["DA005_ALLOW_EXPERIMENTAL_V11_MODEL"] = "1"
                os.environ["DA005_MANIFEST_PUBLIC_CORPUS"] = "1"
                os.environ["DA005_ZEEK_MANIFEST"] = str(manifest_path)
                os.environ["DA005_MANIFEST_SHA256"] = manifest_sha
                os.environ["DA005_V11_LOCK_SHA256"] = v11.V11_7_LOCK_SHA256
                os.environ["DA005_V11_ARCH"] = arch
                os.environ["DA005_ALLOW_EXPERIMENTAL_V2_MODEL"] = "0"
                os.environ.pop("DA005_REQUIRE_ORIGINATOR_DISJOINT", None)

                capture.configuration = lambda p=profile: p
                capture.network_preflight = lambda *_a, **_kw: "8.0.11"
                capture.inspect_guest_sensor_health = lambda _p: {
                    "zeek_running": True, "zeek_version": "8.0.11",
                    "reader_authorized": True, "clock_skew_s": 0.1,
                    "ignore_checksums_enabled": True, "tx_checksumming_on": True,
                }

                @asynccontextmanager
                async def source(_p, path=live_log):
                    reader = Reader(path)
                    async def poll(cursor):
                        return reader.poll(cursor)
                    try:
                        yield poll
                    finally:
                        reader.close()

                monitor.guest_source = source
                app = FastAPI()
                app.include_router(monitor.create_monitor_router())
                prefix = "/api/v1/vmware-monitor"
                operator = {"X-DA005-Operator": "1"}

                with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40000)) as client:
                    hlth = client.get(f"{prefix}/sensor-health")
                    assert hlth.status_code == 200 and hlth.json()["health_status"] == "healthy"
                    sid = client.post(prefix, headers=operator).json()["session_id"]

                    deadline = time.monotonic() + 60
                    while time.monotonic() < deadline:
                        rep = client.get(f"{prefix}/{sid}/report").json()
                        events = rep["session"]["events"]
                        if events and (events[-1]["stage"] == "monitoring" or rep["session"]["status"] == "failed"):
                            break
                        time.sleep(0.1)
                    assert rep["session"]["events"][-1]["stage"] == "monitoring", rep["session"]

                    with live_log.open("ab") as fh:
                        fh.write(stream_rows)

                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        rep = client.get(f"{prefix}/{sid}/report").json()
                        if rep.get("scored") == 14:
                            break
                        time.sleep(0.05)
                    assert rep["scored"] == 14

                    first_cand = next(r["id"] for r in rep["records"] if r["candidate"])
                    tri = client.post(f"{prefix}/{sid}/candidates/{first_cand}/review", headers=operator)
                    assert tri.status_code == 200 and tri.json() == {"verdict": "Unclassified"}

                    assert client.post(f"{prefix}/{sid}/stop", headers=operator).status_code == 200
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        stopped = client.get(f"{prefix}/{sid}/report").json()
                        if stopped["session"]["status"] == "stopped":
                            break
                        time.sleep(0.05)
                    assert stopped["session"]["status"] == "stopped"

                    exported = client.get(f"{prefix}/{sid}/report?after_id=0").json()
                    assert len(exported["records"]) == 14
                    assert exported["reviewed_total"] == 1

                    # Offline reload + batch parity check
                    reloaded = Journal(sessions_dir / "continuous" / sid / "records.sqlite3").view()
                    assert reloaded["records"] == exported["records"]
                    scorer = vmware_research.prepare_monitor(profile)[1]
                    flows = parse_zeek_conn_log(live_log.read_bytes())
                    frame = pd.DataFrame([augment_v1_feature_row(r) for r in extract_zeek_feature_rows(flows)])
                    frame["service"] = frame["service"].fillna(ZEEK_MISSING_CATEGORY_TOKEN)
                    attack, cond = v11.predict(scorer.models, frame, scorer.policy)
                    decisions = v11.decide(attack, cond, scorer.policy["threshold"], scorer.policy["reject"])
                    names = scorer.classes + ["Unknown/Unclassified"]
                    by_uid = {r["uid"]: r for r in exported["records"]}
                    max_diff = float(np.max(np.abs(attack - np.array([by_uid[f["uid"]]["score"] for f in flows]))))
                    assert max_diff <= 1e-12
                    assert all(by_uid[f["uid"]]["predicted_category"] == names[lbl] for f, lbl in zip(flows, decisions))

                    cats = {}
                    for r in exported["records"]:
                        cats[r["predicted_category"]] = cats.get(r["predicted_category"], 0) + 1
                    results[arch] = {
                        "model_version": exported["model"]["model_version"],
                        "architecture": exported["model"]["architecture"],
                        "feature_count": exported["model"]["feature_count"],
                        "selection_sha256": exported["model"]["selection_sha256"],
                        "model_sha256": exported["model"]["model_sha256"],
                        "scored": exported["scored"],
                        "candidates": exported["candidates"],
                        "reviewed_total": exported["reviewed_total"],
                        "duplicates": exported["duplicates"],
                        "unknown_count": sum(1 for r in exported["records"] if r.get("unknown")),
                        "predicted_categories": cats,
                        "vmware_benign_slice_candidates": sum(1 for r in exported["records"] if r["uid"].startswith("CRTVmB") and r["candidate"]),
                        "unique_correlation_groups": len({r["correlation_group"] for r in exported["records"]}),
                        "journal_reload_match": reloaded["records"] == exported["records"],
                        "max_batch_online_difference": max_diff,
                        "median_inference_ms": exported["latency_summary"]["median_inference_ms"],
                        "stop_status": exported["session"]["status"],
                    }
        finally:
            capture.configuration = orig_cfg
            capture.network_preflight = orig_pre
            capture.inspect_guest_sensor_health = orig_hlth
            monitor.guest_source = orig_src
            if orig_dir is None:
                os.environ.pop("DA005_SESSION_DIR", None)
            else:
                os.environ["DA005_SESSION_DIR"] = orig_dir
            for k, v in orig_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    return {
        "mode": "local_fastapi_runtime_real_artifacts",
        "lock_sha256": v11.V11_7_LOCK_SHA256,
        "corpus_manifest_sha256": manifest_sha,
        "stream_composition": {"vmware_benign_heldout_03": 4, "honeypot_5_1": 6, "malware_39_1": 4, "total": 14},
        "models": results,
    }


if __name__ == "__main__":
    summary = verify_runtime()
    out = ROOT / "reports" / "v11_8_runtime_integration.json"
    out.write_bytes(canonical(summary))
    print(json.dumps(summary, indent=2))
