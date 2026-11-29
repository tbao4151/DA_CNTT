"""Unit and API tests for V6-2 Zeek sensor health and telemetry quality checks."""
from __future__ import annotations

import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from api import vmware_monitor as monitor
from blue_team_ai.sensor_health import assess_sensor_health, combine_zeek_record_frames
from test_vmware_scoring_and_triage import _synthetic_private_env, _zeek_conn_log


def test_assess_sensor_health_classifies_healthy_degraded_and_unhealthy():
    clean_record = (
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\thistory\torig_pkts\tresp_pkts\n"
        b"1700000000.0\tCh1\t10.20.0.1\t50000\t10.20.0.2\t22\ttcp\tssh\t0.3\t200\t300\tSF\tShADadFf\t4\t5\n"
    )
    healthy = assess_sensor_health(
        zeek_running=True,
        zeek_version="8.0.11",
        reader_authorized=True,
        clock_skew_s=0.12,
        ignore_checksums_enabled=True,
        tx_checksumming_on=True,
        recent_raw_records=[clean_record],
    )
    assert healthy["health_status"] == "healthy"
    assert healthy["warnings"] == []
    assert healthy["blockers"] == []
    assert "ignore_checksums" in str(healthy["ignore_checksums_tradeoff"])

    bad_csum = (
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\thistory\torig_pkts\tresp_pkts\n"
        b"1700000000.0\tCb1\t10.20.0.1\t50000\t10.20.0.2\t22\ttcp\t-\t0.1\t0\t0\tOTH\tScADcR\t3\t0\n"
    )
    degraded = assess_sensor_health(
        zeek_running=True,
        zeek_version="8.0.11",
        reader_authorized=True,
        clock_skew_s=3.5,
        ignore_checksums_enabled=False,
        tx_checksumming_on=True,
        recent_raw_records=[bad_csum],
    )
    assert degraded["health_status"] == "degraded"
    assert "zeek_bad_responder_checksum_detected" in degraded["warnings"]
    assert "utc_clock_skew_exceeds_2s" in degraded["warnings"]
    assert "zeek_ignore_checksums_disabled_offload_risk" in degraded["warnings"]

    unhealthy = assess_sensor_health(
        zeek_running=False,
        zeek_version=None,
        reader_authorized=False,
        clock_skew_s=None,
        ignore_checksums_enabled=None,
    )
    assert unhealthy["health_status"] == "unhealthy"
    assert set(unhealthy["blockers"]) == {
        "zeek_daemon_not_running",
        "zeek_version_unavailable",
        "least_privilege_reader_unauthorized",
    }

    assert combine_zeek_record_frames([clean_record, bad_csum]) is not None
    serialized = json.dumps(degraded)
    assert "10.20.0." not in serialized and "Cb1" not in serialized


def test_monitor_sensor_health_endpoint(tmp_path: Path, monkeypatch):
    _synthetic_private_env(tmp_path, monkeypatch, threshold=0.000001)
    monkeypatch.setattr(
        monitor.capture,
        "inspect_guest_sensor_health",
        lambda _profile: {
            "zeek_running": True,
            "zeek_version": "8.0.11",
            "reader_authorized": True,
            "clock_skew_s": 0.25,
            "ignore_checksums_enabled": True,
            "tx_checksumming_on": True,
        },
    )
    app = FastAPI()
    app.include_router(monitor.create_monitor_router())
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40000)) as client:
        res = client.get("/api/v1/vmware-monitor/sensor-health")
        assert res.status_code == 200
        body = res.json()
        assert body["health_status"] == "healthy"
        assert body["zeek_version"] == "8.0.11"
        assert body["reader_authorized"] is True
