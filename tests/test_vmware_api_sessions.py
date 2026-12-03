"""Session races and failure boundaries with an isolated journal and no network."""
import hashlib
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from api import vmware_sessions as vm


def wait_terminal(sessions, sid):
    for _ in range(200):
        s = sessions.read(sid)
        if s["status"] not in vm.ACTIVE:
            return s
        time.sleep(0.025)
    pytest.fail("Worker did not finish")


def test_exclusive_start_and_early_repeated_stop(tmp_path):
    entered, release = threading.Event(), threading.Event()

    def gated(folder, publish, stopped):
        entered.set()
        assert release.wait(5)
        assert stopped()
        publish("running", "red", {})

    sessions = vm.Sessions(tmp_path, gated)
    other = vm.Sessions(tmp_path, gated)
    sid = sessions.start()["session_id"]
    try:
        assert entered.wait(3)
        with pytest.raises(HTTPException) as conflict:
            other.start()
        assert conflict.value.status_code == 409
        first = other.stop(sid)
        assert sessions.stop(sid) == first
        assert first["status"] == "stopping"
    finally:
        release.set()
    assert wait_terminal(sessions, sid)["status"] == "stopped"
    report = other.report(sid)
    assert [e["stage"] for e in report["events"]] == ["start", "stop_requested", "stopped"]
    assert sessions.stop(sid) == report


def test_terminal_report_survives_restart_and_checks_evidence(tmp_path):
    def capture(folder, publish, stopped):
        (folder / "conn.log").write_bytes(b"sample")
        return {"file": "conn.log", "sha256": hashlib.sha256(b"sample").hexdigest(), "bytes": 6}

    sessions = vm.Sessions(tmp_path, capture)
    sid = sessions.start()["session_id"]
    assert wait_terminal(sessions, sid)["status"] == "completed"
    reopened = vm.Sessions(tmp_path)
    assert reopened.report(sid)["session_id"] == sid
    (tmp_path / sid / "conn.log").write_bytes(b"change")
    with pytest.raises(HTTPException) as tampered:
        reopened.report(sid)
    assert tampered.value.status_code == 409


def test_interrupted_session_recovered_once(tmp_path):
    sessions = vm.Sessions(tmp_path)
    with sessions.db() as db:
        sessions.record(db, {"session_id": "abc", "events": [], "evidence": None}, "running", "guest")
    assert sessions.read("abc")["status"] == "failed"
    assert len(sessions.report("abc")["events"]) == 2


@pytest.mark.parametrize("error", [RuntimeError("private SSH diagnostics"),
                                  vm.capture.stepwise.fresh_export.ZeekCurrentLogNotReady()])
def test_capture_failure_sanitized(tmp_path, error):
    def failed(*args):
        raise error
    sessions = vm.Sessions(tmp_path, failed)
    s = wait_terminal(sessions, sessions.start()["session_id"])
    assert s["status"] == "failed" and s["evidence"] is None
    assert "private SSH diagnostics" not in str(s)


def test_local_authority_and_sse_report_contract(tmp_path, monkeypatch):
    def capture(folder, publish, stopped):
        publish("running", "red", {"stage_status": "completed", "attempted_probes": 1})
        return None

    sessions = vm.Sessions(tmp_path, capture)
    monkeypatch.setattr(vm, "store", lambda: sessions)
    monkeypatch.setattr(vm.capture, "configuration", lambda: {})
    app = FastAPI()
    app.include_router(vm.create_vmware_router())
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40000)) as client:
        url = "/api/v1/vmware-sessions"
        assert client.get(url + "/readiness").json()["configured"]
        assert client.post(url).status_code == 403
        auth = {"X-DA005-Operator": "1"}
        assert client.post(url, headers={**auth, "Origin": "https://foreign.invalid"}).status_code == 403
        assert client.post(url, headers={**auth, "Host": "foreign.invalid"}).status_code == 403
        started = client.post(url, headers=auth)
        assert started.status_code == 202
        sid = started.json()["session_id"]
        stream = client.get(f"{url}/{sid}/events")
        assert stream.status_code == 200 and "event: snapshot" in stream.text
        assert sid in stream.text
        report = client.get(f"{url}/{sid}/report").json()
        assert report == client.get(url + "/current").json()
        assert report["status"] == "completed" and report["scored"] == 0
        assert report["model_status"] == "unvalidated"
        assert report["analyst_confirmed"] == 0
