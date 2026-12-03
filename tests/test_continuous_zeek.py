"""Synthetic writer, real parser/model/SQLite, no security traffic."""
import time
from contextlib import asynccontextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from test_vmware_scoring_and_triage import _synthetic_private_env, _zeek_conn_log
from api import vmware_monitor as monitor
from api import vmware_research
from blue_team_ai.continuous_zeek import Journal
from guest.read_current_conn import Reader


def append(path, data):
    with path.open("ab") as out:
        out.write(data)


@pytest.fixture
def stream(tmp_path, monkeypatch):
    env = _synthetic_private_env(tmp_path, monkeypatch, threshold=0.000001)
    path = tmp_path / "conn.log"
    header = _zeek_conn_log([])
    rows = env["snapshot_raw"][len(header):].splitlines(keepends=True)
    path.write_bytes(header)
    return env, path, header, rows


def test_restart_rotation_partial_and_atomic_rollback(stream, tmp_path):
    env, path, header, rows = stream
    profile = env["profile"]
    model = vmware_research.prepare(profile)
    db = Journal(tmp_path / "evidence.sqlite3")
    db.bind(model)
    reader = Reader(path)

    def consume():
        before = db.cursor()
        packet = reader.poll(before)
        db.append(before, packet, profile, model)

    append(path, rows[0][:-3])
    consume()
    append(path, rows[0][-3:] + rows[1][:-2])
    consume()
    assert db.view()["scored"] == 0
    reader.close()
    reader = Reader(path)
    db = Journal(db.path)
    db.bind(model)
    append(path, rows[1][-2:])
    consume()
    assert db.view()["scored"] == 1
    before = db.cursor()
    append(path, rows[2] + b"malformed\n")
    with pytest.raises(ValueError):
        consume()
    assert db.cursor() == before and db.view()["scored"] == 1
    reader.close()
    path.rename(tmp_path / "rotated")
    path.write_bytes(header + rows[1] + rows[2])
    consume()
    result = db.view()
    assert (result["scored"], result["duplicates"], result["generation_changes_possible_loss"]) == (2, 1, 1)
    assert result["candidates"] == 2
    db.review(1)
    db.review(1)
    assert db.view()["records"][0]["verdict"] == "Unclassified"
    # Same inode shrinks; consume the replacement from its header.
    path.write_bytes(header + rows[0])
    consume()
    assert db.view()["scored"] == 3
    reader.close()
    with db.db() as conn:
        conn.execute("UPDATE records SET raw=? WHERE id=1", (b"changed",))
    with pytest.raises(ValueError, match="integrity"):
        db.view()


def test_source_absent_and_model_or_scope_failure_preserve_cursor(stream, tmp_path):
    env, path, _, rows = stream
    with pytest.raises(FileNotFoundError):
        Reader(tmp_path / "missing.log").poll(None)
    profile = env["profile"]
    prepared = vmware_research.prepare(profile)
    journal = Journal(tmp_path / "journal")
    journal.bind(prepared)
    reader = Reader(path)
    journal.append(None, reader.poll(None), profile, prepared)
    before = journal.cursor()
    append(path, rows[1])
    packet = reader.poll(before)
    with pytest.raises(ValueError, match="lineage"):
        journal.append(before, packet, {**profile, "expected_model_sha256": "0" * 64}, prepared)
    append(path, rows[2].replace(b"192.168.77.1\t", b"203.0.113.1\t"))
    with pytest.raises(ValueError, match="outside"):
        journal.append(before, reader.poll(before), profile, prepared)
    assert journal.cursor() == before and journal.view()["scored"] == 0
    reader.close()


@pytest.mark.parametrize("threshold,expected", [(0.000001, 1), (0.999999, 0)])
def test_api_monitor_scores_new_rows_and_stops(tmp_path, monkeypatch, threshold, expected):
    env = _synthetic_private_env(tmp_path, monkeypatch, threshold=threshold)
    path = tmp_path / "conn.log"
    header = _zeek_conn_log([])
    path.write_bytes(header)
    monkeypatch.setattr(monitor.capture, "network_preflight", lambda *_a, **_kw: "fixture")

    @asynccontextmanager
    async def source(_profile):
        reader = Reader(path)
        async def poll(cursor):
            return reader.poll(cursor)
        try:
            yield poll
        finally:
            reader.close()

    monkeypatch.setattr(monitor, "guest_source", source)
    app = FastAPI()
    app.include_router(monitor.create_monitor_router())
    prefix = "/api/v1/vmware-monitor"
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40000)) as client:
        operator = {"X-DA005-Operator": "1"}
        assert client.post(prefix).status_code == 403
        response = client.post(prefix, headers=operator)
        assert response.status_code == 202
        sid = response.json()["session_id"]
        url = prefix + "/" + sid
        def until(predicate):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                result = client.get(url + "/report").json()
                if predicate(result):
                    return result
                time.sleep(0.05)
            pytest.fail("monitor did not reach expected state")
        until(lambda r: r["scored"] == 0)
        assert client.post(prefix, headers=operator).status_code == 409
        append(path, env["snapshot_raw"][len(header):].splitlines(keepends=True)[1])
        result = until(lambda r: r["scored"] == 1)
        assert result["candidates"] == expected
        assert result["records"][0]["verdict"] is None
        assert client.post(url + "/candidates/1/review", headers=operator).status_code == (200 if expected else 409)
        assert client.post(url + "/stop", headers=operator).status_code == 200
        until(lambda r: r["session"]["status"] == "stopped")
        assert client.post(url + "/resume", headers=operator).status_code == 409


def test_reader_refuses_cli_args_and_handles_missing_file_on_rotation(tmp_path, monkeypatch):
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, str(monitor.HELPER), "--unexpected"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 64

    path = tmp_path / "conn.log"
    header = _zeek_conn_log([])
    path.write_bytes(header)
    reader = Reader(path)
    first = reader.poll(None)
    assert first["status"] == "ok"
    cursor = first["cursor"]
    # Simulate open-handle rotation gap where current path disappears before reopen
    class _MissingPath:
        def stat(self):
            raise FileNotFoundError()

    monkeypatch.setattr(reader, "path", _MissingPath())
    assert reader.poll(cursor) == {"status": "source_missing"}
    monkeypatch.undo()
    reader.close()
    # Rename old log before writing replacement so Linux filesystems allocate a distinct inode
    path.rename(tmp_path / "rotated-old")
    path.write_bytes(header)
    new_reader = Reader(path)
    try:
        assert new_reader.poll(cursor)["generation_changed"] is True
    finally:
        new_reader.close()


def test_api_monitor_resume_after_permission_denied_and_separated_timings(tmp_path, monkeypatch):
    env = _synthetic_private_env(tmp_path, monkeypatch, threshold=0.000001)
    path = tmp_path / "conn.log"
    header = _zeek_conn_log([])
    path.write_bytes(header)
    monkeypatch.setattr(monitor.capture, "network_preflight", lambda *_a, **_kw: "fixture")

    deny = {"value": True}

    @asynccontextmanager
    async def source(_profile):
        reader = Reader(path)
        async def poll(cursor):
            if deny["value"]:
                return {"status": "permission_denied"}
            return reader.poll(cursor)
        try:
            yield poll
        finally:
            reader.close()

    monkeypatch.setattr(monitor, "guest_source", source)
    app = FastAPI()
    app.include_router(monitor.create_monitor_router())
    prefix = "/api/v1/vmware-monitor"
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40000)) as client:
        operator = {"X-DA005-Operator": "1"}
        sid = client.post(prefix, headers=operator).json()["session_id"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            rep = client.get(f"{prefix}/{sid}/report").json()
            if rep["session"]["status"] == "failed":
                break
            time.sleep(0.05)
        assert rep["session"]["events"][-1]["stage"] == "sensor_permission_denied"

        deny["value"] = False
        resumed = client.post(f"{prefix}/{sid}/resume", headers=operator)
        assert resumed.status_code == 202
        # Wait until live reader attaches to current conn.log EOF before writing live flow
        until_stage = time.monotonic() + 10
        while time.monotonic() < until_stage:
            rep = client.get(f"{prefix}/{sid}/report").json()
            if rep["session"]["events"][-1]["stage"] == "monitoring":
                break
            time.sleep(0.05)
        assert rep["session"]["events"][-1]["stage"] == "monitoring"
        append(path, env["snapshot_raw"][len(header):].splitlines(keepends=True)[1])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            rep = client.get(f"{prefix}/{sid}/report").json()
            if rep.get("scored") == 1:
                break
            time.sleep(0.05)
        assert rep["scored"] == 1
        rec = rep["records"][0]
        assert rec["inference_duration_ms"] >= 0
        assert rec["observed_to_issued_ms"] >= 0
        assert rec["event_start_to_observed_ms"] >= 0
        assert rep["latency_summary"]["excludes_independent_attack_event_clock"] is True
        assert rep["reviewed_total"] == 0
        assert client.post(f"{prefix}/{sid}/stop", headers=operator).status_code == 200
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if client.get(f"{prefix}/{sid}/report").json()["session"]["status"] == "stopped":
                break
            time.sleep(0.05)


def test_api_monitor_survives_transient_capture_failure_after_monitoring(tmp_path, monkeypatch):
    _synthetic_private_env(tmp_path, monkeypatch, threshold=0.000001)
    path = tmp_path / "conn.log"
    path.write_bytes(_zeek_conn_log([]))
    calls = {"n": 0}

    def flaky_preflight(*_a, **_kw):
        calls["n"] += 1
        if calls["n"] == 2:
            raise monitor.capture.CaptureFailure("transient guest ssh blip")
        return "8.0.11"

    monkeypatch.setattr(monitor.capture, "network_preflight", flaky_preflight)

    @asynccontextmanager
    async def source(_profile):
        reader = Reader(path)
        polls = {"n": 0}
        async def poll(cursor):
            polls["n"] += 1
            if calls["n"] == 1 and polls["n"] == 2:
                raise ConnectionError("drop to trigger second preflight")
            return reader.poll(cursor)
        try:
            yield poll
        finally:
            reader.close()

    monkeypatch.setattr(monitor, "guest_source", source)
    app = FastAPI()
    app.include_router(monitor.create_monitor_router())
    prefix = "/api/v1/vmware-monitor"
    with TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 40000)) as client:
        operator = {"X-DA005-Operator": "1"}
        sid = client.post(prefix, headers=operator).json()["session_id"]
        deadline = time.monotonic() + 12
        saw_reconnecting = False
        while time.monotonic() < deadline:
            rep = client.get(f"{prefix}/{sid}/report").json()
            stages = [e["stage"] for e in rep["session"]["events"]]
            if "reconnecting" in stages:
                saw_reconnecting = True
            if saw_reconnecting and calls["n"] >= 3 and stages[-1] == "monitoring":
                break
            time.sleep(0.05)
        assert saw_reconnecting and calls["n"] >= 3 and rep["session"]["status"] == "running"
        assert client.post(f"{prefix}/{sid}/stop", headers=operator).status_code == 200
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if client.get(f"{prefix}/{sid}/report").json()["session"]["status"] == "stopped":
                break
            time.sleep(0.05)
