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
