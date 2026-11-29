"""Persistent local VMware sessions. A separate SQLite lease follows the worker lifetime."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse

from . import vmware_capture as capture

ACTIVE = {"preflight", "starting", "running", "stopping"}
SOURCE = "vmware_session"


def utc():
    return datetime.now(timezone.utc).isoformat()


class Sessions:
    def __init__(self, root: Path, runner=capture.collect):
        self.root = root
        self.runner = runner
        with self.db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, snapshot TEXT NOT NULL)")

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.root / "sessions.sqlite3", timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def lease(self):
        db = sqlite3.connect(self.root / "capture-lock.sqlite3", timeout=0, check_same_thread=False)
        try:
            db.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as exc:
            db.close()
            if getattr(exc, "sqlite_errorcode", None) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                return None
            raise
        return db

    @staticmethod
    def fetch(db, sid=None):
        row = (db.execute("SELECT snapshot FROM sessions WHERE id=?", (sid,)) if sid else
               db.execute("SELECT snapshot FROM sessions ORDER BY rowid DESC LIMIT 1")).fetchone()
        if sid and row is None:
            raise HTTPException(404, "Không tìm thấy phiên này.")
        return json.loads(row[0]) if row else None

    @staticmethod
    def record(db, s, status, stage, details=None):
        now = utc()
        s["status"] = status
        s["events"].append({"seq": len(s["events"]) + 1, "session_id": s["session_id"],
                            "source": SOURCE, "utc": now, "stage": stage, "details": details or {}})
        if status not in ACTIVE:
            s["finished_at"] = now
        db.execute("INSERT INTO sessions VALUES (?,?) ON CONFLICT(id) DO UPDATE SET snapshot=excluded.snapshot",
                   (s["session_id"], json.dumps(s, allow_nan=False)))

    def read(self, sid=None):
        with self.db() as db:
            s = self.fetch(db, sid)
            if s and s["status"] in ACTIVE:
                lease = self.lease()
                if lease is not None:
                    with closing(lease):
                        self.record(db, s, "failed", "interrupted", {"reason": "Tiến trình thu thập đã dừng."})
            return s

    def start(self):
        lease = self.lease()
        if lease is None:
            raise HTTPException(409, "Một phiên VMware đang chạy.")
        try:
            with self.db() as db:
                old = self.fetch(db)
                if old and old["status"] in ACTIVE:
                    self.record(db, old, "failed", "interrupted")
                if old and time.time() - datetime.fromisoformat(old["started_at"]).timestamp() < 60:
                    raise HTTPException(429, "Mỗi phút chỉ được bắt đầu một phiên VMware.")
                sid = uuid4().hex
                s = {"session_id": sid, "source": SOURCE, "started_at": utc(), "finished_at": None,
                     "events": [], "evidence": None, "model_status": "unvalidated", "scored": 0,
                     "research_candidates": 0, "analyst_confirmed": 0}
                self.record(db, s, "preflight", "start")
            threading.Thread(target=self.work, args=(sid, lease), name="da005-capture", daemon=False).start()
            return s
        except BaseException:
            lease.close()
            raise

    def stop(self, sid):
        self.read(sid)
        with self.db() as db:
            s = self.fetch(db, sid)
            if s["status"] in ACTIVE - {"stopping"}:
                self.record(db, s, "stopping", "stop_requested")
            return s

    def work(self, sid, lease):
        def stopped():
            with self.db() as db:
                return self.fetch(db, sid)["status"] == "stopping"

        def publish(status, stage, details):
            with self.db() as db:
                s = self.fetch(db, sid)
                if s["status"] == "stopping":
                    raise capture.stepwise.stimulus.OperatorStopRequested()
                self.record(db, s, status, stage, details)

        with closing(lease):
            evidence = None
            try:
                directory = self.root / sid
                directory.mkdir(mode=0o700)
                evidence = self.runner(directory, publish, stopped)
                state, details = "completed", {}
            except capture.stepwise.stimulus.OperatorStopRequested:
                state, details = "stopped", {}
            except capture.CaptureFailure as exc:
                state, details = "failed", {"reason": str(exc)}
            except capture.stepwise.IncompleteFreshZeekCorrelation:
                state, details = "failed", {"reason": "Snapshot thiếu UID khớp với lượt kết nối."}
            except capture.stepwise.fresh_export.ZeekCurrentLogNotReady:
                state, details = "failed", {"reason": "Zeek chưa có conn.log hiện hành."}
            except Exception:
                state, details = "failed", {"reason": "Kiểm tra log, khóa phiên và quyền xuất snapshot trên máy chủ."}
            with self.db() as db:
                s = self.fetch(db, sid)
                if s["status"] == "stopping":
                    state, details, evidence = "stopped", {}, None
                s["evidence"] = evidence
                self.record(db, s, state, state, details)

    def report(self, sid):
        s = self.read(sid)
        if s["status"] in ACTIVE:
            raise HTTPException(409, "Báo cáo sẽ có sau khi phiên kết thúc.")
        evidence = s["evidence"]
        if evidence:
            path = self.root / sid / evidence["file"]
            try:
                with path.open("rb") as stream:
                    raw = stream.read(capture.MAX_LOG_BYTES + 1)
                if len(raw) != evidence["bytes"] or hashlib.sha256(raw).hexdigest() != evidence["sha256"]:
                    raise ValueError
            except (ValueError, OSError) as exc:
                raise HTTPException(409, "Snapshot đã mất hoặc SHA-256 thay đổi.") from exc
        return s


def local_request(request: Request):
    origin = request.headers.get("origin")
    if (not request.client or request.client.host not in {"127.0.0.1", "::1"}
        or request.url.hostname not in {"127.0.0.1", "localhost", "::1"}
        or origin not in {None, "http://127.0.0.1:3000", "http://localhost:3000"}
        or (request.method == "POST" and request.headers.get("x-da005-operator") != "1")):
        raise HTTPException(403, "Điều khiển VMware chỉ khả dụng từ bảng điều khiển cục bộ.")


def store():
    value = os.getenv("DA005_SESSION_DIR")
    root = Path(value or ".")
    if (not value or not root.is_absolute() or not root.is_dir() or root.is_symlink()
            or root.resolve().is_relative_to(Path(__file__).resolve().parents[2])):
        raise HTTPException(503, "Chưa cấu hình thư mục lưu phiên riêng tư.")
    return Sessions(root.resolve())


def create_vmware_router():
    router = APIRouter(prefix="/api/v1/vmware-sessions", dependencies=[Depends(local_request)])

    @router.get("/readiness")
    def readiness():
        try:
            store()
            capture.configuration()
        except (capture.CaptureFailure, HTTPException) as exc:
            return {"configured": False, "reason": getattr(exc, "detail", str(exc))}
        return {"configured": True, "reason": "Mạng và Zeek sẽ được kiểm tra khi bắt đầu."}

    @router.post("", status_code=202)
    def start():
        try:
            capture.configuration()
        except capture.CaptureFailure as exc:
            raise HTTPException(503, str(exc)) from exc
        return store().start()

    @router.get("/current")
    def current():
        return store().read()

    @router.get("/{sid}")
    def status(sid: UUID):
        return store().read(sid.hex)

    @router.post("/{sid}/stop")
    def stop(sid: UUID):
        return store().stop(sid.hex)

    @router.get("/{sid}/report")
    def report(sid: UUID):
        return store().report(sid.hex)

    @router.get("/{sid}/events")
    async def events(sid: UUID):
        sessions = store()
        snapshot = await asyncio.to_thread(sessions.read, sid.hex)

        async def updates():
            last = 0
            s = snapshot
            while True:
                if len(s["events"]) != last:
                    last = len(s["events"])
                    yield f"id: {last}\nevent: snapshot\ndata: {json.dumps(s)}\n\n"
                if s["status"] not in ACTIVE:
                    break
                await asyncio.sleep(1)
                s = await asyncio.to_thread(sessions.read, sid.hex)
        return StreamingResponse(updates(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    return router
