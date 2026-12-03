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
from pydantic import BaseModel, ConfigDict, StrictBool
from triage_zeek_new_log import create_ui_candidate_case
from blue_team_ai.new_log_review import MAX_NEW_LOG_REPORT_BYTES
from blue_team_ai.research_alerts import MAX_RESEARCH_ALERT_BUNDLE_BYTES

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
                            "source": s.get("source", SOURCE), "utc": now, "stage": stage, "details": details or {}})
        if status not in ACTIVE and not s.get("finished_at"):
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
                        s["model_status"] = "not_run"
                        s["model_reason"] = "Tiến trình thu thập đã dừng trước khi hoàn tất."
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
                    old["model_status"] = "not_run"
                    old["model_reason"] = "Phiên trước bị gián đoạn trước khi hoàn tất."
                    self.record(db, old, "failed", "interrupted")
                if old and time.time() - datetime.fromisoformat(old["started_at"]).timestamp() < 60:
                    raise HTTPException(429, "Mỗi phút chỉ được bắt đầu một phiên VMware.")
                sid = uuid4().hex
                s = {"session_id": sid, "source": SOURCE, "started_at": utc(), "finished_at": None,
                     "events": [], "evidence": None, "model_status": "not_run",
                     "model_reason": "Đang thu thập snapshot trước bước chấm điểm.",
                     "scored": 0, "research_candidates": 0, "analyst_confirmed": 0}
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
                if s["status"] == "stopping" or state == "stopped":
                    state, details, evidence = "stopped", {}, None
                    s.update(
                        model_status="not_run",
                        model_reason="Phiên đã dừng trước khi hoàn tất chấm điểm.",
                        scored=0, research_candidates=0, analyst_confirmed=0,
                    )
                elif state == "failed":
                    s.update(
                        model_status="not_run",
                        model_reason="Phiên thất bại trước bước chấm điểm.",
                        scored=0, research_candidates=0, analyst_confirmed=0,
                    )
                elif evidence and evidence.get("research"):
                    r = evidence["research"]
                    s.update(
                        model_status="research_only", model_reason=None,
                        scored=r["scored"], research_candidates=len(r["candidates"]),
                        analyst_confirmed=0,
                    )
                elif evidence and evidence.get("model_status"):
                    s.update(
                        model_status=evidence["model_status"],
                        model_reason=evidence.get("model_reason"),
                        scored=0, research_candidates=0, analyst_confirmed=0,
                    )
                else:
                    s.update(
                        model_status="unvalidated",
                        model_reason="Hồ sơ hiện tại chưa gắn model Zeek đã xác thực.",
                        scored=0, research_candidates=0, analyst_confirmed=0,
                    )
                s["evidence"] = evidence
                self.record(db, s, state, state, details)

    def report(self, sid):
        s = self.read(sid)
        if s["status"] in ACTIVE:
            raise HTTPException(409, "Báo cáo sẽ có sau khi phiên kết thúc.")
        evidence = s["evidence"]
        if evidence:
            try:
                raw = self.checked_file(sid, evidence["file"], evidence["sha256"], capture.MAX_LOG_BYTES)
                if len(raw) != evidence["bytes"]:
                    raise ValueError
                if evidence.get("research"):
                    research = evidence["research"]
                    self.checked_file(sid, "predictions.json", research["report_sha256"], MAX_NEW_LOG_REPORT_BYTES)
                    if research.get("bundle_sha256"):
                        self.checked_file(
                            sid, "research-alerts.json", research["bundle_sha256"],
                            MAX_RESEARCH_ALERT_BUNDLE_BYTES,
                        )
            except (ValueError, OSError) as exc:
                raise HTTPException(409, "Snapshot đã mất hoặc SHA-256 thay đổi.") from exc
        return s

    def checked_file(self, sid, name, digest, limit):
        path = self.root / sid / name
        if Path(name).name != name or path.is_symlink() or path.resolve().parent != self.root / sid:
            raise ValueError("Evidence path changed")
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Evidence digest changed")
        return raw

    def triage(self, sid, index, consent):
        if not all((consent.analyst_confirmed, consent.authorized, consent.new_capture)):
            raise HTTPException(422, "Cần xác nhận nguồn, phân hoạch và việc mở hồ sơ.")
        if type(index) is not int or not 0 <= index < 500:
            raise HTTPException(422, "Chỉ được mở hồ sơ cho dòng đầu tiên trong phạm vi 0..499.")
        s = self.report(sid)
        if s.get("status") != "completed" or s.get("model_status") != "research_only":
            raise HTTPException(409, "Phiên chưa hoàn tất chấm điểm nghiên cứu hợp lệ.")
        e = s.get("evidence") or {}
        research = e.get("research") or {}
        cand = next((row for row in research.get("candidates", []) if row["index"] == index), None)
        if cand is None:
            raise HTTPException(409, "Flow không nằm trong danh sách ứng viên của phiên.")
        try:
            profile = capture.configuration()
            bundle_kwargs = {}
            if research.get("bundle_sha256") and cand.get("alert_ref"):
                bundle_kwargs = {
                    "research_alert_bundle_path": self.root / sid / "research-alerts.json",
                    "expected_research_alert_bundle_sha256": research["bundle_sha256"],
                    "research_alert_ref": cand["alert_ref"],
                }
            case = create_ui_candidate_case(
                db_path=self.root / "review-cases.sqlite3", model_path=profile["model_path"],
                manifest_path=Path(os.environ["DA005_ZEEK_MANIFEST"]), expected_manifest_sha256=research["manifest_sha256"],
                source_data=self.checked_file(sid, e["file"], e["sha256"], capture.MAX_LOG_BYTES),
                report_data=self.checked_file(sid, "predictions.json", research["report_sha256"], MAX_NEW_LOG_REPORT_BYTES),
                expected_log_sha256=e["sha256"], expected_model_sha256=research["model_sha256"],
                lab_cidrs=[profile["cidr"]], record_index=index, analyst_confirmed=True,
                operator_confirmed_authorized=True, operator_confirmed_new_capture=True,
                allow_public_corpus_manifest=(os.environ.get("DA005_MANIFEST_PUBLIC_CORPUS") == "1"),
                **bundle_kwargs,
            )
        except (TypeError, ValueError, KeyError, RuntimeError, OSError, sqlite3.Error) as exc:
            raise HTTPException(409, "Không thể xác minh chứng cứ hoặc lưu hồ sơ SOC.") from exc
        with self.db() as db:
            s = self.fetch(db, sid)
            if not any(
                ev["stage"] == "triage"
                and (ev["details"].get("case_id") == case or ev["details"].get("index") == index)
                for ev in s["events"]
            ):
                s["events"].append({
                    "seq": len(s["events"]) + 1, "session_id": s["session_id"],
                    "source": SOURCE, "utc": utc(), "stage": "triage",
                    "details": {"case_id": case, "index": index, "uid": cand["uid"], "verdict": "Unclassified"},
                })
            s["analyst_confirmed"] = sum(1 for ev in s["events"] if ev["stage"] == "triage")
            db.execute("INSERT INTO sessions VALUES (?,?) ON CONFLICT(id) DO UPDATE SET snapshot=excluded.snapshot",
                       (s["session_id"], json.dumps(s, allow_nan=False)))
            return s


class ReviewConsent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analyst_confirmed: StrictBool
    authorized: StrictBool
    new_capture: StrictBool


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

    @router.post("/{sid}/candidates/{index}/case")
    def create_case(sid: UUID, index: int, consent: ReviewConsent):
        return store().triage(sid.hex, index, consent)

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
