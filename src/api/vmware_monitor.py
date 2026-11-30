"""Loopback controls for passive monitoring of the one pinned guest conn.log."""
import asyncio
import base64
import json
import sqlite3
from contextlib import asynccontextmanager, closing
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query

from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.sensor_health import assess_sensor_health
from . import vmware_capture as capture
from . import vmware_research as research
from .vmware_sessions import ACTIVE, Sessions, local_request, store, utc

HELPER = Path(__file__).resolve().parents[2] / "scripts/guest/read_current_conn.py"


@asynccontextmanager
async def guest_source(profile):
    # Prefer the root-owned least-privilege reader when authorized; otherwise fall
    # back to checked-in incremental reader source over pinned SSH transport.
    script = base64.b64encode(HELPER.read_bytes().replace(b"\r\n", b"\n")).decode("ascii")
    command = (
        "if sudo -n -l /usr/local/sbin/da005-read-zeek-conn </dev/null >/dev/null 2>&1; then "
        "exec sudo -n /usr/local/sbin/da005-read-zeek-conn; "
        "fi; "
        "exec python3 -I -u -c \"import base64;exec(base64.b64decode('" + script + "'))\""
    )
    proc = await asyncio.create_subprocess_exec(*capture.guest_ssh(profile), command,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, limit=128 * 1024)
    try:
        async def poll(cursor):
            proc.stdin.write((json.dumps(cursor) + "\n").encode("ascii"))
            await proc.stdin.drain()
            frame = await asyncio.wait_for(proc.stdout.readline(), timeout=8)
            if not frame:
                raise ConnectionError("Sensor transport closed")
            return json.loads(frame)
        yield poll
    finally:
        if proc.returncode is None:
            proc.stdin.close()
            try:
                await asyncio.wait_for(proc.wait(), timeout=1)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()


class MonitorSessions(Sessions):
    def set_status(self, sid, status, stage, **detail):
        with self.db() as db:
            s = self.fetch(db, sid)
            if s["status"] == "stopping" and status in ACTIVE:
                return
            if s["status"] == "stopping":
                status, stage, detail = "stopped", "stopped", {}
            if s["events"][-1]["stage"] != stage or s["status"] != status:
                self.record(db, s, status, stage, detail)

    def journal(self, sid, *, create=False):
        path = self.root / sid / "records.sqlite3"
        if path.is_symlink() or path.parent.is_symlink() or (not create and not path.is_file()):
            raise ValueError("Session evidence is unavailable")
        return Journal(path)

    def launch(self, sid, tasks):
        profile = capture.configuration()
        lease = self.lease()
        if lease is None:
            raise HTTPException(409, "Một phiên giám sát đang chạy.")
        try:
            with self.db() as db:
                if sid:
                    s = self.fetch(db, sid)
                    if s["status"] in {"stopped", "stopping"}:
                        raise HTTPException(409, "Phiên đã nhận lệnh dừng.")
                    if self.fetch(db)["session_id"] != sid:
                        raise HTTPException(409, "Chỉ tiếp tục phiên gần nhất.")
                    s["finished_at"] = None
                else:
                    old = self.fetch(db)
                    if old and old["status"] in ACTIVE:
                        self.record(db, old, "failed", "interrupted")
                    sid = uuid4().hex
                    (self.root / sid).mkdir(mode=0o700)
                    s = {"session_id": sid, "source": "guest_zeek_incremental", "started_at": utc(),
                         "finished_at": None, "events": []}
                self.journal(sid, create=not s["events"])
                self.record(db, s, "preflight", "start")
            task = asyncio.create_task(self.run(sid, profile, lease))
            tasks.add(task)
            task.add_done_callback(tasks.discard)
            return s
        except BaseException:
            lease.close()
            raise

    async def run(self, sid, profile, lease):
        def stopped():
            return self.read(sid)["status"] == "stopping" or marker()

        with closing(lease):
            try:
                marker = capture.stepwise._make_stop_checker(Path(profile["stop_file"]), Path(profile["output_dir"]))
                prepared = await asyncio.to_thread(research.prepare_monitor, profile)
                if not prepared:
                    raise research.ResearchFailure("missing_model")
                journal = self.journal(sid)
                await asyncio.to_thread(journal.bind, prepared)
                retry = 1
                ever_monitored = False
                while not stopped():
                    try:
                        version = await asyncio.to_thread(capture.network_preflight, profile, snapshot_export=False)
                        async with guest_source(profile) as poll:
                            while not stopped():
                                previous = journal.cursor()
                                frame = await poll(previous)
                                if frame["status"] == "permission_denied":
                                    self.set_status(sid, "failed", "sensor_permission_denied")
                                    return
                                if frame["status"] in {"source_missing", "waiting_header"}:
                                    self.set_status(sid, "running", frame["status"])
                                elif frame["status"] == "ok":
                                    if stopped():
                                        break
                                    if frame["cursor"] != previous:
                                        await asyncio.to_thread(journal.append, previous, frame, profile, prepared)
                                    self.set_status(sid, "running", "monitoring", zeek_version=version)
                                    ever_monitored = True
                                    retry = 1
                                else:
                                    raise ValueError("Sensor refused stream")
                                await asyncio.sleep(0.1 if frame.get("data") else 1)
                    except capture.CaptureFailure:
                        if not ever_monitored:
                            raise
                        self.set_status(sid, "running", "reconnecting")
                        for _ in range(retry):
                            if stopped():
                                break
                            await asyncio.sleep(1)
                        retry = min(15, retry * 2)
                    except (ConnectionError, OSError, asyncio.TimeoutError):
                        self.set_status(sid, "running", "reconnecting")
                        for _ in range(retry):
                            if stopped():
                                break
                            await asyncio.sleep(1)
                        retry = min(15, retry * 2)
                self.set_status(sid, "stopped", "stopped")
            except asyncio.CancelledError:
                self.set_status(sid, "failed", "interrupted")
                raise
            except research.ResearchFailure as exc:
                self.set_status(sid, "failed", exc.status)
            except capture.CaptureFailure:
                self.set_status(sid, "failed", "preflight_failed")
            except sqlite3.Error:
                self.set_status(sid, "failed", "storage_unavailable")
            except Exception:
                self.set_status(sid, "failed", "source_or_evidence_refused")


def monitor_store():
    root = store().root / "continuous"
    if root.is_symlink():
        raise HTTPException(503, "Thư mục giám sát không hợp lệ.")
    root.mkdir(mode=0o700, exist_ok=True)
    return MonitorSessions(root)


def create_monitor_router():
    tasks = set()

    @asynccontextmanager
    async def lifespan(_app):
        yield
        active = list(tasks)
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)

    router = APIRouter(prefix="/api/v1/vmware-monitor", dependencies=[Depends(local_request)], lifespan=lifespan)

    async def launch(sid=None):
        try:
            return monitor_store().launch(sid, tasks)
        except capture.CaptureFailure as exc:
            raise HTTPException(503, str(exc)) from exc

    @router.post("", status_code=202)
    async def start():
        return await launch()

    @router.post("/{sid}/resume", status_code=202)
    async def resume(sid: UUID):
        return await launch(sid.hex)

    @router.post("/{sid}/stop")
    def stop(sid: UUID):
        return monitor_store().stop(sid.hex)

    @router.get("/current")
    def current():
        return monitor_store().read()

    @router.get("/sensor-health")
    async def sensor_health():
        try:
            profile = capture.configuration()
            probe = await asyncio.to_thread(capture.inspect_guest_sensor_health, profile)
        except capture.CaptureFailure as exc:
            raise HTTPException(503, str(exc)) from exc
        recent_raw: list[bytes] = []
        evidence_integrity_ok = True
        try:
            sessions = monitor_store()
            cur = sessions.read()
            if cur:
                journal = sessions.journal(cur["session_id"])
                with journal.db() as db:
                    raw_rows = db.execute(
                        "SELECT r.*, v.reviewed_ns FROM records r LEFT JOIN review v USING(id) ORDER BY r.id DESC LIMIT 50"
                    ).fetchall()
                for row in raw_rows:
                    journal.verify(row)
                    recent_raw.append(row[2])
        except ValueError:
            evidence_integrity_ok = False
        except (HTTPException, sqlite3.Error, OSError):
            pass
        return assess_sensor_health(
            **probe,
            recent_raw_records=recent_raw,
            evidence_integrity_ok=evidence_integrity_ok,
        )

    @router.get("/{sid}/report")
    def report(sid: UUID, after_id: int = Query(0, ge=0, le=2**31-1), candidates: bool = False,
               latest: bool = False, uid: str = Query("", max_length=256)):
        sessions = monitor_store()
        session = sessions.read(sid.hex)
        try:
            return {"session": session, **sessions.journal(sid.hex).view(
                after_id=after_id, candidates=candidates, latest=latest, uid=uid)}
        except (ValueError, sqlite3.Error, OSError) as exc:
            raise HTTPException(409, "Không xác minh được chứng cứ phiên.") from exc

    @router.post("/{sid}/candidates/{index}/review")
    def review(sid: UUID, index: int):
        sessions = monitor_store()
        sessions.read(sid.hex)
        try:
            sessions.journal(sid.hex).review(index)
            return {"verdict": "Unclassified"}
        except (ValueError, sqlite3.Error, OSError, OverflowError) as exc:
            raise HTTPException(409, "Không xác minh được ứng viên.") from exc

    return router
