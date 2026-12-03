"""Reconcile a STOP export against private read-only SQLite and replay its pinned model."""
import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
from uuid import UUID

from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.features import extract_zeek_features
from blue_team_ai.v11_inference import registered_scorer
from blue_team_ai.zeek import parse_zeek_conn_log
from prepare_iot23_v11 import canonical, sha


def verify(export, sessions, model, pin):
    payload = export.read_bytes()
    report = json.loads(payload)
    session = report["session"]
    sid = UUID(hex=session["session_id"]).hex
    if sid != session["session_id"] or session["status"] != "stopped":
        raise ValueError("Expected canonical stopped monitor session")
    store = sessions / "continuous"
    journal = store / sid / "records.sqlite3"
    scorer = registered_scorer(model, pin)
    uri = (store / "sessions.sqlite3").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        stored, = db.execute("SELECT snapshot FROM sessions WHERE id=?", (sid,)).fetchone()
        if json.loads(stored) != session:
            raise ValueError("Session differs from stopped session store")
    with closing(sqlite3.connect(journal.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("Journal integrity failed")
        rows = db.execute("SELECT r.*, v.reviewed_ns FROM records r LEFT JOIN review v USING(id) ORDER BY r.id")
        categories = Counter()
        maximum, candidates = 0.0, 0
        for raw, record in zip(rows, report["records"], strict=True):
            if Journal.verify(raw) != record or record["model_sha256"] != pin:
                raise ValueError("Export and verified record differ")
            parsed, = parse_zeek_conn_log(raw[2])
            replay = scorer.score(extract_zeek_features(parsed))
            maximum = max(maximum, abs(replay["attack_probability"] - record["score"]))
            if (replay["predicted_attack"] != record["candidate"]
                    or any(record.get(k) != v for k, v in replay["classification"].items())):
                raise ValueError("Replay and live classification differ")
            categories[record["predicted_category"]] += 1
            candidates += int(record["candidate"])
        if (not categories or maximum > 1e-12 or sum(categories.values()) != report["scored"]
                or candidates != report["candidates"]):
            raise ValueError("Live aggregate or score mismatch")
    return {"kind": "authorized_live_benign_technical_verification", "session_status": "stopped",
            "model_sha256": pin, "scored": report["scored"], "candidates": candidates,
            "predicted_categories": categories, "duplicates": report["duplicates"],
            "reviewed": report["reviewed_total"], "latency_summary": report["latency_summary"],
            "browser_export_sha256": sha(payload), "journal_sha256": sha(journal.read_bytes()),
            "journal_integrity": "PASS", "records_match_browser_export": True,
            "offline_replay_max_abs_difference": maximum, "independent_attack_recall": None,
            "independent_event_to_alert_latency_ms": None, "g6": "PENDING_STUDENT_EVIDENCE"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("export", "sessions", "model", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--model-sha256", required=True)
    args = parser.parse_args()
    with threadpool_limits(limits=2):
        result = verify(args.export, args.sessions, args.model, args.model_sha256)
    with args.output.open("xb") as dest:
        dest.write(canonical(result))
