"""Transactional per-session evidence and cursor for the fixed Zeek sensor."""
import base64
import hashlib
import json
import re
import sqlite3
import statistics
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone

from .causal_model_artifact import (
    CAUSAL_13_FEATURE_COLUMNS,
    CAUSAL_FEATURE_SCHEMA_VERSION,
    score_causal_zeek_rows,
    validate_causal_zeek_artifact,
)
from .features import LAB_FEATURE_SCHEMA_VERSION, extract_zeek_features
from .flow_identity import flow_identity
from .lab_scope import inspect_zeek_lab_scope
from .model_artifact import score_zeek_research_rows
from .sensor_health import combine_zeek_record_frames, summarize_telemetry_health
from .telemetry_quality import inspect_zeek_declared_types
from .temporal_window import CausalWindowState
from .v11_inference import V11Scorer
from .zeek import parse_zeek_conn_log


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _event_start_ns(iso_utc: str) -> int:
    parsed = datetime.fromisoformat(iso_utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1_000_000_000)


class Journal:
    def __init__(self, path):
        self.path = path
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS state (
                    id INTEGER PRIMARY KEY CHECK(id=1), cursor TEXT, lineage TEXT,
                    changes INTEGER DEFAULT 0, duplicates INTEGER DEFAULT 0, closed INTEGER DEFAULT 0,
                    window_state TEXT
                );
                INSERT OR IGNORE INTO state(id) VALUES(1);
                CREATE TABLE IF NOT EXISTS records (
                    id INTEGER PRIMARY KEY, uid TEXT UNIQUE NOT NULL, raw BLOB NOT NULL,
                    evidence TEXT NOT NULL, sha TEXT NOT NULL, candidate INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS candidates ON records(candidate, id);
                CREATE TABLE IF NOT EXISTS review (
                    id INTEGER PRIMARY KEY REFERENCES records(id), reviewed_ns INTEGER NOT NULL
                );
            """)
            cols = {row[1] for row in db.execute("PRAGMA table_info(state)").fetchall()}
            if "window_state" not in cols:
                db.execute("ALTER TABLE state ADD COLUMN window_state TEXT")

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("PRAGMA max_page_count=65536")
            yield db

    def cursor(self):
        with self.db() as db:
            stored = db.execute("SELECT cursor FROM state").fetchone()[0]
        return json.loads(stored) if stored else None

    def append(self, previous, packet, profile, prepared):
        model, scorer, _, public = prepared
        multiclass = isinstance(scorer, V11Scorer)
        if multiclass and (model != scorer.metadata or model["artifact_sha256"] != profile["expected_model_sha256"]):
            raise ValueError("V11 model lineage mismatch")
        schema_ver = model["feature_schema_version"]
        if schema_ver == CAUSAL_FEATURE_SCHEMA_VERSION:
            validate_causal_zeek_artifact(model)
        elif schema_ver != LAB_FEATURE_SCHEMA_VERSION:
            raise ValueError("Unsupported Zeek model feature schema version")
        lineage = {"model_sha256": profile["expected_model_sha256"], "manifest_sha256": model["input_manifest_sha256"],
                   "feature_version": schema_ver, "threshold": model["selected_threshold"],
                   "origin": "public_corpus_research_domain_shift" if public else "pinned_lab_manifest",
                   "cidr": profile["cidr"],
                   **({key: model[key] for key in ("model_version", "model_maturity", "taxonomy_version",
                                                    "selection_sha256", "architecture", "feature_count")
                       if key in model} if multiclass else {}),
                   **({"model_maturity": model["model_maturity"]} if schema_ver == CAUSAL_FEATURE_SCHEMA_VERSION else {})}
        header = base64.b64decode(packet["header"], validate=True)
        raw = base64.b64decode(packet["data"], validate=True)
        after = packet["cursor"]
        if (len(header) > 16384 or len(raw) > 65536 or not header.endswith(b"\n")
                or (raw and not raw.endswith(b"\n")) or packet["start"] < 0
                or after["offset"] != packet["start"] + len(raw)
                or not after["generation"].endswith(":" + digest(header))):
            raise ValueError("Invalid sensor frame")
        inspect_zeek_declared_types(header)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            cursor, pinned, closed, raw_win_state = db.execute(
                "SELECT cursor,lineage,closed,window_state FROM state"
            ).fetchone()
            if (json.loads(cursor) if cursor else None) != previous:
                raise ValueError("Stale cursor")
            if pinned and pinned != encode(lineage):
                raise ValueError("Model lineage changed within session")
            causal_state = None
            if schema_ver == CAUSAL_FEATURE_SCHEMA_VERSION:
                causal_state = (
                    CausalWindowState.from_state(json.loads(raw_win_state))
                    if raw_win_state
                    else CausalWindowState(window_seconds=float(model["window_seconds"]))
                )
            if packet["generation_changed"]:
                closed = False
            duplicates = 0
            offset = packet["start"]
            for physical in raw.split(b"\n")[:-1]:
                line = physical + b"\n"
                if closed:
                    raise ValueError("Content following Zeek close")
                if re.fullmatch(rb"#close\t\d{4}(?:-\d{2}){5}\n", line):
                    closed = True
                    continue
                if not physical or physical.startswith(b"#") or any(c in physical for c in (b"\r", b"\x0b", b"\x0c")):
                    raise ValueError("Invalid record boundary")
                source = header + line
                flow, = parse_zeek_conn_log(source, max_records=1)
                inspect_zeek_lab_scope(source, [profile["cidr"]])
                if flow_identity(flow)[1:] in self.excluded:
                    raise ValueError("Partition reuse")
                features = extract_zeek_features(flow)
                existing = db.execute("SELECT raw FROM records WHERE uid=?", (flow["uid"],)).fetchone()
                if existing:
                    if existing[0] != source:
                        prior = parse_zeek_conn_log(existing[0])[0]
                        if (existing[0].rsplit(b"\n", 2)[-2] != physical or
                                any(prior[key] != flow[key] for key in flow if key != "source_sha256")):
                            raise ValueError("Conflicting UID")
                    duplicates += 1
                else:
                    received = time.time_ns()
                    out_of_order = False
                    if multiclass:
                        started = time.perf_counter_ns()
                        result = scorer.score(features)
                        elapsed = time.perf_counter_ns() - started
                    elif schema_ver == CAUSAL_FEATURE_SCHEMA_VERSION:
                        assert causal_state is not None
                        win_feats = causal_state.observe(flow)
                        out_of_order = causal_state.last_out_of_order
                        causal_row = {k: v for k, v in {**features, **win_feats}.items() if k in CAUSAL_13_FEATURE_COLUMNS}
                        started = time.perf_counter_ns()
                        result, = score_causal_zeek_rows(model, [causal_row])
                        elapsed = time.perf_counter_ns() - started
                    else:
                        started = time.perf_counter_ns()
                        result, = score_zeek_research_rows(model, [features])
                        elapsed = time.perf_counter_ns() - started
                    issued = time.time_ns()
                    observed = int(packet["observed_ns"])
                    event_ns = _event_start_ns(flow["event_time_utc"])
                    evidence = encode({**lineage, "uid": flow["uid"], "event_start": flow["event_time_utc"],
                                       "source_sha256": digest(source), "offset": offset,
                                       "generation": after["generation"], "observed_ns": str(observed),
                                       "processing_ns": str(received), "inference_duration_ns": elapsed,
                                       "inference_duration_ms": round(elapsed / 1_000_000, 4),
                                       "event_start_to_observed_ms": round(max(0, observed - event_ns) / 1_000_000, 3),
                                       "observed_to_issued_ms": round(max(0, issued - observed) / 1_000_000, 3),
                                       "issued_ns": str(issued), "score": result["attack_probability"],
                                       **result.get("classification", {}),
                                       "correlation_group": digest(encode([flow["src_ip"], flow["dst_ip"],
                                           observed // 60_000_000_000]).encode()),
                                       **({"out_of_order_event": out_of_order} if schema_ver == CAUSAL_FEATURE_SCHEMA_VERSION else {}),
                                       "candidate": result["predicted_attack"]})
                    db.execute("INSERT INTO records(uid,raw,evidence,sha,candidate) VALUES(?,?,?,?,?)",
                               (flow["uid"], source, evidence, digest(evidence.encode()), result["predicted_attack"]))
                offset += len(line)
            next_win_state = encode(causal_state.to_state()) if causal_state is not None else raw_win_state
            db.execute(
                "UPDATE state SET cursor=?,lineage=?,changes=changes+?,duplicates=duplicates+?,closed=?,window_state=?",
                (encode(after), encode(lineage), packet["generation_changed"], duplicates, closed, next_win_state),
            )

    def bind(self, prepared):
        model, dataset, captures, _ = prepared
        if isinstance(dataset, V11Scorer):
            self.excluded = captures
            return
        for split in ("train", "validation"):
            expected = {r["source_sha256"] for r in dataset.provenance[split]}
            if expected != set(model[split + "_source_sha256"]):
                raise ValueError("Declared model sources differ")
        self.excluded = {flow_identity(f)[1:] for c in captures for f in parse_zeek_conn_log(c["log_bytes"])}

    @staticmethod
    def verify(row):
        index, uid, raw, evidence, sha, candidate, reviewed = row
        value = json.loads(evidence)
        if (digest(evidence.encode()) != sha or digest(raw) != value["source_sha256"]
                or uid != value["uid"] or candidate != value["candidate"]):
            raise ValueError("Evidence integrity check failed")
        return {**value, "id": index, "sha256": sha, "reviewed_ns": str(reviewed) if reviewed else None,
                "verdict": "Unclassified" if reviewed is not None else None}

    def view(self, *, after_id=0, candidates=False, limit=50, latest=False, uid=""):
        with self.db() as db:
            db.execute("BEGIN")
            cursor, lineage, changes, duplicates, win_state = db.execute(
                "SELECT cursor,lineage,changes,duplicates,window_state FROM state").fetchone()
            total, alerts = db.execute("SELECT COUNT(*),COALESCE(SUM(candidate),0) FROM records").fetchone()
            reviewed_total = db.execute("SELECT COUNT(*) FROM review").fetchone()[0]
            order = "DESC" if latest else "ASC"
            rows = db.execute(f"""SELECT r.*, v.reviewed_ns FROM records r LEFT JOIN review v USING(id)
                WHERE r.id>? AND r.candidate>=? AND (?='' OR r.uid=?) ORDER BY r.id {order} LIMIT ?""",
                (after_id, int(candidates), uid, uid, limit)).fetchall()
            verified = [self.verify(row) for row in rows]
            merged = combine_zeek_record_frames([row[2] for row in rows])
            telemetry_health = summarize_telemetry_health(merged) if merged is not None else None
            win_obj = json.loads(win_state) if win_state else None
            window_state_summary = (
                {
                    "tracked_hosts": len(win_obj.get("hosts", {})),
                    "buffered_flows": sum(len(v.get("rows", [])) for v in win_obj.get("hosts", {}).values()),
                    "out_of_order_count": int(win_obj.get("out_of_order_count", 0)),
                    "state_bytes": len(win_state.encode("utf-8")),
                }
                if isinstance(win_obj, dict)
                else None
            )
            inf_vals = [float(r["inference_duration_ms"]) for r in verified if "inference_duration_ms" in r]
            proc_vals = [float(r["observed_to_issued_ms"]) for r in verified if "observed_to_issued_ms" in r]
            latency_summary = {
                "sample_count": len(inf_vals),
                "median_inference_ms": round(statistics.median(inf_vals), 4) if inf_vals else None,
                "max_inference_ms": round(max(inf_vals), 4) if inf_vals else None,
                "median_observed_to_issued_ms": round(statistics.median(proc_vals), 3) if proc_vals else None,
                "excludes_independent_attack_event_clock": True,
            }
            return {"cursor": json.loads(cursor) if cursor else None, "model": json.loads(lineage) if lineage else None,
                    "scored": total if lineage else None, "candidates": alerts if lineage else None,
                    "reviewed_total": reviewed_total if lineage else None,
                    "generation_changes_possible_loss": changes, "duplicates": duplicates,
                    "window_state_summary": window_state_summary,
                    "telemetry_health": telemetry_health,
                    "latency_summary": latency_summary,
                    "records": verified}

    def review(self, index):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT r.*,v.reviewed_ns FROM records r LEFT JOIN review v USING(id) WHERE r.id=?",
                             (index,)).fetchone()
            if not row or not self.verify(row)["candidate"]:
                raise ValueError("Candidate required")
            db.execute("INSERT OR IGNORE INTO review VALUES(?,?)", (index, time.time_ns()))
