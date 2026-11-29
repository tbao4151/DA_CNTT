"""CLI toolkit for DA005 G6 independent session protocol, blinded export & evaluation.

Subcommands:
- ``init-session``: Create private session protocol + clock-sync check outside Git.
- ``export-blinded``: Verify continuous Journal SQLite and export blinded 2-annotator templates.
- ``evaluate-session``: Verify adjudicated ``final_labels.json`` + Journal and compute
  Precision, Recall, F1, FPR, PR-AUC, Confusion Matrix, and separated detection latency.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from blue_team_ai.g6_experiment_eval import (
    build_session_protocol,
    evaluate_continuous_journal_against_ground_truth,
    export_blinded_journal_annotations,
    journal_binding,
    read_journal_evidence,
)
from blue_team_ai.annotation_agreement import MAX_ANNOTATION_BYTES, _digest, _unique_keys
from blue_team_ai.disagreement_review import MAX_WORKSHEET_BYTES
from blue_team_ai.final_label_verify import verify_finalized_annotation_chain
from blue_team_ai.zeek import parse_zeek_conn_log
from review_zeek_annotation_agreement import _private_file


def _require_private_path(path: Path) -> Path:
    if path.is_symlink():
        raise ValueError("Symlink path refused")
    resolved = path.resolve()
    if resolved.is_relative_to(ROOT):
        raise ValueError("Private evidence directory/file must be outside the Git repository")
    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-session")
    p_init.add_argument("--session-dir", required=True, type=Path)
    p_init.add_argument("--session-id", required=True)
    p_init.add_argument("--experiment-type", required=True, choices=("benign_control", "authorized_security_experiment"))
    p_init.add_argument("--operator-id", required=True)
    p_init.add_argument("--authorized-cidr", required=True)
    p_init.add_argument("--host-utc", required=True)
    p_init.add_argument("--guest-utc", required=True)
    p_init.add_argument("--events-json", type=Path, help="Optional private JSON list of independent events")
    p_init.add_argument("--purpose", choices=("calibration", "acceptance"))

    p_seal = sub.add_parser("seal-session", help="Bind independently recorded events to a stopped monitor session")
    p_seal.add_argument("--protocol", required=True, type=Path)
    p_seal.add_argument("--expected-protocol-sha256", required=True)
    p_seal.add_argument("--journal", required=True, type=Path)
    p_seal.add_argument("--events-json", required=True, type=Path)
    p_seal.add_argument("--output", required=True, type=Path)

    p_exp = sub.add_parser("export-blinded")
    p_exp.add_argument("--journal", required=True, type=Path)
    p_exp.add_argument("--out-dir", required=True, type=Path)

    p_eval = sub.add_parser("evaluate-session")
    p_eval.add_argument("--journal", required=True, type=Path)
    p_eval.add_argument("--final-labels", required=True, type=Path)
    p_eval.add_argument("--expected-labels-sha256", required=True)
    p_eval.add_argument("--protocol", type=Path)
    p_eval.add_argument("--expected-protocol-sha256")
    p_eval.add_argument("--output-report", required=True, type=Path)
    p_eval.add_argument("--compare-models", nargs=2, type=Path, metavar=("V1", "V2"))
    p_eval.add_argument("--review-sha256", nargs=3, metavar=("ANNOTATOR_A", "ANNOTATOR_B", "WORKSHEET"))

    args = parser.parse_args(argv)
    if args.command == "init-session":
        sdir = _require_private_path(args.session_dir)
        sdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        events = []
        if args.events_json is not None:
            ep = _require_private_path(args.events_json)
            events = json.loads(ep.read_text(encoding="utf-8"))
        proto = build_session_protocol(
            session_id=args.session_id,
            experiment_type=args.experiment_type,
            operator_id=args.operator_id,
            authorized_cidr=args.authorized_cidr,
            host_utc=args.host_utc,
            guest_utc=args.guest_utc,
            independent_events=events,
        )
        if args.purpose:
            proto["purpose"] = args.purpose
        out = sdir / "session_protocol.json"
        payload = (json.dumps(proto, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        with out.open("xb") as fh:
            fh.write(payload)
        print(json.dumps({
            "status": "protocol_initialized",
            "protocol_sha256": hashlib.sha256(payload).hexdigest(),
            "within_clock_tolerance": proto["clock_sync"]["within_tolerance"],
        }, indent=2))
        return 0

    if args.command == "seal-session":
        _, raw = _private_file(args.protocol, MAX_ANNOTATION_BYTES)
        pre_sha = _digest(raw, args.expected_protocol_sha256, "pre-session protocol", MAX_ANNOTATION_BYTES)
        pre = json.loads(raw, object_pairs_hook=_unique_keys)
        if pre.get("purpose") not in {"calibration", "acceptance"} or "journal_binding" in pre:
            parser.error("Use the original init-session protocol with predeclared --purpose")
        journal = _require_private_path(args.journal)
        db_path = _require_private_path(journal.parent.parent / "sessions.sqlite3")
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            row = db.execute("SELECT snapshot FROM sessions WHERE id=?", (journal.parent.name,)).fetchone()
        snapshot = json.loads(row[0]) if row else {}
        if (journal.name != "records.sqlite3" or snapshot.get("status") != "stopped"
                or snapshot.get("session_id") != journal.parent.name
                or snapshot.get("source") != "guest_zeek_incremental"):
            parser.error("Expected a stopped live monitoring session and its journal")
        _, event_bytes = _private_file(args.events_json, MAX_ANNOTATION_BYTES)
        events = json.loads(event_bytes, object_pairs_hook=_unique_keys)
        if not isinstance(events, list) or not all(isinstance(e, dict) for e in events):
            parser.error("Independent events must be a JSON array of event objects")
        clock = pre["clock_sync"]
        sealed = build_session_protocol(
            **{k: pre[k] for k in ("session_id", "experiment_type", "operator_id", "authorized_cidr")},
            host_utc=clock["host_utc"], guest_utc=clock["guest_utc"],
            max_allowed_skew_ms=clock["max_allowed_skew_ms"], independent_events=events,
        )
        session_start = datetime.fromisoformat(snapshot["started_at"])
        session_end = datetime.fromisoformat(snapshot["finished_at"])
        if datetime.fromisoformat(clock["host_utc"]) > session_start:
            parser.error("Pre-session host clock observation must precede START")
        if any(datetime.fromisoformat(event["started_at_utc"]) < session_start
               or datetime.fromisoformat(event["ended_at_utc"]) > session_end for event in events):
            parser.error("Independent event falls outside the recorded monitoring session")
        records, conn_bytes = read_journal_evidence(journal)
        if any(rec["cidr"] != pre["authorized_cidr"] for rec in records):
            parser.error("Protocol and monitored scope differ")
        sealed.update(purpose=pre["purpose"], pre_session_protocol_sha256=pre_sha,
                      events_sha256=hashlib.sha256(event_bytes).hexdigest(),
                      monitor_session_id=journal.parent.name, journal_binding=journal_binding(records, conn_bytes))
        payload = (json.dumps(sealed, indent=2, ensure_ascii=False) + "\n").encode()
        with _require_private_path(args.output).open("xb") as fh:
            fh.write(payload)
        print(json.dumps({"sealed_protocol_sha256": hashlib.sha256(payload).hexdigest(),
                          "clock_within_tolerance": sealed["clock_sync"]["within_tolerance"]}))
        return 0

    if args.command == "export-blinded":
        jpath = _require_private_path(args.journal)
        odir = _require_private_path(args.out_dir)
        manifest = export_blinded_journal_annotations(jpath, odir)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.command == "evaluate-session":
        jpath = _require_private_path(args.journal)
        lpath = _require_private_path(args.final_labels)
        _, lbytes = _private_file(lpath, MAX_ANNOTATION_BYTES)
        pbytes = None
        if args.protocol is not None:
            ppath = _require_private_path(args.protocol)
            _, pbytes = _private_file(ppath, MAX_ANNOTATION_BYTES)
        report = evaluate_continuous_journal_against_ground_truth(
            jpath,
            lbytes,
            expected_labels_sha256=args.expected_labels_sha256,
            protocol_bytes=pbytes,
            expected_protocol_sha256=args.expected_protocol_sha256,
        )
        if args.compare_models or args.review_sha256:
            if not pbytes or not args.review_sha256:
                parser.error("Paired assessment requires a sealed protocol and both reviewer pins plus worksheet pin")
            protocol = json.loads(pbytes)
            if (not protocol.get("journal_binding") or protocol.get("monitor_session_id") != jpath.parent.name
                    or protocol.get("purpose") not in {"calibration", "acceptance"}):
                parser.error("Expected a sealed protocol for this monitoring session")
            records, clean = read_journal_evidence(jpath)
            if journal_binding(records, clean) != report["journal_binding"]:
                parser.error("Evidence changed during evaluation")
            inputs = [_private_file(lpath.parent / name, limit)[1] for name, limit in (
                ("annotator_a.json", MAX_ANNOTATION_BYTES), ("annotator_b.json", MAX_ANNOTATION_BYTES),
                ("worksheet.json", MAX_WORKSHEET_BYTES))]
            report["review_chain"] = verify_finalized_annotation_chain(
                clean, *inputs, lbytes, expected_log_sha256=report["journal_binding"]["conn_log_sha256"],
                expected_a_sha256=args.review_sha256[0], expected_b_sha256=args.review_sha256[1],
                expected_worksheet_sha256=args.review_sha256[2], expected_final_sha256=args.expected_labels_sha256,
            )
            if args.compare_models:
                from evaluate_zeek_v8_comparison import compare_flows, load_models, load_protocol, PROTOCOL_SHA
                models = load_models(*[_require_private_path(path) for path in args.compare_models], load_protocol())
                report["paired_offline_replay"] = {
                    "protocol_sha256_lf": PROTOCOL_SHA,
                    "results": compare_flows(parse_zeek_conn_log(clean), json.loads(lbytes)["labels_by_uid"],
                                             models, journal_records=records),
                    "live_score_parity_tolerance": 1e-12,
                    "live_latency_measured_for_replay": False,
                }
        output = _require_private_path(args.output_report) if args.compare_models or args.review_sha256 else args.output_report
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False, allow_nan=False)
            fh.write("\n")
        print(json.dumps({"status": "evaluation_complete", "metrics": report["metrics"]}, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
