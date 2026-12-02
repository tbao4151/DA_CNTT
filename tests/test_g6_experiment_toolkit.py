"""Tests for V5-3 G6 session protocol, blinded 2-annotator export & post-session evaluator."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from api import vmware_research
from blue_team_ai.adjudicated_labels import finalize_private_adjudication
from blue_team_ai.annotation_agreement import review_zeek_annotator_agreement
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.disagreement_review import build_private_disagreement_template
from blue_team_ai.g6_experiment_eval import (
    build_session_protocol,
    evaluate_continuous_journal_against_ground_truth,
    export_blinded_journal_annotations,
)
from guest.read_current_conn import Reader
from test_vmware_scoring_and_triage import _synthetic_private_env, _zeek_conn_log


def test_g6_full_blinded_adjudication_and_separated_detection_latency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    env = _synthetic_private_env(tmp_path, monkeypatch, threshold=0.000001)
    profile = env["profile"]
    prepared = vmware_research.prepare(profile)

    conn_path = tmp_path / "conn.log"
    header = _zeek_conn_log([])
    rows = env["snapshot_raw"][len(header):].splitlines(keepends=True)
    assert len(rows) >= 2
    conn_path.write_bytes(header + rows[0] + rows[1])

    journal_path = tmp_path / "records.sqlite3"
    journal = Journal(journal_path)
    journal.bind(prepared)
    reader = Reader(conn_path)
    journal.append(None, reader.poll(None), profile, prepared)  # seek EOF
    reader.close()

    # Start fresh file and ingest rows incrementally as live session
    live_path = tmp_path / "live.log"
    live_path.write_bytes(header)
    live_journal = Journal(tmp_path / "live-records.sqlite3")
    live_journal.bind(prepared)
    r2 = Reader(live_path)
    live_journal.append(None, r2.poll(None), profile, prepared)
    with live_path.open("ab") as fh:
        fh.write(rows[0] + rows[1])
    live_journal.append(live_journal.cursor(), r2.poll(live_journal.cursor()), profile, prepared)
    r2.close()

    export_dir = tmp_path / "blinded-export"
    manifest = export_blinded_journal_annotations(live_journal.path, export_dir)
    assert manifest["ai_predictions_excluded"] is True
    assert manifest["labels_prepopulated"] is False
    assert manifest["flow_count"] == 2

    # Assert zero AI prediction fields leak into blinded export artifacts
    for fname in ("conn.log", "annotator_a.json", "annotator_b.json", "blinded_export_manifest.json"):
        text = (export_dir / fname).read_text(encoding="utf-8")
        for forbidden in ("score", "attack_probability", "predicted_attack", "candidate", "Unclassified"):
            assert forbidden not in text

    # Independent annotator evaluation should refuse null labels first
    raw_a = json.loads((export_dir / "annotator_a.json").read_text(encoding="utf-8"))
    raw_a_bytes = (export_dir / "annotator_a.json").read_bytes()
    with pytest.raises(ValueError, match="binary integer"):
        evaluate_continuous_journal_against_ground_truth(
            live_journal.path,
            raw_a_bytes,
            expected_labels_sha256=hashlib.sha256(raw_a_bytes).hexdigest(),
        )

    # Simulate 2 independent human annotators (with 1 agreement, 1 disagreement)
    uids = list(raw_a["labels_by_uid"].keys())
    ann_a = {"source_sha256": raw_a["source_sha256"], "labels_by_uid": {uids[0]: 0, uids[1]: 1}}
    ann_b = {"source_sha256": raw_a["source_sha256"], "labels_by_uid": {uids[0]: 0, uids[1]: 0}}
    a_bytes = json.dumps(ann_a).encode("utf-8")
    b_bytes = json.dumps(ann_b).encode("utf-8")
    log_bytes = (export_dir / "conn.log").read_bytes()
    log_sha = manifest["conn_log_sha256"]
    a_sha = hashlib.sha256(a_bytes).hexdigest()
    b_sha = hashlib.sha256(b_bytes).hexdigest()

    agreement = review_zeek_annotator_agreement(
        log_bytes, a_bytes, b_bytes,
        expected_log_sha256=log_sha, expected_a_sha256=a_sha, expected_b_sha256=b_sha,
    )
    assert agreement["disagreement_count"] == 1

    ws = build_private_disagreement_template(
        log_bytes, a_bytes, b_bytes,
        expected_log_sha256=log_sha, expected_a_sha256=a_sha, expected_b_sha256=b_sha,
    )
    ws["disagreements_by_uid"][uids[1]]["adjudicated_label"] = 1
    ws["disagreements_by_uid"][uids[1]]["evidence_reference"] = "operator_session_01_verified_event"
    ws_bytes = json.dumps(ws).encode("utf-8")
    ws_sha = hashlib.sha256(ws_bytes).hexdigest()

    final_doc = finalize_private_adjudication(
        log_bytes, a_bytes, b_bytes, ws_bytes,
        expected_log_sha256=log_sha, expected_a_sha256=a_sha, expected_b_sha256=b_sha, expected_worksheet_sha256=ws_sha,
    )
    final_bytes = json.dumps(final_doc).encode("utf-8")
    final_sha = hashlib.sha256(final_bytes).hexdigest()

    # Build independent session protocol explicitly linked by UID (started 5s before issued_ns)
    first_issued_ns = int(live_journal.view()["records"][1]["issued_ns"])
    event_start_iso = datetime.fromtimestamp((first_issued_ns - 5_000_000_000) / 1e9, tz=timezone.utc).isoformat()
    event_end_iso = datetime.fromtimestamp(first_issued_ns / 1e9, tz=timezone.utc).isoformat()
    proto = build_session_protocol(
        session_id="g6-synth-01",
        experiment_type="authorized_security_experiment",
        operator_id="operator_student_a",
        authorized_cidr=profile["cidr"],
        host_utc="2026-11-29T10:00:00+00:00",
        guest_utc="2026-11-29T10:00:00.250000+00:00",
        independent_events=[{
            "event_id": "evt-01",
            "category": "authorized_probe",
            "started_at_utc": event_start_iso,
            "ended_at_utc": event_end_iso,
            "linked_uids": [uids[1]],
        }],
    )
    assert proto["clock_sync"]["within_tolerance"] is True
    assert proto["labels_isolated_from_detector"] is True
    proto_bytes = json.dumps(proto).encode("utf-8")
    proto_sha = hashlib.sha256(proto_bytes).hexdigest()

    # Without protocol -> detection latency must remain NOT_MEASURED
    no_proto_eval = evaluate_continuous_journal_against_ground_truth(
        live_journal.path, final_bytes, expected_labels_sha256=final_sha,
    )
    assert no_proto_eval["timing_breakdown_ms"]["independent_detection_latency_ms"] is None
    assert no_proto_eval["timing_breakdown_ms"]["detection_latency_status"] == "NOT_MEASURED_NO_INDEPENDENT_EVENT_CLOCK"

    # With protocol -> measures exact confusion counts and linked detection latency
    preds = [bool(r["candidate"]) for r in live_journal.view()["records"]]
    expected_tp = int(preds[1] is True)
    expected_fp = int(preds[0] is True)
    expected_tn = int(preds[0] is False)
    expected_fn = int(preds[1] is False)
    ev = evaluate_continuous_journal_against_ground_truth(
        live_journal.path,
        final_bytes,
        expected_labels_sha256=final_sha,
        protocol_bytes=proto_bytes,
        expected_protocol_sha256=proto_sha,
    )
    assert ev["confusion_matrix"] == {
        "tp": expected_tp, "fp": expected_fp,
        "tn": expected_tn, "fn": expected_fn, "support": 2,
    }
    assert ev["metrics"]["recall"] == (1.0 if expected_tp else 0.0)
    assert ev["ground_truth_auto_confirmed"] is False
    assert ev["detector_received_labels"] is False
    assert ev["timing_breakdown_ms"]["detection_latency_status"] == "MEASURED_AGAINST_LINKED_PROTOCOL_EVENT"
    assert ev["timing_breakdown_ms"]["matched_tp_alerts_for_latency"] == 1
    assert ev["timing_breakdown_ms"]["unlinked_tp_alerts_excluded_from_latency"] == 0
    assert ev["timing_breakdown_ms"]["independent_detection_latency_ms"]["median"] >= 4900.0

    # Unrelated linked UID excludes positive alerts from polluting detection latency
    unlinked_proto = build_session_protocol(
        session_id="g6-synth-unlinked",
        experiment_type="authorized_security_experiment",
        operator_id="operator_student_a",
        authorized_cidr=profile["cidr"],
        host_utc="2026-11-29T10:00:00+00:00",
        guest_utc="2026-11-29T10:00:00+00:00",
        independent_events=[{
            "event_id": "evt-unrelated",
            "category": "authorized_probe",
            "started_at_utc": event_start_iso,
            "ended_at_utc": event_end_iso,
            "linked_uids": ["Cunrelated999"],
        }],
    )
    unlinked_bytes = json.dumps(unlinked_proto).encode("utf-8")
    ev_unlinked = evaluate_continuous_journal_against_ground_truth(
        live_journal.path,
        final_bytes,
        expected_labels_sha256=final_sha,
        protocol_bytes=unlinked_bytes,
        expected_protocol_sha256=hashlib.sha256(unlinked_bytes).hexdigest(),
    )
    assert ev_unlinked["timing_breakdown_ms"]["independent_detection_latency_ms"] is None
    assert ev_unlinked["timing_breakdown_ms"]["unlinked_tp_alerts_excluded_from_latency"] == 1
    assert ev_unlinked["timing_breakdown_ms"]["detection_latency_status"] == "NOT_MEASURED_NO_MATCHED_TP_LINK"

    # Also test linked_correlation_groups linkage priority
    rec_cg = str(live_journal.view()["records"][1]["correlation_group"])
    cg_proto = build_session_protocol(
        session_id="g6-synth-cg",
        experiment_type="authorized_security_experiment",
        operator_id="operator_student_a",
        authorized_cidr=profile["cidr"],
        host_utc="2026-11-29T10:00:00+00:00",
        guest_utc="2026-11-29T10:00:00+00:00",
        independent_events=[{
            "event_id": "evt-cg",
            "category": "authorized_probe",
            "started_at_utc": event_start_iso,
            "ended_at_utc": event_end_iso,
            "linked_correlation_groups": [rec_cg],
        }],
    )
    cg_bytes = json.dumps(cg_proto).encode("utf-8")
    ev_cg = evaluate_continuous_journal_against_ground_truth(
        live_journal.path,
        final_bytes,
        expected_labels_sha256=final_sha,
        protocol_bytes=cg_bytes,
        expected_protocol_sha256=hashlib.sha256(cg_bytes).hexdigest(),
    )
    assert ev_cg["timing_breakdown_ms"]["detection_latency_status"] == "MEASURED_AGAINST_LINKED_PROTOCOL_EVENT"
    assert ev_cg["timing_breakdown_ms"]["matched_tp_alerts_for_latency"] == 1

    # Full CLI subprocess chain check (outside repo tmp_path)
    import subprocess
    cli_dir = tmp_path / "cli-chain"
    cli_report = tmp_path / "cli-eval-report.json"
    init_res = subprocess.run([
        sys.executable, str(ROOT / "scripts" / "g6_experiment_toolkit.py"), "init-session",
        "--session-dir", str(cli_dir), "--session-id", "g6-cli-01",
        "--experiment-type", "authorized_security_experiment",
        "--operator-id", "student_a", "--authorized-cidr", profile["cidr"],
        "--host-utc", "2026-11-29T10:00:00+00:00", "--guest-utc", "2026-11-29T10:00:00.100000+00:00",
    ], capture_output=True, text=True, check=True)
    assert json.loads(init_res.stdout)["status"] == "protocol_initialized"
    exp_dir = cli_dir / "blinded"
    exp_res = subprocess.run([
        sys.executable, str(ROOT / "scripts" / "g6_experiment_toolkit.py"), "export-blinded",
        "--journal", str(live_journal.path), "--out-dir", str(exp_dir),
    ], capture_output=True, text=True, check=True)
    exp_meta = json.loads(exp_res.stdout)
    (exp_dir / "annotator_a.json").write_bytes(a_bytes)
    (exp_dir / "annotator_b.json").write_bytes(b_bytes)
    a_cli_sha = hashlib.sha256((exp_dir / "annotator_a.json").read_bytes()).hexdigest()
    b_cli_sha = hashlib.sha256((exp_dir / "annotator_b.json").read_bytes()).hexdigest()
    subprocess.run([
        sys.executable, str(ROOT / "scripts" / "review_zeek_annotation_agreement.py"),
        "--log", str(exp_dir / "conn.log"),
        "--annotation-a", str(exp_dir / "annotator_a.json"),
        "--annotation-b", str(exp_dir / "annotator_b.json"),
        "--expected-log-sha256", exp_meta["conn_log_sha256"],
        "--expected-a-sha256", a_cli_sha,
        "--expected-b-sha256", b_cli_sha,
        "--output", str(exp_dir / "agreement.json"),
    ], capture_output=True, text=True, check=True)
    subprocess.run([
        sys.executable, str(ROOT / "scripts" / "prepare_zeek_disagreements.py"),
        "--log", str(exp_dir / "conn.log"),
        "--annotation-a", str(exp_dir / "annotator_a.json"),
        "--annotation-b", str(exp_dir / "annotator_b.json"),
        "--expected-log-sha256", exp_meta["conn_log_sha256"],
        "--expected-a-sha256", a_cli_sha,
        "--expected-b-sha256", b_cli_sha,
        "--output", str(exp_dir / "worksheet.json"),
        "--acknowledge-private-uids",
    ], capture_output=True, text=True, check=True)
    ws_obj = json.loads((exp_dir / "worksheet.json").read_text(encoding="utf-8"))
    ws_obj["disagreements_by_uid"][uids[1]]["adjudicated_label"] = 1
    ws_obj["disagreements_by_uid"][uids[1]]["evidence_reference"] = "cli_verified_event"
    (exp_dir / "worksheet.json").write_text(json.dumps(ws_obj), encoding="utf-8")
    ws_cli_sha = hashlib.sha256((exp_dir / "worksheet.json").read_bytes()).hexdigest()
    subprocess.run([
        sys.executable, str(ROOT / "scripts" / "finalize_zeek_adjudication.py"),
        "--log", str(exp_dir / "conn.log"),
        "--annotation-a", str(exp_dir / "annotator_a.json"),
        "--annotation-b", str(exp_dir / "annotator_b.json"),
        "--worksheet", str(exp_dir / "worksheet.json"),
        "--expected-log-sha256", exp_meta["conn_log_sha256"],
        "--expected-a-sha256", a_cli_sha,
        "--expected-b-sha256", b_cli_sha,
        "--expected-worksheet-sha256", ws_cli_sha,
        "--output", str(exp_dir / "final_labels.json"),
        "--confirm-manual-evidence-review",
    ], capture_output=True, text=True, check=True)
    fin_cli_sha = hashlib.sha256((exp_dir / "final_labels.json").read_bytes()).hexdigest()
    subprocess.run([
        sys.executable, str(ROOT / "scripts" / "verify_zeek_final_labels.py"),
        "--log", str(exp_dir / "conn.log"),
        "--annotation-a", str(exp_dir / "annotator_a.json"),
        "--annotation-b", str(exp_dir / "annotator_b.json"),
        "--worksheet", str(exp_dir / "worksheet.json"),
        "--final-annotation", str(exp_dir / "final_labels.json"),
        "--expected-log-sha256", exp_meta["conn_log_sha256"],
        "--expected-a-sha256", a_cli_sha,
        "--expected-b-sha256", b_cli_sha,
        "--expected-worksheet-sha256", ws_cli_sha,
        "--expected-final-sha256", fin_cli_sha,
    ], capture_output=True, text=True, check=True)
    (cli_dir / "session_protocol.json").write_bytes(proto_bytes)
    eval_res = subprocess.run([
        sys.executable, str(ROOT / "scripts" / "g6_experiment_toolkit.py"), "evaluate-session",
        "--journal", str(live_journal.path),
        "--final-labels", str(exp_dir / "final_labels.json"),
        "--expected-labels-sha256", fin_cli_sha,
        "--protocol", str(cli_dir / "session_protocol.json"),
        "--expected-protocol-sha256", proto_sha,
        "--output-report", str(cli_report),
    ], capture_output=True, text=True, check=True)
    assert json.loads(eval_res.stdout)["status"] == "evaluation_complete"
    assert json.loads(cli_report.read_text(encoding="utf-8"))["metrics"]["recall"] == 1.0

    # Matching UIDs alone cannot bind adjudication to the journal's flow evidence.
    wrong_source = json.dumps({**final_doc, "source_sha256": "0" * 64}).encode()
    with pytest.raises(ValueError, match="different blinded source"):
        evaluate_continuous_journal_against_ground_truth(
            live_journal.path, wrong_source, expected_labels_sha256=hashlib.sha256(wrong_source).hexdigest(),
        )
    with pytest.raises(FileExistsError):
        export_blinded_journal_annotations(live_journal.path, exp_dir)
    assert (exp_dir / "annotator_b.json").read_bytes() == b_bytes

    def evaluate_protocol(document):
        content = json.dumps(document).encode()
        return evaluate_continuous_journal_against_ground_truth(
            live_journal.path, final_bytes, expected_labels_sha256=final_sha,
            protocol_bytes=content, expected_protocol_sha256=hashlib.sha256(content).hexdigest(),
        )

    bad_clock = {**proto["clock_sync"], "guest_utc": "2026-11-29T10:00:05Z"}
    timing = evaluate_protocol({**proto, "clock_sync": bad_clock})["timing_breakdown_ms"]
    assert timing["detection_latency_status"] == "NOT_MEASURED_CLOCK_SKEW"
    assert timing["event_to_first_linked_alert_ms"] is None
    duplicate_link = {**proto["independent_events"][0], "event_id": "second-event"}
    ambiguous = evaluate_protocol({**proto, "independent_events": [*proto["independent_events"], duplicate_link]})
    assert ambiguous["independent_event_count"] == 2
    assert ambiguous["timing_breakdown_ms"]["linked_independent_events"] == 0
    assert ev["timing_breakdown_ms"]["event_to_first_linked_alert_ms"]["count"] == 1

    # Synthetic stopped-session metadata exercises the V8 sealed assessment path.
    import shutil
    import sqlite3
    from g6_experiment_toolkit import main as toolkit
    prep_dir = tmp_path / "protocol"
    toolkit(["init-session", "--session-dir", str(prep_dir), "--session-id", "synthetic-seal",
             "--purpose", "acceptance", "--experiment-type", "authorized_security_experiment",
             "--operator-id", "fixture", "--authorized-cidr", profile["cidr"],
             "--host-utc", event_start_iso, "--guest-utc", event_start_iso])
    monitor = tmp_path / "continuous" / "synthetic-monitor"
    monitor.mkdir(parents=True)
    cloned = monitor / "records.sqlite3"
    shutil.copyfile(live_journal.path, cloned)
    with sqlite3.connect(monitor.parent / "sessions.sqlite3") as db:
        db.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, snapshot TEXT)")
        snapshot = dict(session_id=monitor.name, source="guest_zeek_incremental", status="stopped",
                        started_at=event_start_iso, finished_at=event_end_iso)
        db.execute("INSERT INTO sessions VALUES (?, ?)", (monitor.name, json.dumps(snapshot)))
    events_path = prep_dir / "events.json"
    events_path.write_text(json.dumps(proto["independent_events"]))
    def file_sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()
    pre = prep_dir / "session_protocol.json"
    seal = prep_dir / "sealed.json"
    toolkit(["seal-session", "--protocol", str(pre), "--expected-protocol-sha256", file_sha(pre),
             "--journal", str(cloned), "--events-json", str(events_path), "--output", str(seal)])
    sealed_report = prep_dir / "report.json"
    with pytest.raises(SystemExit):
        toolkit(["evaluate-session", "--journal", str(cloned), "--protocol", str(seal),
                 "--expected-protocol-sha256", file_sha(seal), "--final-labels", str(exp_dir / "final_labels.json"),
                 "--expected-labels-sha256", fin_cli_sha, "--output-report", str(sealed_report)])
    assert not sealed_report.exists()
    toolkit(["evaluate-session", "--journal", str(cloned), "--protocol", str(seal),
             "--expected-protocol-sha256", file_sha(seal), "--final-labels", str(exp_dir / "final_labels.json"),
             "--expected-labels-sha256", fin_cli_sha, "--review-sha256", a_cli_sha, b_cli_sha, ws_cli_sha,
             "--output-report", str(sealed_report)])
    checked = json.loads(sealed_report.read_text())
    assert checked["review_chain"]["chain_consistency_verified"]
    assert checked["review_chain"]["ground_truth_verified"] is False
    assert checked["purpose"] == "acceptance"
    assert checked["confusion_matrix"] == ev["confusion_matrix"]

    # Tampered SQLite record must fail closed
    with live_journal.db() as conn:
        conn.execute("UPDATE records SET raw=? WHERE id=1", (b"tampered",))
    with pytest.raises(ValueError, match="integrity"):
        evaluate_continuous_journal_against_ground_truth(
            live_journal.path, final_bytes, expected_labels_sha256=final_sha,
        )
