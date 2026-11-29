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
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from blue_team_ai.g6_experiment_eval import (
    build_session_protocol,
    evaluate_continuous_journal_against_ground_truth,
    export_blinded_journal_annotations,
)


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
        out = sdir / "session_protocol.json"
        payload = (json.dumps(proto, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        out.write_bytes(payload)
        print(json.dumps({
            "status": "protocol_initialized",
            "protocol_sha256": hashlib.sha256(payload).hexdigest(),
            "within_clock_tolerance": proto["clock_sync"]["within_tolerance"],
        }, indent=2))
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
        lbytes = lpath.read_bytes()
        pbytes = None
        if args.protocol is not None:
            ppath = _require_private_path(args.protocol)
            pbytes = ppath.read_bytes()
        report = evaluate_continuous_journal_against_ground_truth(
            jpath,
            lbytes,
            expected_labels_sha256=args.expected_labels_sha256,
            protocol_bytes=pbytes,
            expected_protocol_sha256=args.expected_protocol_sha256,
        )
        args.output_report.parent.mkdir(parents=True, exist_ok=True)
        args.output_report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"status": "evaluation_complete", "metrics": report["metrics"]}, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
