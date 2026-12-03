"""Run the selected offline fixture policy through the continuous V11 evidence journal."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from blue_team_ai.behavioral_features import augment_v1_feature_row
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.features import ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_feature_rows
from blue_team_ai.v11_inference import (
    LOCK_SHA256,
    checked,
    decide,
    partition_keys,
    predict,
    registered_scorer,
)
from blue_team_ai.zeek import parse_zeek_conn_log
from guest.read_current_conn import Reader
from prepare_iot23_v11 import canonical, sha
from red_team_ai.fixture_service import HEADER, FixtureService
from red_team_ai.scenario_policy import choose_scenario


def sanitize_attack_fixture_lines(
    raw_bytes: bytes, *, max_records: int = 50, start_seq: int = 1
) -> list[tuple[str, bytes, dict]]:
    """Strip source IPs, UIDs, timestamps, and labels into neutral 13-column Zeek fixture lines."""
    events = parse_zeek_conn_log(raw_bytes, max_records=max_records)
    rows: list[tuple[str, bytes, dict]] = []
    for idx, ev in enumerate(events):
        seq = start_seq + idx
        uid = f"CFixA{seq:011d}"
        fields = [
            str(1700100000 + seq),
            uid,
            "192.168.77.10",
            str(ev["src_port"]),
            "192.168.77.20",
            str(ev["dst_port"]),
            str(ev["proto"]),
            ev["service"] if ev["service"] not in (None, "") else "-",
            repr(ev["duration_s"]) if ev["duration_s"] is not None else "-",
            str(ev["orig_bytes"]) if ev["orig_bytes"] is not None else "-",
            str(ev["resp_bytes"]) if ev["resp_bytes"] is not None else "-",
            str(ev["orig_pkts"]) if ev["orig_pkts"] is not None else "-",
            str(ev["resp_pkts"]) if ev["resp_pkts"] is not None else "-",
        ]
        rows.append((uid, ("\t".join(fields) + "\n").encode(), {
            "uid": uid,
            "src_port": ev["src_port"],
            "dst_port": ev["dst_port"],
            "proto": ev["proto"],
            "service": ev["service"],
        }))
    return rows


def simulate(
    output,
    scorer,
    excluded,
    strategy,
    seed,
    rounds,
    *,
    selection_sha256: str = LOCK_SHA256,
    attack_fixture_log: Path | None = None,
    attack_fixture_sha256: str | None = None,
):
    if not 1 <= rounds <= 12 or output.exists() or output.resolve().is_relative_to(ROOT):
        raise ValueError("Choose 1 to 12 rounds and a fresh private directory")
    if (attack_fixture_log is None) != (attack_fixture_sha256 is None):
        raise ValueError("Provide both attack_fixture_log and attack_fixture_sha256 together")
    attack_rows: list[tuple[str, bytes, dict]] = []
    if attack_fixture_log is not None:
        attack_rows = sanitize_attack_fixture_lines(
            checked(attack_fixture_log, attack_fixture_sha256), max_records=max(50, rounds)
        )
        if len(attack_rows) < rounds:
            raise ValueError("Attack fixture log has fewer rows than simulation rounds")
    profile = {"cidr": "192.168.77.0/24", "expected_model_sha256": scorer.metadata["artifact_sha256"]}
    prepared = scorer.metadata, scorer, excluded, True
    service, history, audit = FixtureService(), [], []
    with TemporaryDirectory(dir=output.parent) as tmp:
        folder = Path(tmp) / "simulation"
        folder.mkdir()
        log = folder / "conn.log"
        log.write_bytes(HEADER)
        reader = Reader(log)
        journal = Journal(folder / "journal.sqlite3")
        journal.bind(prepared)
        try:
            journal.append(None, reader.poll(None), profile, prepared)
            for i in range(rounds):
                plan = choose_scenario(history, strategy=strategy, seed=seed)
                scenario = plan["scenario_id"]
                rows = service.round(scenario)
                batch_lines = [line for _, line in rows[:2]]
                atk_uid = None
                if attack_rows:
                    atk_uid, atk_line, _ = attack_rows[i]
                    batch_lines.append(atk_line)
                batch_lines.append(rows[2][1])
                with log.open("ab") as out:
                    out.writelines(batch_lines)
                before = journal.cursor()
                journal.append(before, reader.poll(before), profile, prepared)
                selected = journal.view(uid=rows[1][0])["records"]
                if len(selected) != 1:
                    raise ValueError("Simulation transaction lacks unique journal evidence")
                entry = {
                    "round": i + 1, "scenario_id": scenario, "strategy": strategy, "seed": seed,
                    "prior_observations": plan["feedback_count"], "selected_fixture_uid": rows[1][0],
                    "background_fixture_uids": [rows[0][0], rows[2][0]],
                    "selection_feedback": "model_candidate_on_synthetic_transaction",
                }
                if atk_uid is not None:
                    atk_selected = journal.view(uid=atk_uid)["records"]
                    if len(atk_selected) != 1:
                        raise ValueError("Simulation attack fixture lacks unique journal evidence")
                    entry["attack_fixture_uid"] = atk_uid
                    entry["attack_candidate"] = atk_selected[0]["candidate"]
                    entry["attack_predicted_category"] = atk_selected[0]["predicted_category"]
                    entry["attack_score"] = atk_selected[0]["score"]
                history.append({"scenario_id": scenario, "blue_flagged": selected[0]["candidate"]})
                audit.append(entry)
                if i == 0:
                    reader.close()
                    reader = Reader(log)
                    journal = Journal(journal.path)
                    journal.bind(prepared)
        finally:
            reader.close()
        report = journal.view()
        records = report["records"]
        expected_count = (4 if attack_rows else 3) * rounds
        if len(records) != expected_count:
            raise ValueError("Journal did not preserve every simulated flow")
        with journal.db() as db:
            if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise ValueError("Simulation journal integrity failed")
        flows = parse_zeek_conn_log(log.read_bytes())
        frame = pd.DataFrame([augment_v1_feature_row(row) for row in extract_zeek_feature_rows(flows)])
        frame["service"] = frame["service"].fillna(ZEEK_MISSING_CATEGORY_TOKEN)
        attack, cond = predict(scorer.models, frame, scorer.policy)
        decisions = decide(attack, cond, scorer.policy["threshold"], scorer.policy["reject"])
        names = scorer.classes + ["Unknown/Unclassified"]
        if not all(row["uid"] == flow["uid"] and row["predicted_category"] == names[label]
                   and row["candidate"] == (score >= scorer.policy["threshold"])
                   for row, flow, label, score in zip(records, flows, decisions, attack, strict=True)):
            raise ValueError("Batch and continuous evidence disagree")
        delta = float(np.max(np.abs(attack - np.array([row["score"] for row in records]))))
        if delta > 1e-12:
            raise ValueError("Batch and continuous scores disagree")
        atk_records = [r for r in records if r["uid"].startswith("CFixA")]
        benign_records = [r for r in records if not r["uid"].startswith("CFixA")]
        summary = {
            "mode": "offline_mixed_fixture_simulation" if attack_rows else "offline_in_memory_fixture",
            "network_flows_observed": 0,
            "ground_truth_status": "fixture_only",
            "rounds": rounds,
            "seed": seed,
            "strategy": strategy,
            "selection_sha256": selection_sha256,
            "model_version": scorer.metadata.get("model_version"),
            "model_arch": scorer.policy["architecture"],
            "feature_count": len(scorer.policy["features"]),
            "model_sha256": profile["expected_model_sha256"],
            "scenario_counts": Counter(row["scenario_id"] for row in audit),
            "fixture_revision": service.revision,
            "background_fixture_rows": 2 * rounds,
            "selected_fixture_rows": rounds,
            "attack_fixture_rows": len(atk_records),
            "scored": len(records),
            "candidates": report["candidates"],
            "duplicates": report["duplicates"],
            "predicted_categories": Counter(r["predicted_category"] for r in records),
            "unknown": sum(r["unknown"] for r in records),
            "max_batch_online_difference": delta,
            "journal_integrity": "PASS",
            "fixture_log_sha256": sha(log.read_bytes()),
        }
        if attack_rows:
            summary["attack_fixture_source_sha256"] = attack_fixture_sha256
            summary["benign_fixture_candidates"] = sum(1 for r in benign_records if r["candidate"])
            summary["attack_fixture_candidates"] = sum(1 for r in atk_records if r["candidate"])
            summary["benign_predicted_categories"] = Counter(r["predicted_category"] for r in benign_records)
            summary["attack_predicted_categories"] = Counter(r["predicted_category"] for r in atk_records)
        (folder / "audit.json").write_bytes(canonical(audit))
        (folder / "export.json").write_bytes(canonical({"source_kind": summary["mode"], **report}))
        reopened = json.loads((folder / "export.json").read_bytes())
        if reopened["records"] != Journal(journal.path).view()["records"]:
            raise ValueError("Export differs from persisted journal")
        summary["export_sha256"] = sha((folder / "export.json").read_bytes())
        (folder / "summary.json").write_bytes(canonical(summary))
        folder.rename(output)
    return summary


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--model-sha256", required=True)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--manifest-sha256", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--lock", type=Path, default=None)
    p.add_argument("--lock-sha256", default=None)
    p.add_argument("--arch", choices=["direct", "two_stage"], default=None)
    p.add_argument("--attack-fixture-log", type=Path, default=None)
    p.add_argument("--attack-fixture-sha256", default=None)
    p.add_argument("--strategy", choices=["random", "ucb1"], default="ucb1")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--rounds", type=int, default=4)
    args = p.parse_args()
    with threadpool_limits(limits=2):
        scorer = registered_scorer(
            args.model,
            args.model_sha256,
            lock_path=args.lock,
            lock_sha256=args.lock_sha256,
            arch=args.arch,
        )
        excluded = partition_keys(args.manifest, args.manifest_sha256, scorer, False)
        print(json.dumps(
            simulate(
                args.output,
                scorer,
                excluded,
                args.strategy,
                args.seed,
                args.rounds,
                selection_sha256=args.lock_sha256 or LOCK_SHA256,
                attack_fixture_log=args.attack_fixture_log,
                attack_fixture_sha256=args.attack_fixture_sha256,
            ),
            indent=2,
        ))
