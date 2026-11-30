"""Fail-closed web API for V12 Mixed-Traffic AI Evaluation using locked V11-7 artifacts."""
from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import Callable
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import time
from typing import Any, Literal
from uuid import uuid4

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
import numpy as np
import pandas as pd
from pydantic import BaseModel, Field
from sklearn.metrics import balanced_accuracy_score, classification_report, confusion_matrix, f1_score
from threadpoolctl import threadpool_limits

from blue_team_ai import v11_inference as v11
from blue_team_ai.behavioral_features import augment_v1_feature_row
from blue_team_ai.continuous_zeek import Journal
from blue_team_ai.features import ZEEK_MISSING_CATEGORY_TOKEN, extract_zeek_feature_rows
from blue_team_ai.zeek import parse_zeek_conn_log
from guest.read_current_conn import Reader
from red_team_ai.fixture_service import HEADER
from red_team_ai.scenario_policy import SCENARIOS, choose_scenario

MAX_SESSIONS = 8
V11_6_MANIFEST_SHA256 = "90e931f6cd9936380ce79c4b078ca1dc51c995ff20ded45ca6333f26832bb2ea"
ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_PRIVATE_ROOT = Path("E:/DA005_Private")

REGISTERED_MODELS: dict[str, dict[str, Any]] = {
    "v11_7_direct": {
        "model_id": "v11_7_direct",
        "arch": "direct",
        "label": "V11-7 Direct HGB (Đại diện khóa trước TEST)",
        "description": "9 đặc trưng flow_v1 · hgb_balanced · alpha=0.05 · validation-locked winner.",
        "schema": "flow_v1",
        "feature_count": 9,
        "selection_locked_winner": True,
    },
    "v11_7_two_stage": {
        "model_id": "v11_7_two_stage",
        "arch": "two_stage",
        "label": "V11-7 Two-Stage HGB (Nghiên cứu đối chứng)",
        "description": "15 đặc trưng flow_behavioral_v4 · hgb_balanced · alpha=0.15 · đối chứng opt-in.",
        "schema": "flow_behavioral_v4",
        "feature_count": 15,
        "selection_locked_winner": False,
    },
}

REGISTERED_DATASETS: dict[str, dict[str, Any]] = {
    "vmware_benign_plus_public_attack_v11_8": {
        "dataset_id": "vmware_benign_plus_public_attack_v11_8",
        "label": "VMware Benign (28 flow) + Public IoT-23 Attack (39-1 / 49-1)",
        "provenance": "OFFLINE REPLAY · NOT LIVE ATTACK · 28 flow vô hại VMware ngoài TRAIN + attack công khai ngoài TRAIN.",
        "supports_post_hoc": True,
        "not_live_attack_evidence": True,
    },
    "public_iot23_mixed_v11_8": {
        "dataset_id": "public_iot23_mixed_v11_8",
        "label": "Public IoT-23 Mixed ngoài TRAIN (honeypot-5-1, 39-1, 49-1)",
        "provenance": "OFFLINE REPLAY · EXPLORATORY PUBLIC PROVENANCE · ngoài V11 TRAIN (không gồm DoS).",
        "supports_post_hoc": True,
        "not_live_attack_evidence": True,
    },
    "vmware_benign_only_v11_8": {
        "dataset_id": "vmware_benign_only_v11_8",
        "label": "VMware Benign Archive Only (28 flow vô hại chưa train)",
        "provenance": "OFFLINE REPLAY · REAL VMWARE BENIGN ONLY · kiểm chứng 0/28 cảnh báo giả.",
        "supports_post_hoc": True,
        "not_live_attack_evidence": True,
    },
}

_EXCLUDED_KEY_CACHE: dict[str, frozenset] = {}
_CACHE_LOCK = threading.Lock()


class StartMixedAiSessionRequest(BaseModel):
    mode: Literal["mixed_traffic_ai_replay"] = "mixed_traffic_ai_replay"
    model_id: Literal["v11_7_direct", "v11_7_two_stage"] = "v11_7_direct"
    dataset_id: Literal[
        "vmware_benign_plus_public_attack_v11_8",
        "public_iot23_mixed_v11_8",
        "vmware_benign_only_v11_8",
    ] = "vmware_benign_plus_public_attack_v11_8"
    strategy: Literal["ucb1", "random"] = "ucb1"
    seed: int = Field(default=42, ge=0, le=100_000)
    rounds: int = Field(default=6, ge=1, le=12)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_private_dir(env_name: str, default_subpath: Path) -> Path:
    raw = os.environ.get(env_name, "").strip()
    if raw:
        cand = Path(raw)
        if cand.is_symlink() or not cand.is_absolute() or cand.resolve().is_relative_to(ROOT):
            raise ValueError(f"{env_name} must be an absolute path outside the repository")
        return cand
    return default_subpath


def _zeek_line_from_event(ev: dict, *, ts: int, uid: str) -> bytes:
    fields = [
        str(ts),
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
    return ("\t".join(fields) + "\n").encode("utf-8")


def _read_sqlite_raw_events(path: Path) -> list[dict]:
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
        rows = db.execute("SELECT raw FROM records ORDER BY id ASC").fetchall()
    events: list[dict] = []
    for (raw,) in rows:
        events.extend(parse_zeek_conn_log(raw, max_records=4))
    return events


def _load_cap_by_cat(man_dir: Path, spec: dict, cid: str, wanted: dict[str, int]) -> dict[str, list[dict]]:
    log_path = man_dir / cid / "conn.log"
    data = v11.checked(log_path, spec["clean_log_sha256"])
    evs = parse_zeek_conn_log(data, max_records=spec["rows_clean"])
    with (man_dir / cid / "labels.csv").open(newline="", encoding="utf-8") as fh:
        lbls = list(csv.DictReader(fh))
    out: dict[str, list[dict]] = {k: [] for k in wanted}
    for ev, row in zip(evs, lbls, strict=True):
        cat = "Other Attack" if row["category"] in ("Malicious File Download", "Okiru") else row["category"]
        if cat in wanted and len(out[cat]) < wanted[cat]:
            out[cat].append(ev)
    return out


def _evaluate_post_hoc(y_true: list[str], y_pred: list[str], classes: list[str]) -> dict[str, Any]:
    labels = list(classes) + ["Unknown/Unclassified"]
    rep = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)
    per_class = {
        cls: {
            "precision": float(rep[cls]["precision"]),
            "recall": float(rep[cls]["recall"]),
            "f1": float(rep[cls]["f1-score"]),
            "support": int(rep[cls]["support"]),
        }
        for cls in labels
        if int(rep[cls]["support"]) > 0 or cls in set(y_pred)
    }
    true_bin = [0 if y == "Normal" else 1 for y in y_true]
    pred_bin = [0 if y == "Normal" else 1 for y in y_pred]
    tn, fp, fn, tp = confusion_matrix(true_bin, pred_bin, labels=[0, 1]).ravel()
    normal_total = int(tn + fp)
    attack_total = int(tp + fn)
    present_classes = [c for c in classes if c in set(y_true)]
    return {
        "provenance_warning": "OFFLINE REPLAY ONLY · GROUND TRUTH JOINED POST-HOC · NOT LIVE ATTACK",
        "total": len(y_true),
        "benign_support": normal_total,
        "attack_support": attack_total,
        "benign_fp": int(fp),
        "benign_fpr": float(fp / normal_total) if normal_total else None,
        "attack_tp": int(tp),
        "attack_recall": float(tp / attack_total) if attack_total else None,
        "macro_f1_present_classes": (
            float(f1_score(y_true, y_pred, labels=present_classes, average="macro", zero_division=0))
            if present_classes else None
        ),
        "weighted_f1": (
            float(f1_score(y_true, y_pred, labels=present_classes, average="weighted", zero_division=0))
            if present_classes else None
        ),
        "balanced_accuracy_present_classes": (
            float(balanced_accuracy_score(y_true, y_pred)) if len(set(y_true)) > 1 else None
        ),
        "per_class": per_class,
        "true_counts": dict(Counter(y_true)),
        "pred_counts": dict(Counter(y_pred)),
    }


def _default_runtime_provider(model_id: str, dataset_id: str) -> dict[str, Any]:
    if model_id not in REGISTERED_MODELS:
        raise ValueError("Unsupported registered model_id")
    if dataset_id not in REGISTERED_DATASETS:
        raise ValueError("Unsupported registered dataset_id")

    lock = json.loads(v11.checked(v11.V11_7_LOCK, v11.V11_7_LOCK_SHA256))
    arch = REGISTERED_MODELS[model_id]["arch"]
    art_dir = _safe_private_dir("DA005_V11_7_ARTIFACTS_DIR", _DEFAULT_PRIVATE_ROOT / "v11-7-iot23" / "selection-01")
    model_path = art_dir / f"{arch}.skops"
    pin = lock["representatives"][arch]["artifact_sha256"]

    priv_root = _safe_private_dir("DA005_PRIVATE_ROOT", _DEFAULT_PRIVATE_ROOT)
    corpus_dir = _safe_private_dir("DA005_V11_6_CORPUS_DIR", priv_root / "v11-6-iot23" / V11_6_MANIFEST_SHA256)
    manifest_path = corpus_dir / "manifest.json"
    manifest = json.loads(v11.checked(manifest_path, V11_6_MANIFEST_SHA256))

    with threadpool_limits(limits=2):
        scorer = v11.registered_scorer(
            model_path,
            pin,
            lock_path=v11.V11_7_LOCK,
            lock_sha256=v11.V11_7_LOCK_SHA256,
            arch=arch,
        )
        with _CACHE_LOCK:
            excluded = _EXCLUDED_KEY_CACHE.get(V11_6_MANIFEST_SHA256)
        if excluded is None:
            excluded_set = v11.partition_keys(manifest_path, V11_6_MANIFEST_SHA256, scorer, False)
            with _CACHE_LOCK:
                _EXCLUDED_KEY_CACHE[V11_6_MANIFEST_SHA256] = frozenset(excluded_set)
            excluded = _EXCLUDED_KEY_CACHE[V11_6_MANIFEST_SHA256]

    # Build label-blind ordered pools per dataset outside V11 TRAIN
    vmware_sources = [
        ("log", priv_root / "v5-benign-lab-sessions" / "benign-heldout-03" / "conn.log"),
        ("sqlite", priv_root / "v11-iot23" / "benign-vmnet2-01" / "sessions" / "continuous" / "88e19e2f4a5240dbbc5a4cb6c00bb24e" / "records.sqlite3"),
        ("log", priv_root / "v8-operator" / "evaluation" / "g6-cal-benign-20261129-192700" / "blinded" / "conn.log"),
        ("log", priv_root / "v8-operator" / "evaluation" / "g6-cal-observed-20261129-155028" / "blinded" / "conn.log"),
        ("sqlite", priv_root / "v8-operator" / "v93-demo" / "continuous" / "e007be315cda4833b1b59287ef04ee92" / "records.sqlite3"),
    ]
    vmware_normal: list[dict] = []
    if dataset_id in ("vmware_benign_plus_public_attack_v11_8", "vmware_benign_only_v11_8"):
        for kind, src_path in vmware_sources:
            if not src_path.is_file():
                raise FileNotFoundError(f"Missing authorized VMware benign archive: {src_path.name}")
            evs = parse_zeek_conn_log(src_path.read_bytes()) if kind == "log" else _read_sqlite_raw_events(src_path)
            vmware_normal.extend(evs)

    pools: dict[str, list[tuple[dict, str]]] = {}
    if dataset_id == "vmware_benign_only_v11_8":
        normal_queue = [(ev, "Normal") for ev in vmware_normal]
        pools = {
            "background": normal_queue,
            "baseline_web": normal_queue,
            "dns_variation": normal_queue,
            "connection_shift": normal_queue,
        }
    else:
        hp51 = _load_cap_by_cat(corpus_dir, manifest["captures"]["honeypot-5-1"], "honeypot-5-1", {"Normal": 48})
        m391 = _load_cap_by_cat(corpus_dir, manifest["captures"]["malware-39-1"], "malware-39-1", {"Normal": 12, "C&C": 7, "Port Scan": 12})
        m491 = _load_cap_by_cat(corpus_dir, manifest["captures"]["malware-49-1"], "malware-49-1", {"C&C": 8, "Port Scan": 12, "Other Attack": 12})

        if dataset_id == "vmware_benign_plus_public_attack_v11_8":
            normal_queue = [(ev, "Normal") for ev in vmware_normal]
        else:
            normal_queue = [(ev, "Normal") for ev in hp51["Normal"][:36] + m391["Normal"][:12]]

        cnc_queue = [(ev, "C&C") for ev in m391["C&C"] + m491["C&C"]]
        scan_other_queue: list[tuple[dict, str]] = []
        scan_list = [(ev, "Port Scan") for ev in m391["Port Scan"] + m491["Port Scan"]]
        other_list = [(ev, "Other Attack") for ev in m491["Other Attack"]]
        for i in range(max(len(scan_list), len(other_list))):
            if i < len(scan_list):
                scan_other_queue.append(scan_list[i])
            if i < len(other_list):
                scan_other_queue.append(other_list[i])

        pools = {
            "background": normal_queue,
            "baseline_web": normal_queue,
            "dns_variation": cnc_queue,
            "connection_shift": scan_other_queue,
        }

    return {"scorer": scorer, "excluded": set(excluded), "pools": pools}


def _default_catalog_probe() -> dict[str, Any]:
    try:
        lock = json.loads(v11.checked(v11.V11_7_LOCK, v11.V11_7_LOCK_SHA256))
        lock_ok = True
    except Exception:
        lock = None
        lock_ok = False

    models = []
    for model_id, spec in REGISTERED_MODELS.items():
        arch = spec["arch"]
        avail = False
        reason = "Chưa có selection lock V11-7 hợp lệ."
        art_sha = None
        if lock_ok and lock is not None:
            art_sha = lock["representatives"][arch]["artifact_sha256"]
            try:
                art_dir = _safe_private_dir("DA005_V11_7_ARTIFACTS_DIR", _DEFAULT_PRIVATE_ROOT / "v11-7-iot23" / "selection-01")
                path = art_dir / f"{arch}.skops"
                if not path.is_file():
                    reason = f"Chưa tìm thấy artifact {arch}.skops ngoài Git."
                elif hashlib.sha256(path.read_bytes()).hexdigest() != art_sha:
                    reason = f"SHA-256 của {arch}.skops không khớp bản khóa V11-7."
                else:
                    avail = True
                    reason = "Sẵn sàng (đã xác minh SHA-256 khóa V11-7)."
            except ValueError as exc:
                reason = str(exc)
        models.append({**spec, "artifact_sha256": art_sha, "available": avail, "status_reason": reason})

    datasets = []
    try:
        priv_root = _safe_private_dir("DA005_PRIVATE_ROOT", _DEFAULT_PRIVATE_ROOT)
        corpus_dir = _safe_private_dir("DA005_V11_6_CORPUS_DIR", priv_root / "v11-6-iot23" / V11_6_MANIFEST_SHA256)
        manifest_ok = (corpus_dir / "manifest.json").is_file() and (
            hashlib.sha256((corpus_dir / "manifest.json").read_bytes()).hexdigest() == V11_6_MANIFEST_SHA256
        )
        vmware_ok = all([
            (priv_root / "v5-benign-lab-sessions" / "benign-heldout-03" / "conn.log").is_file(),
            (priv_root / "v11-iot23" / "benign-vmnet2-01" / "sessions" / "continuous" / "88e19e2f4a5240dbbc5a4cb6c00bb24e" / "records.sqlite3").is_file(),
            (priv_root / "v8-operator" / "evaluation" / "g6-cal-benign-20261129-192700" / "blinded" / "conn.log").is_file(),
            (priv_root / "v8-operator" / "evaluation" / "g6-cal-observed-20261129-155028" / "blinded" / "conn.log").is_file(),
            (priv_root / "v8-operator" / "v93-demo" / "continuous" / "e007be315cda4833b1b59287ef04ee92" / "records.sqlite3").is_file(),
        ])
    except Exception:
        manifest_ok = False
        vmware_ok = False

    for ds_id, spec in REGISTERED_DATASETS.items():
        need_vmware = ds_id != "public_iot23_mixed_v11_8"
        ds_avail = manifest_ok and (not need_vmware or vmware_ok)
        datasets.append({
            **spec,
            "available": ds_avail,
            "status_reason": "Sẵn sàng." if ds_avail else "Thiếu nguồn dữ liệu replay hoặc manifest V11 đã xác minh ngoài Git.",
        })

    return {
        "selection_lock_sha256": v11.V11_7_LOCK_SHA256 if lock_ok else None,
        "corpus_manifest_sha256": V11_6_MANIFEST_SHA256,
        "models": models,
        "datasets": datasets,
        "scenarios": [
            {"scenario_id": s.scenario_id, "title": s.title, "category": s.category}
            for s in SCENARIOS
        ],
    }


def _summarize_journal_view(view: dict, model_spec: dict, lock_sha: str | None) -> dict[str, Any]:
    records = view["records"]
    categories = dict(Counter(r.get("predicted_category", "Unknown/Unclassified") for r in records))
    normal_count = sum(1 for r in records if not r.get("candidate"))
    suspicious_count = sum(1 for r in records if r.get("candidate"))
    unknown_count = sum(1 for r in records if r.get("unknown"))
    corr_map: dict[str, dict[str, Any]] = {}
    for r in records:
        grp = r.get("correlation_group")
        if not r.get("candidate") or not grp:
            continue
        cur = corr_map.get(grp)
        if cur:
            cur["count"] += 1
            cur["max_score"] = max(cur["max_score"], float(r["score"]))
        else:
            corr_map[grp] = {"group": grp, "count": 1, "max_score": float(r["score"])}
    corr_groups = sorted(corr_map.values(), key=lambda x: (-x["count"], -x["max_score"], x["group"]))
    return {
        "total_flows": len(records),
        "normal_count": normal_count,
        "suspicious_count": suspicious_count,
        "candidate_count": view.get("candidates") or 0,
        "unknown_count": unknown_count,
        "reviewed_total": view.get("reviewed_total") or 0,
        "duplicates": view.get("duplicates") or 0,
        "predicted_categories": categories,
        "correlation_groups": corr_groups,
        "latency_summary": view.get("latency_summary"),
        "model": view.get("model"),
        "model_label": model_spec["label"],
        "selection_lock_sha256": lock_sha,
    }


def create_mixed_ai_router(
    *,
    runtime_provider: Callable[[str, str], dict[str, Any]] | None = None,
    catalog_probe: Callable[[], dict[str, Any]] | None = None,
) -> APIRouter:
    """Create bounded, fail-closed V12 Mixed-Traffic AI Evaluation router."""
    router = APIRouter(prefix="/api/v1/mixed-ai-sessions", tags=["Mixed-Traffic AI Evaluation"])
    provider = runtime_provider or _default_runtime_provider
    probe = catalog_probe or _default_catalog_probe

    sessions: dict[str, dict[str, Any]] = {}
    tasks: dict[str, asyncio.Task] = {}
    lock = asyncio.Lock()

    def get_session(sid: str) -> dict[str, Any]:
        sess = sessions.get(sid)
        if sess is None:
            raise HTTPException(status_code=404, detail="Phiên đánh giá hỗn hợp không tồn tại.")
        return sess

    def cleanup_session(sess: dict[str, Any]) -> None:
        tmp_dir = sess.get("tmp_dir")
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            sess["tmp_dir"] = None

    def read_verified_records(sess: dict[str, Any], *, full_limit: int = 500) -> tuple[dict[str, Any], float | None, str]:
        jpath: Path | None = sess.get("journal_path")
        if jpath is None or not jpath.is_file():
            return {"records": [], "candidates": 0, "reviewed_total": 0, "duplicates": 0, "model": None, "latency_summary": None}, None, "PENDING"
        journal = Journal(jpath)
        with journal.db() as db:
            ok = db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        integrity = "PASS" if ok else "FAIL"
        if not ok:
            raise ValueError("SQLite journal integrity failed")
        view = journal.view(limit=full_limit)
        delta: float | None = None
        scorer = sess.get("scorer")
        log_path: Path | None = sess.get("log_path")
        if scorer is not None and log_path is not None and log_path.is_file() and view["records"]:
            flows = parse_zeek_conn_log(log_path.read_bytes(), max_records=max(200, len(view["records"]) + 10))
            if len(flows) == len(view["records"]):
                frame = pd.DataFrame([augment_v1_feature_row(r) for r in extract_zeek_feature_rows(flows)])
                frame["service"] = frame["service"].fillna(ZEEK_MISSING_CATEGORY_TOKEN)
                with threadpool_limits(limits=2):
                    attack, _ = v11.predict(scorer.models, frame, scorer.policy)
                by_uid = {r["uid"]: r for r in view["records"]}
                delta = float(np.max(np.abs(attack - np.array([by_uid[f["uid"]]["score"] for f in flows]))))
        return view, delta, integrity

    def compute_post_hoc(sess: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any] | None:
        scorer = sess.get("scorer")
        truth_by_uid: dict[str, str] = sess.get("truth_by_uid", {})
        if not records or not truth_by_uid or scorer is None:
            return None
        y_true = [truth_by_uid[r["uid"]] for r in records if r["uid"] in truth_by_uid]
        y_pred = [r["predicted_category"] for r in records if r["uid"] in truth_by_uid]
        if not y_true:
            return None
        return _evaluate_post_hoc(y_true, y_pred, scorer.classes)

    def snapshot(sess: dict[str, Any], *, include_post_hoc: bool = False) -> dict[str, Any]:
        view, delta, integrity = read_verified_records(sess)
        model_spec = REGISTERED_MODELS[sess["model_id"]]
        ds_spec = REGISTERED_DATASETS[sess["dataset_id"]]
        summary = _summarize_journal_view(view, model_spec, v11.V11_7_LOCK_SHA256)
        summary["journal_integrity"] = integrity
        summary["max_batch_online_difference"] = delta
        terminal = sess["status"] in ("completed", "stopped", "failed")
        post_hoc = compute_post_hoc(sess, view["records"]) if (include_post_hoc or terminal) else None
        return {
            "session_id": sess["session_id"],
            "status": sess["status"],
            "mode": sess["mode"],
            "model_id": sess["model_id"],
            "dataset_id": sess["dataset_id"],
            "strategy": sess["strategy"],
            "seed": sess["seed"],
            "rounds": sess["rounds"],
            "current_round": sess["current_round"],
            "started_at": sess["started_at"],
            "finished_at": sess["finished_at"],
            "event_count": len(sess["events"]),
            "events": list(sess["events"]),
            "provenance": {
                "mode_label": "OFFLINE MIXED-TRAFFIC AI EVALUATION",
                "dataset_label": ds_spec["label"],
                "dataset_provenance": ds_spec["provenance"],
                "not_live_attack_evidence": True,
                "network_flows_observed": 0,
                "red_team_label_isolated_from_blue": True,
                "real_model_inference": True,
                "model_version": (view["model"] or {}).get("model_version", "DA005-V11.7"),
                "selection_lock_sha256": v11.V11_7_LOCK_SHA256,
            },
            "operational_summary": summary,
            "records": view["records"],
            "post_hoc_evaluation": post_hoc,
        }

    def emit(sess: dict[str, Any], stage: str, message: str, *, details: dict | None = None) -> None:
        sess["events"].append({
            "seq": len(sess["events"]) + 1,
            "time": _now(),
            "stage": stage,
            "message": message,
            "details": details or {},
            "source": "mixed_traffic_ai_replay",
        })

    def _run_round_sync(
        sess: dict[str, Any],
        rnd: int,
        sc: str,
        chosen_plan: dict[str, Any],
        scorer: v11.V11Scorer,
        excluded: set,
        pools: dict[str, list[tuple[dict, str]]],
    ) -> list[dict[str, Any]]:
        profile = {"cidr": "192.168.77.0/24", "expected_model_sha256": scorer.metadata["artifact_sha256"]}
        prepared = (scorer.metadata, scorer, excluded, True)
        log_path: Path = sess["log_path"]
        journal = Journal(sess["journal_path"])
        journal.bind(prepared)
        reader: Reader = sess["reader"]

        # Select 2 background normal flows + 1 scenario flow (preserving capture order)
        bg_pool = pools["background"]
        sc_pool = pools[sc]
        bg_idx = sess["pool_cursor"]["background"]
        sc_idx = sess["pool_cursor"][sc]
        chosen_events: list[tuple[dict, str]] = [
            bg_pool[bg_idx % len(bg_pool)],
            bg_pool[(bg_idx + 1) % len(bg_pool)],
            sc_pool[sc_idx % len(sc_pool)],
        ]
        sess["pool_cursor"]["background"] = bg_idx + 2
        sess["pool_cursor"][sc] = sc_idx + 1

        batch_bytes: list[bytes] = []
        round_uids: list[str] = []
        for pos, (ev, truth) in enumerate(chosen_events, 1):
            uid = f"CMX{sess['session_id'][:4].upper()}{rnd:02d}{pos:02d}"
            ts = 1700600000 + rnd * 10 + pos
            batch_bytes.append(_zeek_line_from_event(ev, ts=ts, uid=uid))
            sess["truth_by_uid"][uid] = truth
            round_uids.append(uid)

        with log_path.open("ab") as fh:
            fh.writelines(batch_bytes)
        before = journal.cursor()
        packet = reader.poll(before)
        with threadpool_limits(limits=2):
            journal.append(before, packet, profile, prepared)

        round_records = []
        for uid in round_uids:
            found = journal.view(uid=uid)["records"]
            if len(found) != 1:
                raise ValueError(f"Missing unique journal record for {uid}")
            round_records.append(found[0])
        return round_records

    async def run_session(sess: dict[str, Any], runtime: dict[str, Any]) -> None:
        scorer: v11.V11Scorer = runtime["scorer"]
        excluded: set = runtime["excluded"]
        pools: dict[str, list[tuple[dict, str]]] = runtime["pools"]
        history: list[dict[str, Any]] = []
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="da005_mixed_"))
            sess["tmp_dir"] = tmp_dir
            log_path = tmp_dir / "conn.log"
            log_path.write_bytes(HEADER)
            jpath = tmp_dir / "journal.sqlite3"
            profile = {"cidr": "192.168.77.0/24", "expected_model_sha256": scorer.metadata["artifact_sha256"]}
            prepared = (scorer.metadata, scorer, excluded, True)

            journal = Journal(jpath)
            journal.bind(prepared)
            reader = Reader(log_path)
            journal.append(None, reader.poll(None), profile, prepared)
            sess["log_path"] = log_path
            sess["journal_path"] = jpath
            sess["reader"] = reader
            sess["scorer"] = scorer

            for rnd in range(1, sess["rounds"] + 1):
                if sess["status"] != "running":
                    return
                sess["current_round"] = rnd
                plan = choose_scenario(history, strategy=sess["strategy"], seed=sess["seed"])
                sc = plan["scenario_id"]
                emit(
                    sess,
                    "red",
                    f"Vòng {rnd}: Red Team ({sess['strategy'].upper()}) chọn hồ sơ '{sc}' (chỉ điều phối, KHÔNG gửi nhãn sang Blue Team).",
                    details={
                        "round": rnd,
                        "scenario_id": sc,
                        "scenario_title": plan["title"],
                        "rationale": plan["rationale"],
                        "feedback_count": plan["feedback_count"],
                        "execution_enabled": False,
                    },
                )
                await asyncio.sleep(0.15)
                if sess["status"] != "running":
                    return

                emit(
                    sess,
                    "zeek",
                    f"Vòng {rnd}: Đưa 3 bản ghi Zeek conn.log sạch (đã gỡ nhãn/IP gốc) vào cảm biến Reader tăng dần.",
                    details={"round": rnd, "flow_count": 3},
                )
                round_records = await asyncio.to_thread(
                    _run_round_sync, sess, rnd, sc, plan, scorer, excluded, pools
                )
                selected_rec = round_records[-1]
                history.append({"scenario_id": sc, "blue_flagged": bool(selected_rec["candidate"])})
                await asyncio.sleep(0.15)
                if sess["status"] != "running":
                    return

                cand_in_round = sum(1 for r in round_records if r["candidate"])
                cats = dict(Counter(r["predicted_category"] for r in round_records))
                emit(
                    sess,
                    "blue",
                    f"Vòng {rnd}: Blue Team ({scorer.metadata.get('architecture')}) chấm 3 flow thật -> {cats}, ứng viên {cand_in_round}.",
                    details={
                        "round": rnd,
                        "scored_in_round": len(round_records),
                        "candidates_in_round": cand_in_round,
                        "predicted_categories": cats,
                        "max_score": max(float(r["score"]) for r in round_records),
                        "median_inference_ms": float(np.median([r["inference_duration_ms"] for r in round_records])),
                    },
                )
                emit(
                    sess,
                    "soc",
                    f"Vòng {rnd}: SQLite Journal đã ghi 3 chứng cứ SHA-256 (ứng viên tích lũy {sum(1 for r in Journal(jpath).view(limit=200)['records'] if r['candidate'])}).",
                    details={"round": rnd, "latest_uid": selected_rec["uid"], "candidate": selected_rec["candidate"]},
                )
                await asyncio.sleep(0.15)

            if sess["status"] == "running":
                sess["status"] = "completed"
                sess["finished_at"] = _now()
                emit(sess, "system", "Hoàn tất phiên Mixed-Traffic AI Evaluation; hậu kiểm ground truth đã sẵn sàng.")
        except asyncio.CancelledError:
            if sess["status"] == "running":
                sess["status"] = "stopped"
                sess["finished_at"] = _now()
                emit(sess, "system", "Người vận hành đã dừng phiên đánh giá.")
            raise
        except Exception as exc:
            sess["status"] = "failed"
            sess["finished_at"] = _now()
            emit(sess, "system", f"Phiên đánh giá lỗi fail-closed: {type(exc).__name__}.")
        finally:
            rdr = sess.pop("reader", None)
            if rdr is not None:
                try:
                    rdr.close()
                except Exception:
                    pass

    @router.get("/catalog")
    async def catalog():
        return await asyncio.to_thread(probe)

    @router.post("", status_code=201)
    async def start_session(payload: StartMixedAiSessionRequest):
        try:
            runtime = await asyncio.to_thread(provider, payload.model_id, payload.dataset_id)
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Không thể nạp artifact V11-7 hoặc nguồn replay đã ghim ({exc}). Hãy dùng chế độ Synthetic Replay dự phòng.",
            ) from exc

        async with lock:
            if any(s["status"] == "running" for s in sessions.values()):
                raise HTTPException(status_code=409, detail="Đang có một phiên Mixed-Traffic AI đang chạy.")
            if len(sessions) >= MAX_SESSIONS:
                oldest = next((k for k, v in sessions.items() if v["status"] != "running"), None)
                if oldest is None:
                    raise HTTPException(status_code=429, detail="Đã đạt giới hạn phiên lưu trữ.")
                old = sessions.pop(oldest)
                cleanup_session(old)
                tasks.pop(oldest, None)

            sid = uuid4().hex
            sess: dict[str, Any] = {
                "session_id": sid,
                "mode": payload.mode,
                "model_id": payload.model_id,
                "dataset_id": payload.dataset_id,
                "strategy": payload.strategy,
                "seed": payload.seed,
                "rounds": payload.rounds,
                "current_round": 0,
                "status": "running",
                "started_at": _now(),
                "finished_at": None,
                "events": [],
                "truth_by_uid": {},
                "pool_cursor": {"background": 0, "baseline_web": 0, "dns_variation": 0, "connection_shift": 0},
                "tmp_dir": None,
                "log_path": None,
                "journal_path": None,
                "scorer": runtime["scorer"],
            }
            sessions[sid] = sess
            emit(sess, "system", f"Khởi tạo Mixed-Traffic AI Replay ({payload.model_id} · {payload.dataset_id}).")
            tasks[sid] = asyncio.create_task(run_session(sess, runtime))
            return snapshot(sess)

    @router.get("/{session_id}")
    async def session_status(session_id: str):
        return snapshot(get_session(session_id))

    @router.get("/{session_id}/events")
    async def stream_events(session_id: str):
        sess = get_session(session_id)

        async def generate():
            cursor = 0
            while True:
                items = sess["events"][cursor:]
                for ev in items:
                    cursor += 1
                    yield f"id: {ev['seq']}\nevent: progress\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"
                if sess["status"] != "running" and cursor >= len(sess["events"]):
                    yield "event: complete\ndata: {}\n\n"
                    return
                await asyncio.sleep(0.15)

        return StreamingResponse(
            generate(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @router.post("/{session_id}/stop")
    async def stop_session(session_id: str):
        sess = get_session(session_id)
        if sess["status"] == "running":
            sess["status"] = "stopped"
            sess["finished_at"] = _now()
            emit(sess, "system", "Người vận hành đã nhấn STOP dừng phiên Mixed-Traffic AI.")
            task = tasks.get(session_id)
            if task:
                task.cancel()
        return snapshot(sess, include_post_hoc=True)

    @router.post("/{session_id}/records/{record_id}/review")
    async def triage_record(session_id: str, record_id: int):
        sess = get_session(session_id)
        jpath: Path | None = sess.get("journal_path")
        if jpath is None or not jpath.is_file():
            raise HTTPException(status_code=404, detail="Không tìm thấy SQLite Journal của phiên.")
        try:
            journal = Journal(jpath)
            journal.review(record_id)
        except (ValueError, sqlite3.Error, OverflowError) as exc:
            raise HTTPException(status_code=409, detail="Chỉ có thể triage Unclassified đối với bản ghi ứng viên hợp lệ.") from exc
        return snapshot(sess, include_post_hoc=(sess["status"] != "running"))

    @router.get("/{session_id}/report")
    async def export_report(session_id: str):
        sess = get_session(session_id)
        snap = snapshot(sess, include_post_hoc=True)
        return {
            **snap,
            "report_kind": "mixed_traffic_ai_offline_replay_v12",
            "report_exported_at_utc": _now(),
        }

    return router
