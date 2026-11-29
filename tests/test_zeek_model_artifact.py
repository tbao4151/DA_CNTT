"""Synthetic-only Zeek JSON research artifact tests; NOT genuine detection evidence."""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.model_artifact import (
    build_zeek_research_artifact, score_zeek_research_rows,
    validate_zeek_research_artifact,
)
from blue_team_ai.offline_baseline import (
    THRESHOLDS, _frame, _scores, make_zeek_research_pipeline,
)
from test_zeek_offline_baseline import _dataset
from test_zeek_lab_cli import _lab_files

DIGEST = "a" * 64


def test_data_only_export_matches_actual_sklearn_predictions():
    dataset = _dataset()
    artifact = build_zeek_research_artifact(dataset, input_manifest_sha256=DIGEST)
    assert artifact["test_scored"] is False
    assert artifact["executable_serialization"] is False
    assert artifact["automated_alerts"] is False
    assert artifact["feature_schema_version"] == 1
    assert artifact["feature_columns"] == list(dataset.feature_columns)
    assert artifact["train_source_sha256"] != artifact["validation_source_sha256"]
    assert "test_metrics" not in artifact
    assert "test_source_sha256" not in artifact
    assert "operator-note-" not in json.dumps(artifact)
    assert "192.168.56." not in json.dumps(artifact)
    assert "N0" not in json.dumps(artifact)

    reference = make_zeek_research_pipeline()
    reference.fit(_frame(dataset.features["train"]), dataset.labels["train"])
    validation = reference.predict_proba(_frame(dataset.features["validation"]))[:, 1]
    candidates = {
        t: _scores(dataset.labels["validation"], validation, t)
        for t in THRESHOLDS
    }
    selected = max(THRESHOLDS, key=lambda t: (candidates[t]["f1"], -candidates[t]["fp"], t))
    assert artifact["selected_threshold"] == selected

    for split in ("train", "validation", "test"):
        expected = reference.predict_proba(_frame(dataset.features[split]))[:, 1]
        actual = score_zeek_research_rows(artifact, dataset.features[split])
        for row, probability in zip(actual, expected, strict=True):
            assert row["attack_probability"] == pytest.approx(float(probability), abs=1e-12)
            assert row["predicted_attack"] == (probability >= selected)

    # JSON round-trip contains data, not executable Python object serialization.
    restored = json.loads(json.dumps(artifact, allow_nan=False))
    assert score_zeek_research_rows(restored, dataset.features["test"]) == (
        score_zeek_research_rows(artifact, dataset.features["test"])
    )


def test_unknown_categories_missing_measurements_and_test_labels_do_not_change_fit():
    dataset = _dataset()
    artifact = build_zeek_research_artifact(dataset, input_manifest_sha256=DIGEST)
    changed = copy.deepcopy(dataset)
    changed.labels["test"] = [1, 0]
    changed.features["test"][0]["proto"] = "new_protocol"
    changed.features["test"][0]["service"] = "never_seen"
    changed.features["test"][0]["duration_s"] = None
    assert build_zeek_research_artifact(changed, input_manifest_sha256=DIGEST) == artifact
    reference = make_zeek_research_pipeline()
    reference.fit(_frame(dataset.features["train"]), dataset.labels["train"])
    expected = reference.predict_proba(_frame(changed.features["test"]))[:, 1]
    scored = score_zeek_research_rows(artifact, changed.features["test"])
    for item, probability in zip(scored, expected, strict=True):
        assert item["attack_probability"] == pytest.approx(float(probability), abs=1e-12)


@pytest.mark.parametrize("mutation", [
    lambda a: a.update(selected_threshold=True),
    lambda a: a.update(intercept=float("nan")),
    lambda a: a.update(test_scored=True),
    lambda a: a.update(executable_serialization=True),
    lambda a: a.update(feature_schema_version=999),
    lambda a: a.update(input_manifest_sha256="x"),
    lambda a: a["numeric_parameters"]["src_port"].update(scale=0),
    lambda a: a["categorical_adjustments"]["proto"].update(tcp=float("inf")),
    lambda a: a.update(extra_pickle_payload="unsafe"),
    lambda a: a.update(validation_source_sha256=a["train_source_sha256"]),
])
def test_tampered_artifact_rejected(mutation):
    artifact = build_zeek_research_artifact(_dataset(), input_manifest_sha256=DIGEST)
    mutation(artifact)
    with pytest.raises(ValueError):
        validate_zeek_research_artifact(artifact)



def test_huge_integer_json_model_parameters_fail_closed_at_validate_and_score():
    # A forged data-only JSON model may contain integers beyond float range.
    # All numeric model gates must raise ValueError, never OverflowError.
    dataset = _dataset()
    artifact = build_zeek_research_artifact(dataset, input_manifest_sha256=DIGEST)
    mutations = (
        lambda a: a.update(selected_threshold=10**400),
        lambda a: a.update(intercept=-(10**400)),
        lambda a: a["categorical_adjustments"]["proto"].update(tcp=10**400),
        lambda a: a["numeric_parameters"]["src_port"].update(median=10**400),
        lambda a: a["numeric_parameters"]["src_port"].update(weight=-(10**400)),
    )
    for mutate in mutations:
        forged = copy.deepcopy(artifact)
        mutate(forged)
        # Exercise the same data-only JSON round-trip as an offline loader.
        forged = json.loads(json.dumps(forged, allow_nan=False))
        with pytest.raises(ValueError):
            validate_zeek_research_artifact(forged)
        with pytest.raises(ValueError):
            score_zeek_research_rows(forged, dataset.features["test"])


def test_score_refuses_label_ip_uid_and_invalid_numeric_values():
    dataset = _dataset()
    artifact = build_zeek_research_artifact(dataset, input_manifest_sha256=DIGEST)
    row = dict(dataset.features["test"][0])
    for key, value in (("label", 1), ("uid", "sensitive"), ("src_ip", "192.168.56.1")):
        modified = {**row, key: value}
        with pytest.raises(ValueError):
            score_zeek_research_rows(artifact, [modified])
    for value in (float("nan"), -1, True, 1e13):
        modified = {**row, "src_port": value}
        with pytest.raises(ValueError):
            score_zeek_research_rows(artifact, [modified])


def test_export_cli_is_private_scope_checked_exclusive_and_never_scores_test(tmp_path):
    manifest = _lab_files(tmp_path / "private")
    output = manifest.parent / "zeek-model.json"
    command = [
        sys.executable, str(ROOT / "scripts" / "export_zeek_model.py"),
        "--manifest", str(manifest), "--output", str(output),
        "--cidr", "192.168.56.0/24",
    ]
    proc = subprocess.run(command, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    artifact = json.loads(output.read_text(encoding="utf-8"))
    validate_zeek_research_artifact(artifact)
    assert artifact["input_manifest_sha256"] == hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert artifact["test_scored"] is False
    assert artifact["live_capture"] is False
    assert artifact["automated_alerts"] is False
    assert "artifact_sha256=" + hashlib.sha256(output.read_bytes()).hexdigest() in proc.stdout
    for private in ("192.168.56.", "N2", "A2", "private-operator-note"):
        assert private not in output.read_text(encoding="utf-8")
    assert subprocess.run(command, capture_output=True).returncode == 1
    assert artifact == json.loads(output.read_text(encoding="utf-8"))

    blocked = manifest.parent / "blocked.json"
    wrong_scope = command[:-1] + ["10.42.0.0/16"]
    wrong_scope[wrong_scope.index(str(output))] = str(blocked)
    assert subprocess.run(wrong_scope, capture_output=True).returncode == 1
    assert not blocked.exists()
    outside = tmp_path / "outside.json"
    wrong_path = command.copy()
    wrong_path[wrong_path.index(str(output))] = str(outside)
    assert subprocess.run(wrong_path, capture_output=True).returncode == 1
    assert not outside.exists()


def test_export_and_scoring_allow_public_corpus_manifest_but_enforce_cidr_on_new_log(tmp_path):
    manifest = _lab_files(tmp_path / "public-corpus")
    spec = json.loads(manifest.read_text(encoding="utf-8"))
    for entry in spec["captures"]:
        log = manifest.parent / entry["log_path"]
        raw = log.read_bytes().replace(b"192.168.56.20", b"93.184.216.34")
        log.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        entry["source_sha256"] = digest
        labels = manifest.parent / entry["labels_path"]
        ann = json.loads(labels.read_text(encoding="utf-8"))
        ann["source_sha256"] = digest
        labels.write_text(json.dumps(ann), encoding="utf-8")
        entry["labels_sha256"] = hashlib.sha256(labels.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(spec), encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest.read_bytes()).hexdigest()

    # Refused without --allow-public-corpus-endpoints under lab CIDR
    refused = manifest.parent / "refused-model.json"
    assert subprocess.run([
        sys.executable, str(ROOT / "scripts" / "export_zeek_model.py"),
        "--manifest", str(manifest), "--output", str(refused),
        "--cidr", "192.168.56.0/24",
    ], capture_output=True).returncode == 1
    assert not refused.exists()

    # Accepted with --allow-public-corpus-endpoints
    model_out = manifest.parent / "public-corpus-model.json"
    proc = subprocess.run([
        sys.executable, str(ROOT / "scripts" / "export_zeek_model.py"),
        "--manifest", str(manifest), "--output", str(model_out),
        "--allow-public-corpus-endpoints",
    ], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    model_sha = hashlib.sha256(model_out.read_bytes()).hexdigest()

    # A NEW capture with public IPs MUST STILL be refused even with --allow-public-corpus-manifest
    public_new = (manifest.parent / spec["captures"][0]["log_path"]).read_bytes().replace(
        b"\tN0\t", b"\tCNewPublic1\t",
    ).replace(b"\tA0\t", b"\tCNewPublic2\t").replace(b"\t52344\t", b"\t59999\t")
    new_dir = tmp_path / "new-cap"
    new_dir.mkdir()
    new_log = new_dir / "conn.log"
    new_log.write_bytes(public_new)
    bad_pred = new_dir / "predictions.json"
    assert subprocess.run([
        sys.executable, str(ROOT / "scripts" / "score_zeek_new_log.py"),
        "--model", str(model_out), "--expected-model-sha256", model_sha,
        "--log", str(new_log), "--expected-log-sha256", hashlib.sha256(public_new).hexdigest(),
        "--cidr", "192.168.56.0/24",
        "--manifest", str(manifest), "--expected-manifest-sha256", manifest_sha,
        "--allow-public-corpus-manifest",
        "--output", str(bad_pred),
    ], capture_output=True).returncode == 1
    assert not bad_pred.exists()

    # A NEW capture strictly inside 192.168.77.0/24 succeeds with --allow-public-corpus-manifest
    lab_new = (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#open\t2026-11-29-02-00-00\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
        "service\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\t"
        "local_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\t"
        "resp_ip_bytes\ttunnel_parents\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\t"
        "count\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\t"
        "count\tset[string]\n"
        "1764381600.100000\tCLabFresh01\t192.168.77.1\t55123\t192.168.77.20\t22\ttcp\t"
        "ssh\t0.12\t100\t200\tSF\t-\t-\t0\tShADadFf\t4\t300\t4\t400\t(empty)\n"
        "#close\t2026-11-29-02-01-00\n"
    ).encode("utf-8")
    lab_dir = tmp_path / "lab-cap"
    lab_dir.mkdir()
    lab_log = lab_dir / "conn.log"
    lab_log.write_bytes(lab_new)
    good_pred = lab_dir / "predictions.json"
    score_proc = subprocess.run([
        sys.executable, str(ROOT / "scripts" / "score_zeek_new_log.py"),
        "--model", str(model_out), "--expected-model-sha256", model_sha,
        "--log", str(lab_log), "--expected-log-sha256", hashlib.sha256(lab_new).hexdigest(),
        "--cidr", "192.168.77.0/24",
        "--manifest", str(manifest), "--expected-manifest-sha256", manifest_sha,
        "--allow-public-corpus-manifest",
        "--output", str(good_pred),
    ], capture_output=True, text=True, check=False)
    assert score_proc.returncode == 0, score_proc.stderr
    assert good_pred.is_file()
