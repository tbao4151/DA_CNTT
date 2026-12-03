"""Offline V11 corpus integrity and leakage regression fixtures."""
import copy
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prepare_iot23_v11 as corpus
from test_iot23_zeek_preparation import _synthetic_iot23_labeled


def test_capture_groups_and_taxonomy():
    design = json.loads(corpus.DESIGN.read_bytes())
    corpus.validate_design(design["captures"])
    bad = copy.deepcopy(design["captures"])
    bad[-1]["subject_address"] = bad[0]["subject_address"]
    with pytest.raises(ValueError, match="allocation"):
        corpus.validate_design(bad)
    assert corpus.category("Malicious", "C&C-FileDownload") == "Other Attack"
    with pytest.raises(ValueError, match="Unmapped"):
        corpus.category("Benign", "DDoS")


def test_trailing_range_and_schema():
    data = _synthetic_iot23_labeled(1).split(b"#close")[0]
    header, rows, discarded = corpus.read_source(data + b"partial", True)
    assert (len(rows), discarded) == (2, 7)
    assert b"label" not in header
    assert all("Benign" not in row[0] and "Malicious" not in row[0] for row in rows)
    with pytest.raises(ValueError, match="types"):
        corpus.read_source(data.replace(b"interval", b"string"), False)


def test_quarantine_both_duplicates_and_detect_cross_split(tmp_path, monkeypatch):
    design = json.loads(corpus.DESIGN.read_bytes())
    specs = [next(x for x in design["captures"] if x["split"] == s) for s in corpus.SPLITS]
    design["captures"] = specs
    samples = {x["id"]: _synthetic_iot23_labeled(i) for i, x in enumerate(specs, 1)}
    first = specs[0]["id"]
    body = samples[first].split(b"#close")[0]
    samples[first] = body + body.splitlines(keepends=True)[-1].replace(b"CSynAttack", b"CSameFlow")
    def local_fetch(cache, spec):
        data = samples[spec["id"]]
        return data, {"source_bytes_full": len(data)}
    monkeypatch.setattr(corpus, "fetch", local_fetch)
    path = corpus.build(tmp_path, design)
    manifest = json.loads((path / "manifest.json").read_bytes())
    assert (manifest["rows_before"], manifest["rows_clean"]) == (7, 5)
    assert manifest["captures"][first]["rows_quarantined"] == 2
    assert path.name == corpus.sha((path / "manifest.json").read_bytes())
    assert corpus.build(tmp_path, design, path / "manifest.json") == path
    samples[specs[-1]["id"]] = samples[first].replace(b"CSyn", b"COther")
    with pytest.raises(ValueError, match="Cross-split"):
        corpus.build(tmp_path, design)
