#!/usr/bin/env python3
"""Download and verify CTU-13 Scenario 7 bidirectional flow logs from CTU."""
import csv
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import Request, urlopen

SOURCE = (
    "https://mcfp.felk.cvut.cz/publicDatasets/"
    "CTU-Malware-Capture-Botnet-48/"
    "detailed-bidirectional-flow-labels/capture20110816-2.binetflow"
)
EXPECTED_FIELDS = [
    "StartTime", "Dur", "Proto", "SrcAddr", "Sport", "Dir", "DstAddr",
    "Dport", "State", "sTos", "dTos", "TotPkts", "TotBytes",
    "SrcBytes", "Label",
]
ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = ROOT / "data" / "raw" / "ctu13_scenario_07"
TARGET = TARGET_DIR / "capture20110816-2.binetflow"
METADATA = TARGET_DIR / "metadata.json"

def validate(path: Path):
    counts = Counter()
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as file:
        reader = csv.reader(file)
        fields = next(reader)
        if fields != EXPECTED_FIELDS:
            raise ValueError(f"Unexpected header: {fields!r}")
        rows = 0
        for line_number, row in enumerate(reader, 2):
            if len(row) != len(EXPECTED_FIELDS):
                raise ValueError(f"Row {line_number}: expected 15 columns, got {len(row)}")
            label = row[-1]
            if "Background" in label:
                counts["Background"] += 1
            elif "Botnet" in label:
                counts["Botnet-related"] += 1
            elif "Normal" in label:
                counts["Normal"] += 1
            else:
                counts["Other"] += 1
            rows += 1
    if rows < 1000:
        raise ValueError(f"Unexpectedly few records ({rows}); download may be incomplete")
    return rows, counts

def verify(path: Path, manifest: dict):
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != manifest["sha256"]:
            raise ValueError("CTU-13 SHA-256 differs from the published manifest")
    rows, labels = validate(path)
    if rows != manifest["record_count"] or labels != manifest["coarse_label_counts"]:
        raise ValueError("CTU-13 row or label counts differ from the published manifest")


def main():
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(METADATA.read_text(encoding="utf-8"))
    if not TARGET.is_file():
        print(f"Downloading from official CTU source: {SOURCE}", flush=True)
        request = Request(SOURCE, headers={"User-Agent": "DA005-TDTU-academic-project/1.0"})
        with NamedTemporaryFile(dir=TARGET_DIR, suffix=".part", delete=False) as staging:
            temp = Path(staging.name)
        try:
            with urlopen(request, timeout=120) as response, temp.open("wb") as out:
                if response.status != 200:
                    raise RuntimeError(f"Unexpected HTTP status: {response.status}")
                while chunk := response.read(1024 * 1024):
                    out.write(chunk)
            verify(temp, manifest)
            try:
                os.link(temp, TARGET)
            except FileExistsError:
                verify(TARGET, manifest)
        finally:
            temp.unlink(missing_ok=True)
    else:
        print(f"Using existing file: {TARGET}", flush=True)
        verify(TARGET, manifest)
    print(json.dumps(manifest, ensure_ascii=False, indent=2), flush=True)

if __name__ == "__main__":
    main()
