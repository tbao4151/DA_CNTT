"""Build the expanded V11-6 capture-disjoint and host-disjoint CTU IoT-23 corpus."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import ipaddress
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from prepare_iot23_zeek_experiment import IOT23_BASE_URL
from prepare_iot23_v11 import SPLITS, canonical, parsed_batches, read_source, register, sha
from blue_team_ai.features import extract_zeek_features
from blue_team_ai.flow_identity import flow_identity

DESIGN = ROOT / "reports/v11_6_iot23_design.json"
ALLOWED_KINDS = ("malware", "honeypot")
MAPPING_V2 = {
    "C&C": "C&C",
    "C&C-HeartBeat": "C&C",
    "C&C-Torii": "C&C",
    "C&C-Mirai": "C&C",
    "C&C-FileDownload": "C&C",
    "C&C-HeartBeat-FileDownload": "C&C",
    "C&C-HeartBeat-Attack": "C&C",
    "PartOfAHorizontalPortScan": "Port Scan",
    "PartOfAHorizontalPortScan-Attack": "Port Scan",
    "DDoS": "DoS/DDoS",
    "FileDownload": "Malicious File Download",
    "Attack": "Other Attack",
    "Okiru": "Other Attack",
    "Okiru-Attack": "Other Attack",
    "C&C-PartOfAHorizontalPortScan": "Other Attack",
}


def scenario_prefix(kind: str, cid: str) -> str:
    if kind == "malware":
        return f"CTU-IoT-Malware-Capture-{cid}"
    if kind == "honeypot":
        return f"CTU-Honeypot-Capture-{cid}"
    raise ValueError(f"Unsupported capture kind: {kind}")


def cache_key(spec: dict) -> str:
    return f"{spec['kind']}-{spec['id']}"


def category_v2(binary: str, detail: str) -> str:
    if binary in ("Benign", "benign") and detail == "-":
        return "Normal"
    if binary == "Malicious" and detail in MAPPING_V2:
        return MAPPING_V2[detail]
    raise ValueError("Unmapped or contradictory publisher labels: " + repr((binary, detail)))


def validate_design_v11_6(specs: list[dict]) -> None:
    keys = set()
    groups: dict[str, str] = {}
    for spec in specs:
        kind = spec["kind"]
        cid = spec["id"]
        split = spec["split"]
        host = str(ipaddress.ip_address(spec["subject_address"]))
        k = (kind, cid)
        if (
            kind not in ALLOWED_KINDS
            or not re.fullmatch(r"[1-9]\d*-1", cid)
            or k in keys
            or split not in SPLITS
            or groups.setdefault(host, split) != split
            or not 0 < spec["prefix_bytes"] <= 8 * 2**20
        ):
            raise ValueError(f"Invalid V11-6 capture allocation: {spec}")
        keys.add(k)
    if set(groups.values()) != set(SPLITS):
        raise ValueError("Missing split")


def fetch_v11_6(cache: Path, spec: dict, cache_from: Path | None = None) -> tuple[bytes, dict]:
    """Fetch or reuse bounded HTTP range and verify publisher subject metadata."""
    cid, kind, limit = spec["id"], spec["kind"], int(spec["prefix_bytes"])
    base = f"{IOT23_BASE_URL}/{scenario_prefix(kind, cid)}"
    log_directory = spec.get("log_directory", "bro")
    if log_directory not in ("bro", "labeled"):
        raise ValueError("Unexpected source directory")
    url = f"{base}/{log_directory}/conn.log.labeled"
    folder = cache / cache_key(spec)
    if not folder.exists() and cache_from is not None:
        donor = cache_from / cid
        if (donor / "source.json").exists():
            donor_meta = json.loads((donor / "source.json").read_bytes())
            donor_raw = (donor / "prefix").read_bytes()
            donor_readme = (donor / "readme").read_bytes()
            if (
                donor_meta["url"] == url
                and sha(donor_raw) == donor_meta["source_sha256_downloaded"]
                and sha(donor_readme) == donor_meta["readme_sha256"]
                and len(donor_raw) == min(limit, donor_meta["source_bytes_full"])
            ):
                with TemporaryDirectory(dir=cache) as staging:
                    dest = Path(staging) / folder.name
                    dest.mkdir()
                    (dest / "prefix").write_bytes(donor_raw)
                    (dest / "readme").write_bytes(donor_readme)
                    (dest / "source.json").write_bytes((donor / "source.json").read_bytes())
                    dest.rename(folder)
    if not folder.exists():
        with TemporaryDirectory(dir=cache) as staging:
            dest = Path(staging) / folder.name
            dest.mkdir()
            req = Request(url, headers={"Range": f"bytes=0-{limit-1}", "Accept-Encoding": "identity"})
            with urlopen(req, timeout=120) as res:
                raw = res.read(limit + 1)
                m = re.fullmatch(r"bytes 0-(\d+)/(\d+)", res.headers.get("Content-Range", ""))
                if res.status == 206 and m and int(m[1]) + 1 == len(raw):
                    total = int(m[2])
                elif res.status == 200 and int(res.headers["Content-Length"]) == len(raw):
                    total = len(raw)
                else:
                    raise ValueError(f"Incomplete or unexpected range response for {folder.name}")
                if len(raw) != min(limit, total):
                    raise ValueError(f"Source byte range mismatch for {folder.name}")
            with urlopen(base + "/README.md", timeout=45) as res:
                readme = res.read(262145)
                if len(readme) > 262144:
                    raise ValueError("Unexpected metadata size")
            (dest / "prefix").write_bytes(raw)
            (dest / "readme").write_bytes(readme)
            (dest / "source.json").write_bytes(canonical({
                "url": url,
                "source_bytes_full": total,
                "downloaded_bytes": len(raw),
                "source_sha256_downloaded": sha(raw),
                "readme_url": base + "/README.md",
                "readme_sha256": sha(readme),
            }))
            dest.rename(folder)
    meta = json.loads((folder / "source.json").read_bytes())
    raw, readme = (folder / "prefix").read_bytes(), (folder / "readme").read_bytes()
    if (
        meta["url"] != url
        or len(raw) != min(limit, meta["source_bytes_full"])
        or len(raw) != meta["downloaded_bytes"]
        or sha(raw) != meta["source_sha256_downloaded"]
        or sha(readme) != meta["readme_sha256"]
    ):
        raise ValueError(f"Source cache integrity mismatch for {folder.name}")
    readme_text = readme.decode("utf-8", errors="replace")
    subject = re.search(r"(?:Infected (?:host|device)|IP address):\s*(\d+\.\d+\.\d+\.\d+)", readme_text, re.I)
    if subject:
        if subject[1] != spec["subject_address"]:
            raise ValueError(f"Publisher subject-address mismatch for {folder.name}: {subject[1]}")
    elif "readme_marker" in spec:
        if spec["readme_marker"] not in readme_text:
            raise ValueError(f"Publisher readme_marker missing for {folder.name}")
    else:
        raise ValueError(f"Publisher subject-address missing for {folder.name}")
    return raw, meta


def read_source_v2(data: bytes, partial: bool) -> tuple[bytes, list[tuple[str, str, str, str]], int]:
    header, rows, discarded = read_source.__wrapped__(data, partial) if hasattr(read_source, "__wrapped__") else _read_source_v2(data, partial)
    return header, rows, discarded


def _read_source_v2(data: bytes, partial: bool) -> tuple[bytes, list[tuple[str, str, str, str]], int]:
    from prepare_iot23_v11 import SOURCE_TYPES
    from prepare_iot23_zeek_experiment import EXPECTED_ZEEK_FIELDS

    body = data[:data.rindex(b"\n") + 1] if partial else data
    header, rows = [], []
    fields = types = closed = False
    for line in body.decode("utf-8").splitlines():
        if closed:
            raise ValueError("Unexpected content after #close")
        if line.startswith("#"):
            if line.startswith("#close\t"):
                closed = True
                continue
            if rows:
                raise ValueError("Repeated header in data")
            tokens = line.split()
            if tokens[:1] == ["#fields"]:
                if fields or tokens[1:22] != list(EXPECTED_ZEEK_FIELDS) or tokens[22:] not in (
                        ["label", "detailed-label"], ["label", "det_label"]):
                    raise ValueError("Unexpected fields")
                fields = True
                line = "\t".join(tokens[:22])
            if tokens[:1] == ["#types"]:
                if types or tokens[1:] != SOURCE_TYPES:
                    raise ValueError("Unexpected types")
                types = True
                line = "\t".join(tokens[:22])
            if tokens[:1] == ["#open"]:
                line = "\t".join(tokens[:2])
            header.append(line)
            continue
        if not fields or not types:
            raise ValueError("Missing source schema")
        cols = line.split("\t")
        tail = cols[20].split() if len(cols) == 21 else cols[20:]
        if len(cols) not in (21, 23) or len(tail) != 3:
            raise ValueError("Invalid labeled record")
        tunnel, binary, detail = tail
        rows.append(("\t".join(cols[:20] + [tunnel]), binary, detail, category_v2(binary, detail)))
    if not rows:
        raise ValueError("Empty capture")
    return ("\n".join(header) + "\n").encode(), rows, len(data) - len(body)


def build_v11_6(output: Path, design: dict, verify: Path | None = None, cache_from: Path | None = None) -> Path:
    output = output.resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("Private corpus must reside outside Git")
    output.mkdir(parents=True, exist_ok=True)
    cache = output / "sources"
    cache.mkdir(exist_ok=True)
    validate_design_v11_6(design["captures"])
    inventory, uid_index, flow_index = {}, {}, {}
    supports = {split: Counter() for split in SPLITS}
    origins = defaultdict(set)
    with TemporaryDirectory(dir=output) as tmp:
        corpus = Path(tmp) / "corpus"
        corpus.mkdir()
        for spec in design["captures"]:
            key_name = cache_key(spec)
            split = spec["split"]
            raw, meta = fetch_v11_6(cache, spec, cache_from=cache_from)
            header, rows, discarded = _read_source_v2(raw, len(raw) < meta["source_bytes_full"])
            folder = corpus / key_name
            folder.mkdir()
            ids, keys = Counter(), Counter()
            for flow, _ in parsed_batches(header, rows):
                f_key = flow_identity(flow)[1:]
                uid = flow["uid"]
                register(uid_index, uid, key_name, split)
                register(flow_index, f_key, key_name, split)
                ids[uid] += 1
                keys[f_key] += 1
            details, classes, missing = Counter(), Counter(), Counter()
            with (folder / "conn.log").open("wb") as out, (folder / "labels.csv").open(
                    "w", newline="", encoding="utf-8") as labels:
                writer = csv.writer(labels, lineterminator="\n")
                writer.writerow(["uid", "label", "detailed_label", "category"])
                out.write(header)
                for flow, (line, binary, detail, label) in parsed_batches(header, rows):
                    if ids[flow["uid"]] > 1 or keys[flow_identity(flow)[1:]] > 1:
                        continue
                    features = extract_zeek_features(flow)
                    missing.update(k for k, v in features.items() if v is None)
                    out.write((line + "\n").encode())
                    writer.writerow([flow["uid"], binary, detail, label])
                    origins[split].add(flow["src_ip"])
                    details[binary + "/" + detail] += 1
                    classes[label] += 1
            supports[split].update(classes)
            inventory[key_name] = {
                **spec,
                **meta,
                "rows_before": len(rows),
                "rows_clean": classes.total(),
                "partial_tail_bytes": discarded,
                "rows_quarantined": len(rows) - classes.total(),
                "duplicate_uid_groups": sum(n > 1 for n in ids.values()),
                "duplicate_time_tuple_groups": sum(n > 1 for n in keys.values()),
                "missing_feature_counts": missing,
                "publisher_labels": details,
                "classes": classes,
                "clean_log_sha256": sha((folder / "conn.log").read_bytes()),
                "labels_sha256": sha((folder / "labels.csv").read_bytes()),
            }
        manifest = {
            "version": design["version"],
            "design_sha256": sha(canonical(design)),
            "taxonomy_version": design["taxonomy_version"],
            "doi": design["doi"],
            "license": design["license"],
            "captures": inventory,
            "support": supports,
            "rows_before": sum(c["rows_before"] for c in inventory.values()),
            "rows_clean": sum(c["rows_clean"] for c in inventory.values()),
            "rows_by_split": {s: c.total() for s, c in supports.items()},
            "max_min_supported_class_ratio": {s: max(c.values()) / min(c.values()) for s, c in supports.items()},
            "cross_split_duplicate_uids": 0,
            "cross_split_duplicate_time_tuples": 0,
            "cross_split_subject_addresses": 0,
            "shared_originator_addresses": {
                f"{a}/{b}": len(origins[a] & origins[b])
                for i, a in enumerate(SPLITS) for b in SPLITS[i + 1:]
            },
        }
        payload = canonical(manifest)
        if verify and json.loads(verify.read_bytes()) != json.loads(payload):
            raise ValueError("Corpus differs from registered manifest")
        (corpus / "manifest.json").write_bytes(payload)
        dest = output / sha(payload)
        if dest.exists():
            for f in corpus.rglob("*"):
                if f.is_file() and f.read_bytes() != (dest / f.relative_to(corpus)).read_bytes():
                    raise ValueError("Existing corpus differs at same manifest digest")
        else:
            corpus.rename(dest)
    return dest


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--cache-from", type=Path, help="Optional existing V11 source cache directory to reuse")
    p.add_argument("--verify", type=Path, help="Require equality with this published manifest")
    args = p.parse_args()
    print(build_v11_6(args.output, json.loads(DESIGN.read_bytes()), verify=args.verify, cache_from=args.cache_from))
