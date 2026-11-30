"""Build the V11 capture-disjoint sample of public CTU IoT-23 labeled logs."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from prepare_iot23_zeek_experiment import EXPECTED_ZEEK_FIELDS, IOT23_BASE_URL
from blue_team_ai.features import extract_zeek_features
from blue_team_ai.flow_identity import flow_identity
from blue_team_ai.zeek import parse_zeek_conn_log

DESIGN = ROOT / "reports/v11_iot23_design.json"
SPLITS = ("train", "validation", "test")
SOURCE_TYPES = ("time string addr port addr port enum string interval count count string "
                "bool bool count string count count count count set[string] string string").split()
MAPPING = {
    "C&C": "C&C", "C&C-HeartBeat": "C&C",
    "PartOfAHorizontalPortScan": "Port Scan", "DDoS": "DoS/DDoS",
    "FileDownload": "Malicious File Download", "Attack": "Other Attack", "Okiru": "Other Attack",
}
# Only single behaviors with clear source evidence receive a specific category.
COMBINED = {"C&C-FileDownload", "C&C-HeartBeat-FileDownload", "C&C-PartOfAHorizontalPortScan",
            "C&C-HeartBeat-Attack", "PartOfAHorizontalPortScan-Attack", "Okiru-Attack",
            "C&C-Torii", "C&C-Mirai"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def category(binary, detail):
    if binary == "Benign" and detail == "-":
        return "Normal"
    if binary == "Malicious":
        if detail in MAPPING:
            return MAPPING[detail]
        if detail in COMBINED:
            return "Other Attack"
    raise ValueError("Unmapped or contradictory publisher labels: " + repr((binary, detail)))


def validate_design(specs):
    ids = set()
    groups = {}
    for spec in specs:
        cid, split, host = spec["id"], spec["split"], str(ipaddress.ip_address(spec["subject_address"]))
        if (not re.fullmatch(r"[1-9]\d*-1", cid) or cid in ids or split not in SPLITS
                or groups.setdefault(host, split) != split or not 0 < spec["prefix_bytes"] <= 8 * 2**20):
            raise ValueError("Invalid capture allocation")
        ids.add(cid)
    if set(groups.values()) != set(SPLITS):
        raise ValueError("Missing split")


def fetch(cache, spec):
    """Cache an exact HTTP byte range and publisher subject metadata outside Git."""
    cid, limit = spec["id"], spec["prefix_bytes"]
    base = f"{IOT23_BASE_URL}/CTU-IoT-Malware-Capture-{cid}"
    log_directory = spec.get("log_directory", "bro")
    if log_directory not in ("bro", "labeled"):
        raise ValueError("Unexpected source directory")
    url = f"{base}/{log_directory}/conn.log.labeled"
    folder = cache / cid
    if not folder.exists():
        with TemporaryDirectory(dir=cache) as staging:
            dest = Path(staging) / cid
            dest.mkdir()
            req = Request(url, headers={"Range": f"bytes=0-{limit-1}", "Accept-Encoding": "identity"})
            with urlopen(req, timeout=90) as res:
                raw = res.read(limit + 1)
                m = re.fullmatch(r"bytes 0-(\d+)/(\d+)", res.headers.get("Content-Range", ""))
                if res.status == 206 and m and int(m[1]) + 1 == len(raw):
                    total = int(m[2])
                elif res.status == 200 and int(res.headers["Content-Length"]) == len(raw):
                    total = len(raw)
                else:
                    raise ValueError("Incomplete or unexpected range response")
                if len(raw) != min(limit, total):
                    raise ValueError("Source byte range mismatch")
            with urlopen(base + "/README.md", timeout=45) as res:
                readme = res.read(262145)
                if len(readme) > 262144:
                    raise ValueError("Unexpected metadata size")
            (dest / "prefix").write_bytes(raw)
            (dest / "readme").write_bytes(readme)
            (dest / "source.json").write_bytes(canonical({
                "url": url, "source_bytes_full": total, "downloaded_bytes": len(raw),
                "source_sha256_downloaded": sha(raw), "readme_url": base + "/README.md",
                "readme_sha256": sha(readme),
            }))
            dest.rename(folder)
    meta = json.loads((folder / "source.json").read_bytes())
    raw, readme = (folder / "prefix").read_bytes(), (folder / "readme").read_bytes()
    if (meta["url"] != url or len(raw) != min(limit, meta["source_bytes_full"])
            or len(raw) != meta["downloaded_bytes"] or sha(raw) != meta["source_sha256_downloaded"]
            or sha(readme) != meta["readme_sha256"]):
        raise ValueError("Source cache integrity mismatch")
    subject = re.search(rb"Infected (?:host|device):\s*([\d.]+)", readme, re.I)
    if not subject or subject[1].decode() != spec["subject_address"]:
        raise ValueError(f"Publisher subject-address mismatch for {cid}")
    return raw, meta


def read_source(data, partial):
    # Do not interpret the trailing partial record as a complete flow.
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
        rows.append(("\t".join(cols[:20] + [tunnel]), binary, detail, category(binary, detail)))
    if not rows:
        raise ValueError("Empty capture")
    return ("\n".join(header) + "\n").encode(), rows, len(data) - len(body)


def parsed_batches(header, rows):
    # The existing parser rejects repeated UIDs per batch. Parse the first pass
    # in UID-unique blocks so the corpus-wide duplicate policy sees every row.
    batch, uids = [], set()
    for row in rows:
        uid = row[0].split("\t", 2)[1]
        if len(batch) == 1024 or uid in uids:
            yield from parse_block(header, batch)
            batch, uids = [], set()
        batch.append(row)
        uids.add(uid)
    if batch:
        yield from parse_block(header, batch)


def parse_block(header, batch):
    strip = ("\n".join(r[0] for r in batch) + "\n").encode()
    return zip(parse_zeek_conn_log(header + strip), batch, strict=True)


def register(index, key, cid, split):
    previous = index.setdefault(key, (cid, split))
    if previous[1] != split:
        raise ValueError("Cross-split flow or UID reuse")
    if previous[0] != cid:
        raise ValueError("Cross-capture flow or UID reuse")


def build(output, design, verify=None):
    output = output.resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("Private corpus must reside outside Git")
    output.mkdir(parents=True, exist_ok=True)
    cache = output / "sources"
    cache.mkdir(exist_ok=True)
    validate_design(design["captures"])
    inventory, uid_index, flow_index = {}, {}, {}
    supports = {split: Counter() for split in SPLITS}
    origins = defaultdict(set)
    with TemporaryDirectory(dir=output) as tmp:
        corpus = Path(tmp) / "corpus"
        corpus.mkdir()
        for spec in design["captures"]:
            cid, split = spec["id"], spec["split"]
            raw, meta = fetch(cache, spec)
            header, rows, discarded = read_source(raw, len(raw) < meta["source_bytes_full"])
            folder = corpus / cid
            folder.mkdir()
            ids, keys = Counter(), Counter()
            # Quarantine ALL members of ambiguous identity groups, even if labels differ.
            for flow, _ in parsed_batches(header, rows):
                key = flow_identity(flow)[1:]
                uid = flow["uid"]
                register(uid_index, uid, cid, split)
                register(flow_index, key, cid, split)
                ids[uid] += 1
                keys[key] += 1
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
            inventory[cid] = {**spec, **meta, "rows_before": len(rows), "rows_clean": classes.total(),
                              "partial_tail_bytes": discarded, "rows_quarantined": len(rows)-classes.total(),
                              "duplicate_uid_groups": sum(n > 1 for n in ids.values()),
                              "duplicate_time_tuple_groups": sum(n > 1 for n in keys.values()),
                              "missing_feature_counts": missing, "publisher_labels": details, "classes": classes,
                              "clean_log_sha256": sha((folder / "conn.log").read_bytes()),
                              "labels_sha256": sha((folder / "labels.csv").read_bytes())}
        manifest = {"version": design["version"], "design_sha256": sha(canonical(design)),
                    "taxonomy_version": design["taxonomy_version"], "doi": design["doi"], "license": design["license"],
                    "captures": inventory, "support": supports,
                    "rows_before": sum(c["rows_before"] for c in inventory.values()),
                    "rows_clean": sum(c["rows_clean"] for c in inventory.values()),
                    "rows_by_split": {s: c.total() for s, c in supports.items()},
                    "max_min_supported_class_ratio": {s: max(c.values())/min(c.values()) for s, c in supports.items()},
                    "cross_split_duplicate_uids": 0, "cross_split_duplicate_time_tuples": 0,
                    "cross_split_subject_addresses": 0, "shared_originator_addresses": {
                        f"{a}/{b}": len(origins[a] & origins[b])
                        for i, a in enumerate(SPLITS) for b in SPLITS[i+1:]}}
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
    p.add_argument("--verify", type=Path, help="Require equality with this published manifest")
    args = p.parse_args()
    print(build(args.output, json.loads(DESIGN.read_bytes()), args.verify))
