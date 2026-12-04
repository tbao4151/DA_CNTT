"""Verify the public handover against its manifests and the pinned Git source."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from zipfile import ZipFile

from package_final_submission import MATERIALS, ROOT, source_files


ARCHIVE = "Goi-nop/52300179_52300274.zip"
SUMS = "SHA256SUMS.txt"
OFFICE = [path for path in MATERIALS if path.startswith(("Bao-cao/", "Bao-ve/"))]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_manifest(data: bytes, files: dict[str, bytes]) -> None:
    declared = {}
    for line in data.decode("utf-8").splitlines():
        checksum, name = line.split("  ", 1)
        if name in declared or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise ValueError(f"Invalid SHA-256 entry for {name}")
        declared[name] = checksum
    if declared.keys() != files.keys():
        raise ValueError(f"Manifest inventory differs: {sorted(declared.keys() ^ files.keys())}")
    for name, content in files.items():
        if digest(content) != declared[name]:
            raise ValueError(f"SHA-256 mismatch: {name}")


def verify(root: Path) -> None:
    expected = {*OFFICE, ARCHIVE, ARCHIVE + ".sha256", "README.md", "VERSION.txt", SUMS}
    version = (root / "VERSION.txt").read_text(encoding="utf-8")
    if "Dossier version: V12-RC-H4" in version.splitlines():
        expected.update({"Ho-so/DA005_KIEM_CHUNG.pdf", "Ho-so/DA005_CHECKLIST_NOP.pdf"})
    paths = {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}
    if paths.keys() != expected or any(p.is_symlink() for p in paths.values()):
        raise ValueError("Unexpected public handover inventory")
    public = {name: path.read_bytes() for name, path in paths.items() if name != SUMS}
    check_manifest(paths[SUMS].read_bytes(), public)
    check_manifest(public[ARCHIVE + ".sha256"], {Path(ARCHIVE).name: public[ARCHIVE]})

    revision = re.search(r"^Source commit: ([0-9a-f]{40})$", version, re.MULTILINE)
    if not revision or "Signed plan PDF included: no" not in version.splitlines():
        raise ValueError("Public ZIP requires pinned source and unsigned materials")
    doc_pins = [line.removeprefix("Documentation commit: ") for line in version.splitlines()
                if line.startswith("Documentation commit:")]
    if len(doc_pins) > 1 or any(not re.fullmatch(r"[0-9a-f]{40}", pin) for pin in doc_pins):
        raise ValueError("Invalid documentation commit")
    source = dict(source_files(revision[1], doc_pins[0] if doc_pins else None))
    source["San-pham/README.md"] = source["San-pham/docs/DA005_FINAL_SUBMISSION.md"]
    source["readme.txt"] = source["San-pham/readme.txt"]
    with ZipFile(paths[ARCHIVE]) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or set(names) != {*source, *MATERIALS, "VERSION.txt", SUMS}:
            raise ValueError("ZIP inventory differs from the release allowlist")
        if archive.testzip() is not None:
            raise ValueError("ZIP failed CRC verification")
        files = {name: archive.read(name) for name in names if name != SUMS}
        check_manifest(archive.read(SUMS), files)
        for name, content in {**source, **{key: public[key] for key in [*OFFICE, "VERSION.txt"]}}.items():
            if content != files[name]:
                raise ValueError(f"ZIP content differs from its public original: {name}")
    print(f"PASS: {len(public)} public hashes, {len(names)} ZIP entries, source {revision[1]}")


if __name__ == "__main__":
    verify(ROOT / "BAO_CAO")
