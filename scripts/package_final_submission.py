"""Package the DA005 defense materials and the public product from a pinned Git commit."""
from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
REPORT = "Bao-cao/DA005_BAO_CAO_CUOI_KY_2026"
DEFENSE = "Bao-ve/DA005_BAO_VE_2026"
POSTER = "Bao-ve/DA005_POSTER_2026"
MATERIALS = (
    REPORT + ".docx", REPORT + ".pdf", DEFENSE + ".pptx", DEFENSE + ".pdf",
    POSTER + ".pptx", POSTER + ".pdf", "Hanh-chinh/HUONG_DAN_NOP.txt",
    "Khong-dua-vao-goi/DANH_MUC_LOAI_TRU.txt",
)
SIGNED_PLAN = "Hanh-chinh/Ke_hoach_co_chu_ky_GVHD.pdf"
PRODUCT_ROOTS = (
    "src", "scripts", "reports", "frontend", "pages", ".streamlit",
    "app.py", "requirements.txt", "requirements-app.txt", "requirements-v11-research.txt",
    "readme.txt", "start_backend.ps1", "start_frontend.ps1", "docs/figures",
    "data/raw/unsw_nb15/metadata.json", "data/raw/ctu13_scenario_07/metadata.json",
    ":(glob)docs/DA005*.md",
    "tests/test_upload.py", "tests/test_zeek_features.py", "tests/test_red_team_scenario_policy.py",
    "tests/test_iot23_v11_7.py", "tests/test_v11_monitor.py", "tests/test_v12_mixed_ai_sessions.py",
)
# Historical packaging or workstation-only analysis utilities outside the product entry points.
OMIT = {
    "scripts/build_v12_delivery.py", "scripts/evaluate_mixed_traffic_v11_8.py",
    "scripts/verify_v11_7_runtime.py",
}
# Only these public guides can be taken from a separate documentation commit.
DOSSIER_GUIDES = (
    "docs/DA005_ACCEPTANCE_MATRIX.md", "docs/DA005_RESEARCH_REPORT_V8.md",
    "docs/DA005_SYSTEM_ARCHITECTURE.md", "docs/DA005_V11_8_FINAL_INTEGRATION.md",
    "docs/DA005_FINAL_SUBMISSION.md",
)
SOURCE_EXTENSIONS = {
    ".py", ".sh", ".ps1", ".mjs", ".ts", ".tsx", ".css", ".svg", ".png",
    ".json", ".toml", ".md", ".txt", ".example",
}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def commit_id(revision: str) -> str:
    return git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()


def source_files(revision: str, documentation_revision: str | None = None):
    # Keep archived source bytes independent of the packager's checkout settings.
    archive = git("-c", "core.autocrlf=false", "-c", "core.eol=lf",
                  "archive", "--format=zip", revision, "--", *PRODUCT_ROOTS)
    with ZipFile(BytesIO(archive)) as source:
        for entry in source.infolist():
            name = entry.filename
            if entry.is_dir() or name in OMIT:
                continue
            path = PurePosixPath(name)
            if (path.suffix not in SOURCE_EXTENSIONS or name.endswith(".env")
                    or (path.suffix == ".example" and name != "frontend/.env.example")
                    or (entry.external_attr >> 16) & 0o170000 == 0o120000):
                raise ValueError(f"Unexpected source file: {name}")
            content = (git("show", f"{documentation_revision}:{name}")
                       if documentation_revision and name in DOSSIER_GUIDES else source.read(entry))
            yield "San-pham/" + name, content


def build(materials: Path, output: Path, revision: str, signed_plan: Path | None,
          dossier_version: str | None = None, documentation_revision: str | None = None) -> tuple[int, str]:
    if dossier_version is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,31}", dossier_version):
        raise ValueError("Invalid dossier version")
    revision = commit_id(revision)
    if documentation_revision:
        documentation_revision = commit_id(documentation_revision)
    if output.exists():
        raise FileExistsError(output)
    if output.resolve().is_relative_to(ROOT) or materials.resolve().is_relative_to(ROOT):
        raise ValueError("Keep submission materials and the output ZIP outside the repository")
    files = dict(source_files(revision, documentation_revision))
    for name in MATERIALS:
        path = materials / name
        if path.is_symlink() or not path.resolve().is_relative_to(materials.resolve()):
            raise ValueError(f"Unexpected material path: {name}")
        files[name] = path.read_bytes()
    if signed_plan:
        data = signed_plan.read_bytes()
        if not data.startswith(b"%PDF-"):
            raise ValueError("The signed plan must be a PDF scan")
        files[SIGNED_PLAN] = data
    files["readme.txt"] = files["San-pham/readme.txt"]
    files["San-pham/README.md"] = files["San-pham/docs/DA005_FINAL_SUBMISSION.md"]
    version = (f"DA005 Sentinel Lab V12 RC | Master Plan v1.4\nSource commit: {revision}\n"
               f"Previous release checkpoint: deefe0ebf7f4da99c422c549df814c68f6a5da54\n"
               f"Signed plan PDF included: {'yes' if signed_plan else 'no'}\n"
               "G6: PENDING_STUDENT_EVIDENCE\n")
    files["VERSION.txt"] = version.encode()
    if dossier_version:
        files["VERSION.txt"] += f"Dossier version: {dossier_version}\n".encode()
    if documentation_revision:
        files["VERSION.txt"] += f"Documentation commit: {documentation_revision}\n".encode()
    hashes = {name: digest(data) for name, data in sorted(files.items())}
    files["SHA256SUMS.txt"] = "".join(f"{value}  {name}\n" for name, value in hashes.items()).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        pending = Path(temp) / "bundle.zip"
        with ZipFile(pending, "w", ZIP_DEFLATED) as bundle:
            for name, data in sorted(files.items()):
                # Stable ZIP timestamp and permissions allow byte-for-byte rebuilds.
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                bundle.writestr(info, data, compress_type=ZIP_DEFLATED)
        with ZipFile(pending) as bundle:
            if sorted(bundle.namelist()) != sorted(files) or bundle.testzip() is not None:
                raise ValueError("ZIP member or CRC verification failed")
            for name, data in files.items():
                if bundle.read(name) != data:
                    raise ValueError(f"Content verification failed: {name}")
        archive_hash = digest(pending.read_bytes())
        os.link(pending, output)  # Atomic publication without overwriting an earlier release.
    return len(files), archive_hash


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--signed-plan", type=Path, help="Actual signed PDF scan supplied by the team")
    parser.add_argument("--dossier-version", help="Public document revision, for example V12-RC-H1")
    parser.add_argument("--documentation-revision", help="Git commit for the five public dossier guides")
    args = parser.parse_args()
    count, checksum = build(args.materials, args.output, args.revision, args.signed_plan, args.dossier_version,
                            args.documentation_revision)
    print(f"{count} files verified\nSHA-256 {checksum}")
