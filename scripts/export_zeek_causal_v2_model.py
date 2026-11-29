"""Export a PRIVATE, non-executable Zeek v2 13-feature causal-window model.

Requires explicit manifest SHA-256 pinning, never scores held-out TEST, and
optionally accepts independent target-domain benign calibration ``conn.log``
files while recording their SHA-256 digests separately from TRAIN/VALIDATION.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from blue_team_ai.causal_model_artifact import build_causal_zeek_artifact
from blue_team_ai.labeled_dataset import build_labeled_lab_dataset
from evaluate_zeek_lab import load_experiment_manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True, help="Private manifest JSON outside Git")
    parser.add_argument("--manifest-sha256", required=True, help="Expected 64-hex SHA-256 of manifest")
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--cidr", action="append", help="Approved RFC1918 lab CIDR (max 4)")
    scope.add_argument("--allow-public-corpus-manifest", action="store_true", help="Allow pinned public-corpus manifest")
    parser.add_argument("--target-benign-logs", nargs="*", type=Path, default=[], help="Optional private target benign conn.log files for domain adaptation")
    parser.add_argument("--c-value", type=float, default=0.2)
    parser.add_argument("--output", type=Path, required=True, help="New private v2 JSON model path (never overwritten)")
    args = parser.parse_args(argv)

    try:
        manifest = args.manifest.resolve(strict=True)
        output = args.output.resolve()
        if manifest.is_relative_to(ROOT) or output.is_relative_to(ROOT) or output == manifest or output.exists():
            raise ValueError("Manifest and v2 export output must be outside Git and output must not exist")
        captures, digest = load_experiment_manifest(
            manifest,
            lab_cidrs=None if args.allow_public_corpus_manifest else args.cidr,
            require_label_sha256=True,
            expected_manifest_sha256=args.manifest_sha256,
        )
        dataset = build_labeled_lab_dataset(captures)
        target_bytes: list[bytes] = []
        for p in args.target_benign_logs:
            resolved = p.resolve(strict=True)
            if resolved.is_relative_to(ROOT) or not resolved.is_file():
                raise ValueError("Target benign calibration log must be a private file outside Git")
            target_bytes.append(resolved.read_bytes())

        artifact = build_causal_zeek_artifact(
            dataset,
            captures,
            input_manifest_sha256=digest,
            c_value=args.c_value,
            target_benign_logs=target_bytes or None,
        )
        payload = (json.dumps(artifact, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with output.open("xb") as stream:
            stream.write(payload)
        model_sha = hashlib.sha256(payload).hexdigest()
        print(json.dumps({
            "status": "experimental_v2_exported",
            "artifact_sha256": model_sha,
            "manifest_sha256": digest,
            "selected_threshold": artifact["selected_threshold"],
            "model_maturity": artifact["model_maturity"],
            "feature_schema_version": artifact["feature_schema_version"],
            "target_calibration_count": len(target_bytes),
            "test_scored": False,
        }, indent=2))
        return 0
    except (ValueError, OSError, UnicodeError, TypeError) as exc:
        print(f"Causal v2 export refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
