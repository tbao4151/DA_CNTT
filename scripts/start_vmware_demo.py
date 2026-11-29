"""Start the loopback DA005 API with a reviewed profile for the Next.js console."""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--sessions", required=True, type=Path)
    parser.add_argument("--manifest", type=Path,
                        help="Optional private TRAIN/VALIDATION/TEST manifest for Zeek model scoring")
    parser.add_argument("--manifest-sha256",
                        help="Independently recorded SHA-256 of the private Zeek manifest")
    parser.add_argument("--public-corpus-manifest", action="store_true",
                        help="Allow a pinned public-corpus Zeek training manifest while keeping Host-only CIDR enforcement on every live capture")
    parser.add_argument("--allow-experimental-v2-model", action="store_true",
                        help="Opt in to the experimental 13-feature causal-window v2 continuous model (default keeps v1 fallback).")
    parser.add_argument("--confirm-hostonly", required=True, action="store_true",
                        help="Operator has checked the Ubuntu NIC and VMware Host-only configuration.")
    args = parser.parse_args()
    if not args.sessions.is_absolute() or args.sessions.is_symlink() or args.sessions.resolve().is_relative_to(ROOT):
        parser.error("Choose an absolute private directory outside the repository.")
    if (args.manifest is None) != (args.manifest_sha256 is None):
        parser.error("--manifest and --manifest-sha256 must be supplied together.")
    if args.public_corpus_manifest and args.manifest is None:
        parser.error("--public-corpus-manifest requires --manifest and --manifest-sha256.")
    if args.manifest is not None:
        if not args.manifest.is_absolute() or args.manifest.is_symlink() or not args.manifest.is_file() or args.manifest.resolve().is_relative_to(ROOT):
            parser.error("Manifest must be an absolute regular file outside the repository.")
        os.environ["DA005_ZEEK_MANIFEST"] = str(args.manifest)
        os.environ["DA005_MANIFEST_SHA256"] = args.manifest_sha256
    os.environ["DA005_MANIFEST_PUBLIC_CORPUS"] = "1" if args.public_corpus_manifest else "0"
    os.environ["DA005_ALLOW_EXPERIMENTAL_V2_MODEL"] = "1" if args.allow_experimental_v2_model else "0"
    os.environ.update(DA005_VMWARE_PROFILE=str(args.profile), DA005_PROFILE_SHA256=args.profile_sha256,
                      DA005_SESSION_DIR=str(args.sessions), DA005_HOSTONLY_CONFIRMED="1")
    from api.vmware_capture import CaptureFailure, configuration
    try:
        configuration()
    except CaptureFailure as exc:
        parser.error(str(exc))
    args.sessions.mkdir(parents=True, exist_ok=True, mode=0o700)
    import uvicorn
    uvicorn.run("api.main:app", host="127.0.0.1", port=8000, access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
