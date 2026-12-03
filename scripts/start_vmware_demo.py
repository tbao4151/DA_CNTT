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
    parser.add_argument("--port", type=int, default=8000, help="Local loopback API port.")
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
    parser.add_argument("--check-only", action="store_true",
                        help="Validate profile, configured model, isolation and live sensor without starting a session.")
    parser.add_argument("--allow-experimental-v11-model", action="store_true",
                        help="Use the registered V11 multiclass model for the continuous research monitor.")
    parser.add_argument("--v11-lock-sha256", default="",
                        help="Optional pinned selection-lock SHA-256 for experimental V11 runtime (e.g. V11-7).")
    parser.add_argument("--v11-arch", choices=["direct", "two_stage"], default="",
                        help="Optional V11 multiclass architecture override inside the pinned V11 lock.")
    parser.add_argument("--confirm-hostonly", required=True, action="store_true",
                        help="Operator has checked the Ubuntu NIC and VMware Host-only configuration.")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Invalid loopback port.")
    if (args.v11_lock_sha256 or args.v11_arch) and not args.allow_experimental_v11_model:
        parser.error("--v11-lock-sha256 and --v11-arch require --allow-experimental-v11-model.")
    if args.allow_experimental_v11_model and (args.allow_experimental_v2_model or not args.public_corpus_manifest):
        parser.error("Select one experimental model and specify the V11 public corpus manifest.")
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
    os.environ["DA005_ALLOW_EXPERIMENTAL_V11_MODEL"] = "1" if args.allow_experimental_v11_model else "0"
    if args.v11_lock_sha256:
        os.environ["DA005_V11_LOCK_SHA256"] = args.v11_lock_sha256
    else:
        os.environ.pop("DA005_V11_LOCK_SHA256", None)
    if args.v11_arch:
        os.environ["DA005_V11_ARCH"] = args.v11_arch
    else:
        os.environ.pop("DA005_V11_ARCH", None)
    if args.allow_experimental_v11_model:
        os.environ.setdefault("OMP_NUM_THREADS", "2")
    os.environ.update(DA005_VMWARE_PROFILE=str(args.profile), DA005_PROFILE_SHA256=args.profile_sha256,
                      DA005_SESSION_DIR=str(args.sessions), DA005_HOSTONLY_CONFIRMED="1")
    from api.vmware_capture import CaptureFailure, configuration, inspect_guest_sensor_health, network_preflight
    from api.vmware_research import ResearchFailure, prepare_monitor
    from blue_team_ai.sensor_health import assess_sensor_health
    try:
        profile = configuration()
        if args.check_only:
            if Path(profile["stop_file"]).exists():
                parser.error("Operator stop marker is active")
            prepared = prepare_monitor(profile)
            network_preflight(profile, snapshot_export=False)
            health = assess_sensor_health(**inspect_guest_sensor_health(profile))
            if health["health_status"] != "healthy":
                parser.error("Sensor preflight: " + ", ".join(health["blockers"] + health["warnings"]))
            model = (f"{prepared[0].get('model_version', 'Zeek')} / schema v{prepared[0]['feature_schema_version']}"
                     if prepared else "unconfigured")
            print(f"Host-only preflight passed. Sensor healthy. Model: {model}.")
            return
    except (CaptureFailure, ResearchFailure) as exc:
        parser.error(str(exc))
    args.sessions.mkdir(parents=True, exist_ok=True, mode=0o700)
    import uvicorn
    uvicorn.run("api.main:app", host="127.0.0.1", port=args.port, access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
