"""Collect an independent operator-tagged benign Host-only Zeek baseline session.

Offline DRY-RUN by default. Requires ``--execute --confirm-hostonly`` and an
absolute destination directory outside the Git repository. Polls Zeek
``/opt/zeek/logs/current/conn.log`` through the pinned least-privilege SSH
reader while running bounded normal Host-only traffic (benign SSH command
sessions, UDP ``.invalid`` DNS probes, and bounded TCP ``connection_shift``
probes). Outputs a self-contained ``conn.log`` plus ``provenance.json`` tagged
``unadjudicated_operator_benign_session`` (never claiming verified ground truth).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from api.vmware_capture import configuration, guest_ssh, network_preflight
from blue_team_ai.telemetry_quality import inspect_zeek_checksum_offload_artifacts
from blue_team_ai.zeek import parse_zeek_conn_log
from run_hostonly_benign_traffic import SCENARIOS, send_benign_probe, validate_scope


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_session_dir(base_dir: Path, session_name: str) -> Path:
    if not session_name or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in session_name):
        raise ValueError("Invalid benign session name")
    if not base_dir.is_absolute() or base_dir.is_symlink():
        raise ValueError("Output base directory must be absolute and not a symlink")
    base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved_base = base_dir.resolve(strict=True)
    if resolved_base.is_relative_to(ROOT):
        raise ValueError("Output directory must live outside the Git repository")
    session_dir = resolved_base / session_name
    if session_dir.exists():
        raise FileExistsError(f"Session directory already exists: {session_dir.name}")
    session_dir.mkdir(mode=0o700)
    return session_dir


def _run_benign_ssh_session(profile: dict[str, object], command: str) -> bool:
    cmd = [*guest_ssh(profile), command]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    return res.returncode == 0


def collect_session(
    *,
    profile: dict[str, object],
    output_base: Path,
    session_name: str,
    ssh_count: int = 3,
    dns_count: int = 4,
    probe_count: int = 4,
    settle_s: float = 8.0,
) -> dict[str, object]:
    validate_scope(
        source_ip=str(profile["source_ip"]),
        target_ip=str(profile["target_ip"]),
        cidr=str(profile["cidr"]),
    )
    session_dir = _safe_session_dir(output_base, session_name)
    zeek_version = network_preflight(profile, snapshot_export=False)

    reader_cmd = [
        *guest_ssh(profile),
        (
            "if sudo -n -l /usr/local/sbin/da005-read-zeek-conn </dev/null >/dev/null 2>&1; then "
            "exec sudo -n /usr/local/sbin/da005-read-zeek-conn; "
            "fi; exit 1"
        ),
    ]
    proc = subprocess.Popen(
        reader_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    utc_start = _utc_now()
    header_bytes = b""
    collected_lines: list[bytes] = []
    seen_physical: set[bytes] = set()
    ssh_ok = 0
    dns_attempts = 0
    tcp_attempts = 0
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(b"null\n")
        proc.stdin.flush()
        init = json.loads(proc.stdout.readline().decode("utf-8"))
        if init.get("status") != "ok":
            raise RuntimeError(f"Guest Zeek reader returned {init.get('status')}")
        cursor = init["cursor"]
        header_bytes = base64.b64decode(init["header"], validate=True)

        ssh_commands = (
            "uname -s",
            "date -u +%Y-%m-%dT%H:%M:%SZ",
            "hostname",
            "id -un",
            "uptime",
        )
        for i in range(ssh_count):
            if _run_benign_ssh_session(profile, ssh_commands[i % len(ssh_commands)]):
                ssh_ok += 1
            time.sleep(0.2)

        for _ in range(dns_count):
            send_benign_probe(
                scenario_id="dns_variation",
                source_ip=str(profile["source_ip"]),
                target_ip=str(profile["target_ip"]),
                timeout_s=0.5,
            )
            dns_attempts += 1
            time.sleep(0.15)

        for _ in range(probe_count):
            send_benign_probe(
                scenario_id="connection_shift",
                source_ip=str(profile["source_ip"]),
                target_ip=str(profile["target_ip"]),
                timeout_s=0.75,
            )
            tcp_attempts += 1
            time.sleep(0.25)

        deadline = time.monotonic() + settle_s
        while time.monotonic() < deadline:
            time.sleep(1.0)
            proc.stdin.write((json.dumps(cursor) + "\n").encode("ascii"))
            proc.stdin.flush()
            reply = json.loads(proc.stdout.readline().decode("utf-8"))
            if reply.get("status") in {"source_missing", "waiting_header"}:
                continue
            if reply.get("status") != "ok":
                raise RuntimeError(f"Guest Zeek reader failed: {reply.get('status')}")
            cursor = reply["cursor"]
            header_bytes = base64.b64decode(reply["header"], validate=True)
            chunk = base64.b64decode(reply["data"], validate=True)
            for line in chunk.splitlines():
                if not line or line.startswith(b"#"):
                    continue
                if line not in seen_physical:
                    seen_physical.add(line)
                    collected_lines.append(line + b"\n")
    finally:
        if proc.poll() is None and proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    utc_end = _utc_now()
    if not collected_lines:
        raise RuntimeError("No live Zeek flows observed during benign baseline session")

    raw_log = header_bytes + b"".join(collected_lines)
    parsed = parse_zeek_conn_log(raw_log)
    checksum_diag = inspect_zeek_checksum_offload_artifacts(raw_log)
    log_path = session_dir / "conn.log"
    log_path.write_bytes(raw_log)
    log_sha256 = hashlib.sha256(raw_log).hexdigest()

    provenance = {
        "schema_version": 1,
        "session_name": session_name,
        "collection_mode": "live_continuous_hostonly_benign_baseline",
        "zeek_version": zeek_version,
        "utc_start": utc_start,
        "utc_end": utc_end,
        "conn_log_sha256": log_sha256,
        "flow_count": len(parsed),
        "traffic_stimuli": {
            "benign_ssh_command_sessions_ok": ssh_ok,
            "benign_udp_dns_invalid_probes": dns_attempts,
            "benign_tcp_ssh_connect_probes": tcp_attempts,
            "allowed_scenarios": sorted(SCENARIOS),
        },
        "checksum_offload_diagnostic": checksum_diag,
        "label_status": "unadjudicated_operator_benign_session",
        "independent_ground_truth_verified": False,
        "notes": (
            "Normal Host-only traffic collected under operator control for domain-shift "
            "and target-domain calibration analysis. Never claims verified 2-annotator "
            "attack ground truth."
        ),
    }
    prov_bytes = (json.dumps(provenance, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (session_dir / "provenance.json").write_bytes(prov_bytes)
    return {
        "session_name": session_name,
        "zeek_version": zeek_version,
        "flow_count": len(parsed),
        "conn_log_sha256": log_sha256,
        "provenance_sha256": hashlib.sha256(prov_bytes).hexdigest(),
        "checksum_offload_diagnostic": checksum_diag,
        "label_status": provenance["label_status"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--session-name", required=True)
    parser.add_argument("--ssh-count", type=int, default=3)
    parser.add_argument("--dns-count", type=int, default=4)
    parser.add_argument("--probe-count", type=int, default=4)
    parser.add_argument("--settle-s", type=float, default=8.0)
    parser.add_argument("--execute", action="store_true", help="Actually emit Host-only benign traffic.")
    parser.add_argument("--confirm-hostonly", action="store_true", help="Confirm VMware Host-only isolation.")
    args = parser.parse_args(argv)

    if not args.execute:
        print(json.dumps({
            "mode": "dry_run_only",
            "session_name": args.session_name,
            "requires": ["--execute", "--confirm-hostonly"],
        }, indent=2))
        return 0
    if not args.confirm_hostonly:
        parser.error("--execute requires --confirm-hostonly")

    os.environ.update(
        DA005_HOSTONLY_CONFIRMED="1",
        DA005_VMWARE_PROFILE=str(args.profile),
        DA005_PROFILE_SHA256=args.profile_sha256,
    )
    profile = configuration()
    summary = collect_session(
        profile=profile,
        output_base=args.output_dir,
        session_name=args.session_name,
        ssh_count=args.ssh_count,
        dns_count=args.dns_count,
        probe_count=args.probe_count,
        settle_s=args.settle_s,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
