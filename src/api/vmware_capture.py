"""Operator-started, fixed SSH-service connectivity check and Zeek snapshot."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import run_vmware_session_profile as profiles
import run_vmware_stepwise as stepwise
from blue_team_ai.features import extract_zeek_features
from blue_team_ai.zeek import MAX_LOG_BYTES, parse_zeek_conn_log
from red_team_ai.scenario_policy import SCENARIOS, choose_scenario
from . import vmware_research


class CaptureFailure(RuntimeError):
    """Public diagnostic with no guest output, private path or credential."""


def configuration():
    if os.environ.get("DA005_HOSTONLY_CONFIRMED") != "1":
        raise CaptureFailure("Chưa bật phiên VMware trên máy chủ.")
    try:
        profile = profiles.load_config(
            Path(os.environ["DA005_VMWARE_PROFILE"]), os.environ["DA005_PROFILE_SHA256"],
        )
    except (KeyError, ValueError, OSError) as exc:
        raise CaptureFailure("Hồ sơ lab hoặc SHA-256 không hợp lệ.") from exc
    if (profile["version"], profile["source_ip"], profile["target_ip"], profile["cidr"],
        profile["username"], profile["scenario_id"]) != (
        3, "192.168.77.1", "192.168.77.20", "192.168.77.0/24", "da005", "connection_shift",
    ):
        raise CaptureFailure("Hồ sơ không khớp máy, dịch vụ SSH và kịch bản đã định.")
    return profile


def guest_ssh(profile):
    """Pinned SSH transport for the single authorized VMware sensor."""
    return ["ssh", "-F", "none", "-T", "-b", profile["source_ip"],
            "-i", profile["ssh_identity_file"], "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=none",
            "-o", "UserKnownHostsFile=" + profile["known_hosts"], "-o", "ClearAllForwardings=yes",
            "-o", "ForwardAgent=no", "da005@192.168.77.20"]


def network_preflight(profile, *, snapshot_export=True):
    query = """$ErrorActionPreference = 'Stop'
$name = 'VMware Network Adapter VMnet2'
$config = 'HKLM:\\SOFTWARE\\WOW6432Node\\VMware, Inc.\\VMnetLib\\VMnetConfig\\vmnet2'
$route = @(Find-NetRoute -RemoteIPAddress '192.168.77.20')
$ip = @(Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4)
[PSCustomObject]@{
  Up = ((Get-NetAdapter -Name $name).Status -eq 'Up')
  Source = ($ip.Count -eq 1 -and $ip[0].IPAddress -eq '192.168.77.1' -and $ip[0].PrefixLength -eq 24)
  Direct = ($route.Count -eq 2 -and @($route | Where-Object InterfaceAlias -ne $name).Count -eq 0 -and
            $route.NextHop -contains '0.0.0.0' -and $route.DestinationPrefix -contains '192.168.77.0/24')
  ForwardingOff = (@(Get-NetIPInterface -InterfaceAlias $name | Where-Object Forwarding -ne Disabled).Count -eq 0)
  Subnet = ((Get-ItemProperty -LiteralPath $config).IPSubnetAddress -eq '192.168.77.0')
  Services = @(Get-ChildItem -LiteralPath $config | ForEach-Object PSChildName)
} | ConvertTo-Json -Compress"""
    try:
        output = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query],
                                capture_output=True, check=True, timeout=15)
        host = json.loads(output.stdout)
        if (any(host.get(k) is not True for k in ("Up", "Source", "Direct", "ForwardingOff", "Subnet"))
                or set(host["Services"]) not in ({"Adapter"}, {"Adapter", "DHCP"})):
            raise ValueError
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        raise CaptureFailure("Route, forwarding hoặc cấu hình VMnet2 không đạt.") from exc
    # Only fixed read-only shell commands. Private profile values are argv entries.
    guest_check = """set -eu
test "$(ls /sys/class/net | sort | xargs)" = 'ens33 lo'
test "$(ip -o -4 addr show dev ens33 | awk '{print $4}')" = '192.168.77.20/24'
test "$(ip -4 route show table main | wc -l)" -eq 1
ip -4 route get 192.168.77.1 | grep -q 'dev ens33 src 192.168.77.20'
test -z "$(ip -6 route show default)"
test "$(cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding | xargs)" = '0 0'
pgrep -x zeek >/dev/null
"""
    if snapshot_export:
        guest_check += "sudo -n -l /usr/local/sbin/da005-export-zeek-snapshot >/dev/null\n"
    guest_check += """
/opt/zeek/bin/zeek --version
date -u +%s
"""
    command = [*guest_ssh(profile), "sh -s"]
    try:
        reply = subprocess.run(command, input=guest_check.encode(), capture_output=True,
                               check=True, timeout=12).stdout.decode().splitlines()
        version, epoch = reply
        if "zeek version " not in version or abs(time.time() - int(epoch)) > 5:
            raise ValueError
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise CaptureFailure("Kiểm tra SSH, Zeek, mạng hoặc đồng hồ UTC của Ubuntu thất bại.") from exc
    return version.split("zeek version ")[-1]


def inspect_guest_sensor_health(profile) -> dict[str, object]:
    """Read-only Zeek daemon, checksum config, reader auth & UTC skew check."""
    probe_script = (
        "pgrep -x zeek >/dev/null && echo 1 || echo 0\n"
        "/opt/zeek/bin/zeek --version 2>/dev/null || echo ''\n"
        "date -u +%s\n"
        "grep -qE 'ignore_checksums\\s*=\\s*T' /opt/zeek/share/zeek/site/local.zeek 2>/dev/null && echo 1 || echo 0\n"
        "sudo -n -l /usr/local/sbin/da005-read-zeek-conn </dev/null >/dev/null 2>&1 && echo 1 || echo 0\n"
        "(command -v ethtool >/dev/null && ethtool -k ens33 2>/dev/null | grep -q 'tx-checksumming: on') && echo 1 || echo 0\n"
    )
    try:
        out = subprocess.run(
            [*guest_ssh(profile), "sh -s"],
            input=probe_script.encode("utf-8"),
            capture_output=True,
            check=True,
            timeout=12,
        ).stdout.decode("utf-8", errors="replace").splitlines()
        running_flag, ver_line, epoch_line, csum_flag, sudo_flag, tx_flag = (out + [""] * 6)[:6]
        zeek_version = ver_line.split("zeek version ")[-1].strip() if "zeek version " in ver_line else None
        clock_skew = abs(time.time() - int(epoch_line.strip())) if epoch_line.strip().isdigit() else None
        return {
            "zeek_running": running_flag.strip() == "1",
            "zeek_version": zeek_version,
            "reader_authorized": sudo_flag.strip() == "1",
            "clock_skew_s": clock_skew,
            "ignore_checksums_enabled": csum_flag.strip() == "1",
            "tx_checksumming_on": tx_flag.strip() == "1",
        }
    except (ValueError, OSError, subprocess.SubprocessError):
        return {
            "zeek_running": False,
            "zeek_version": None,
            "reader_authorized": False,
            "clock_skew_s": None,
            "ignore_checksums_enabled": None,
            "tx_checksumming_on": None,
        }


def collect(directory, publish, stopped):
    started_ns = time.perf_counter_ns()
    zeek_wait_s = 125
    profile = configuration()
    marker = stepwise._make_stop_checker(Path(profile["stop_file"]), Path(profile["output_dir"]))
    def cancelled():
        return stopped() or marker()

    with profiles._exclusive_session_lock(Path(profile["output_dir"])):
        if cancelled():
            raise stepwise.stimulus.OperatorStopRequested()
        prepared = None
        research_error = None
        try:
            prepared = vmware_research.prepare(profile)
        except vmware_research.ResearchFailure as exc:
            research_error = exc
        except ImportError as exc:
            research_error = vmware_research.classify_failure(exc)
        version = network_preflight(profile)
        proposal = choose_scenario([], strategy="ucb1", seed=42)
        publish("starting", "guest", {"zeek_version": version, "scenario": "connection_shift",
                                     "selection": "operator_pinned",
                                     "offline_plan": {"selected": proposal["scenario_id"], "strategy": "ucb1",
                                                      "seed": 42, "catalog": [s.scenario_id for s in SCENARIOS],
                                                      "feedback_count": 0, "reward": None,
                                                      "rationale": proposal["rationale"]}})

        def progress(event):
            publish("running", event["stage"], {"stage_status": event["status"], **event.get("counts", {})})

        result = stepwise.run_sequence(
            source_ip=profile["source_ip"], target_ip=profile["target_ip"], cidr=profile["cidr"],
            scenario_id=profile["scenario_id"], username=profile["username"],
            known_hosts=Path(profile["known_hosts"]), identity_file=Path(profile["ssh_identity_file"]),
            output_dir=directory, attempts=min(profile["attempts"], 2), settle_s=profile["settle_s"],
            zeek_wait_s=zeek_wait_s, fresh_guest_snapshot=True, execute=True,
            operator_confirmed_hostonly=True, progress_sink=progress, stop_requested=cancelled,
        )
        links = json.loads((directory / result["candidate_links_file"]).read_bytes())
        log = directory / result["log_filename"]
        with log.open("rb") as stream:
            raw = stream.read(MAX_LOG_BYTES + 1)
        digest = hashlib.sha256(raw).hexdigest()
        if len(raw) > MAX_LOG_BYTES or digest != result["log_sha256"] or digest != links["source_log_sha256"]:
            raise CaptureFailure("SHA-256 của snapshot đã thay đổi.")
        uids = {item["zeek_uid"] for item in links["candidates"]}
        rows = [extract_zeek_features(flow) for flow in parse_zeek_conn_log(raw) if flow["uid"] in uids]
        if not rows or len(rows) != len(uids):
            raise CaptureFailure("Không đối chiếu đủ UID của phiên.")
        if cancelled():
            raise stepwise.stimulus.OperatorStopRequested()

        research = None
        if profile["model_path"] is None:
            model_status = "unvalidated"
            model_reason = "Hồ sơ vận hành chưa gắn model Zeek riêng đã xác thực; chỉ thu thập telemetry."
        elif research_error is not None:
            model_status = research_error.status
            model_reason = research_error.reason
            publish("running", "research", {"stage_status": "skipped", "reason": model_reason})
        else:
            publish("running", "research", {"stage_status": "running"})
            try:
                research = vmware_research.score(
                    prepared, profile, raw, digest, uids, directory, stopped=cancelled,
                )
            except vmware_research.ResearchFailure as exc:
                model_status = exc.status
                model_reason = exc.reason
                publish("running", "research", {"stage_status": "skipped", "reason": model_reason})
            except ImportError as exc:
                failure = vmware_research.classify_failure(exc)
                model_status = failure.status
                model_reason = failure.reason
                publish("running", "research", {"stage_status": "skipped", "reason": model_reason})
            else:
                model_status = "research_only"
                model_reason = None
                publish("running", "research", {
                    "stage_status": "completed",
                    "scored_flows": research["scored"],
                    "research_candidate_count": len(research["candidates"]),
                })
        session_duration_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000, 1)
        return {"file": log.name, "sha256": digest, "bytes": len(raw), "research": research,
                "model_status": model_status, "model_reason": model_reason,
                "snapshot_flows": result["captured_log_flow_count"], "linked_flows": len(rows),
                "zeek_flush_wait_s": zeek_wait_s, "session_duration_ms": session_duration_ms,
                "feature_contract": "Zeek v1", "features_per_flow": len(rows[0]),
                "source": "guest_zeek_snapshot", "zeek_version": version}
