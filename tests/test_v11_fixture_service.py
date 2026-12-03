from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from blue_team_ai.zeek import parse_zeek_conn_log
from red_team_ai.fixture_service import FixtureService, HEADER
from red_team_ai.scenario_policy import SCENARIOS
from simulate_zeek_v11 import sanitize_attack_fixture_lines


def test_actions_change_the_fixture_and_keep_a_separate_audit():
    logs = []
    for scenario in SCENARIOS:
        service = FixtureService()
        receipts = service.round(scenario.scenario_id)
        raw = HEADER + b"".join(row for _, row in receipts)
        flows = parse_zeek_conn_log(raw)
        assert [f["uid"] for f in flows] == [uid for uid, _ in receipts]
        assert flows[0]["service"] == flows[-1]["service"] == "http"
        assert scenario.scenario_id.encode() not in raw
        assert service.revision == int(scenario.scenario_id == "connection_shift")
        logs.append(raw)
    assert len(set(logs)) == len(SCENARIOS)
    with pytest.raises(ValueError, match="Unsupported"):
        FixtureService().round("arbitrary")


def test_sanitize_attack_fixture_lines_strips_source_identity_and_labels():
    raw_source = (
        b"#separator \\x09\n"
        b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
        b"duration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\tlabel\tdetailed-label\n"
        b"1536227011.123456\tCSrcOrigUid01\t10.20.30.40\t49152\t203.0.113.9\t23\ttcp\t-\t"
        b"3.140000\t128\t0\t3\t0\tMalicious\tPartOfAHorizontalPortScan\n"
    )
    sanitized = sanitize_attack_fixture_lines(raw_source)
    assert len(sanitized) == 1
    uid, line, meta = sanitized[0]
    assert uid == "CFixA00000000001"
    assert b"CSrcOrigUid01" not in line and b"10.20.30.40" not in line
    assert b"Malicious" not in line and b"PortScan" not in line
    parsed = parse_zeek_conn_log(HEADER + line)
    assert parsed[0]["uid"] == uid
    assert parsed[0]["src_ip"] == "192.168.77.10" and parsed[0]["dst_ip"] == "192.168.77.20"
    assert parsed[0]["src_port"] == 49152 and parsed[0]["dst_port"] == 23
    assert parsed[0]["orig_bytes"] == 128 and parsed[0]["resp_bytes"] == 0
    assert parsed[0]["orig_pkts"] == 3 and parsed[0]["resp_pkts"] == 0
