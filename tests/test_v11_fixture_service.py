from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from blue_team_ai.zeek import parse_zeek_conn_log
from red_team_ai.fixture_service import FixtureService, HEADER
from red_team_ai.scenario_policy import SCENARIOS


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
