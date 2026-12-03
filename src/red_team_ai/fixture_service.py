"""Deterministic, in-memory catalog transactions for offline Red Team fixture replay."""
from __future__ import annotations

import json

from .scenario_policy import SCENARIOS

# A fixed toy catalog. Every operation is an in-memory read or simulated state transition.
ACTIONS = {"baseline_web": "list", "dns_variation": "resolve", "connection_shift": "advance"}
if set(ACTIONS) != {scenario.scenario_id for scenario in SCENARIOS}:
    raise RuntimeError("Fixture actions and planning catalog differ")

HEADER = (
    "#separator \\x09\n#path\tconn\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
    "duration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tcount\tcount\n"
).encode()


class FixtureService:
    def __init__(self):
        self.sequence = 0
        self.revision = 0

    def transaction(self, operation):
        if operation == "advance":
            self.revision += 1
            response = {"revision": self.revision}
        elif operation == "resolve":
            response = {"catalog.invalid": "192.168.77.20"}
        elif operation == "list":
            response = {"items": ["sample-01", "sample-02"], "revision": self.revision}
        else:
            raise ValueError("Unsupported fixture operation")
        self.sequence += 1
        seq = self.sequence
        dns = operation == "resolve"
        request = json.dumps({"operation": operation}).encode()
        reply = json.dumps(response, sort_keys=True).encode()
        uid = f"CFix{seq:012d}"
        fields = [str(1700000000 + seq), uid, "192.168.77.10", str(30000 + seq),
                  "192.168.77.20", "53" if dns else "80", "udp" if dns else "tcp",
                  "dns" if dns else "http", "0.012" if dns else "0.025",
                  str(len(request)), str(len(reply)), "1" if dns else "3", "1" if dns else "2"]
        return uid, ("\t".join(fields) + "\n").encode()

    def round(self, scenario_id):
        if scenario_id not in ACTIONS:
            raise ValueError("Unsupported fixture scenario")
        # Baseline before and after the selected application transaction.
        return [self.transaction(op) for op in ("list", ACTIONS[scenario_id], "list")]
