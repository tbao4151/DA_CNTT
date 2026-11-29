# DA005 integration handoff · 2026-11-29

Branch `codex/da005-integrated-20261129` starts at `0c96722`. The existing FastAPI application, Next.js frontend and VMware snapshot runner are the integration points. The separate rolling-window experiment remains offline.

FastAPI now initializes without importing scikit-learn. Training and threshold evaluation load their original implementations on demand. Windows Application Control reported a blocked SciPy extension during the initial import. No OS security settings were changed.

Windows check (exit 0, 120 passed): `.\.venv\Scripts\python.exe -m pytest -q tests/test_live_sessions.py tests/test_vmware_stepwise.py tests/test_zeek_telemetry.py`. Importing `api.main` under `PYTHONPATH=src;scripts` left scikit-learn unloaded.

The pinned SSH account reached Ubuntu over VMnet2. Zeek reported 8.0.11. The account could not read ZeekControl's state database directly. No Zeek model was configured in the inspected v3 profile. Next checkpoint: connect an operator-started, restricted snapshot session to FastAPI and test its evidence, cancellation and restart behavior.
