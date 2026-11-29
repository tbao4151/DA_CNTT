# DA005 integration handoff · 2026-11-29

Branch `codex/da005-integrated-20261129` starts at `0c96722`. The existing FastAPI application, Next.js frontend and VMware snapshot runner are the integration points. The separate rolling-window experiment remains offline.

FastAPI now initializes without importing scikit-learn. Training and threshold evaluation load their original implementations on demand. Windows Application Control reported a blocked SciPy extension during the initial import. No OS security settings were changed.

Windows check (exit 0, 120 passed): `.\.venv\Scripts\python.exe -m pytest -q tests/test_live_sessions.py tests/test_vmware_stepwise.py tests/test_zeek_telemetry.py`. Importing `api.main` under `PYTHONPATH=src;scripts` left scikit-learn unloaded.

The new VMware endpoint and Next.js page use the existing bounded connectivity check and guest snapshot exporter. The first API session on Windows completed with 2 linked flows from an 11-flow snapshot and 9 Zeek features per linked flow. Counts apply only to this run. SSH key verification and guest ZeekControl status succeeded. The inspected v3 profile has no Zeek model.

The targeted session, correlation, export, cancellation and profile suite returned 171 passed and 1 skipped on Windows. Next.js typecheck and production build returned 0. Scoped the full pytest invocation to `tests` and assigned short IDs to one oversized fixture to respect the Windows environment limit.

Previous checkpoint: `aa652ce`. Run `.\.venv\Scripts\python.exe scripts/start_vmware_demo.py --help` to inspect the private launch configuration. Open `/vmware-session` on the existing Next.js server. Remaining verification includes a browser-started capture, a browser STOP, report integrity and the full regression result.
