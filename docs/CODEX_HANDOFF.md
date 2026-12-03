# DA005 — Handoff

## Hồ sơ học thuật V12-RC-H1 · 03/12/2026

Master Plan v1.4, base `4229e3a67ea1fdbf411a68252c126f3ef306d3c3` trên main sau PR #437. G0 PARTIAL vì còn thiếu xác nhận chính thức. G7 PARTIAL cho tới khi có đủ nghiệm thu học phần. G6 PENDING_STUDENT_EVIDENCE. RC tiền nhiệm vẫn khớp SHA-256 `1b64876ff199c937c25228ad1c466a0f48d2f02b433f1e205c4cf7580ed755b2`.

Checkpoint đóng gói bổ sung định danh lần biên tập và công cụ đối chiếu toàn bộ gói công khai với source đã ghim. Đã chạy thử `package_final_submission.py --dossier-version V12-RC-H1` ngoài Git rồi kiểm hai manifest, CRC, nội dung Office và source bằng `verify_public_dossier.py`. PASS trên bản đúng và từ chối bản sửa một tệp sau khi băm. Compileall PASS. Kiểm đường dẫn Markdown PASS, 105 tệp và 349 liên kết. Bước tiếp theo là đóng gói từ checkpoint này và phát hành hồ sơ đã render qua PR vào main.

Kiểm tiếp trên base `a8e9654` phát hiện Git có thể chuyển mã nguồn trong ZIP sang CRLF trên Windows. Công cụ đóng gói hiện cố định LF khi gọi git archive. Phép so sánh SHA của cả 311 tệp source với hai giá trị core.autocrlf=true/false đạt PASS. Thuộc tính Git của hồ sơ công khai giữ nguyên byte của sáu tài liệu Office/PDF, ZIP và các manifest trên hai nền tảng.

**Bản bàn giao H1** dùng source `84a25182b6fc54fa060545433418cfbf0dc6c8f3`. Bản Word RC đã được biên tập tại chỗ trên bản sao, từ 64 trang/17.813 từ/27 bảng/11 hình thành 72 trang/20.284 từ/27 bảng/22 hình đánh số. Đã khớp cả 719 ô bảng giữa hai bản, 246 ô số với JSON và Macro F1 từ ma trận nhầm lẫn. Bản đối chứng RC có trung bình theo capture 0,468047547…, làm tròn thành 0,4680 ở Word, slide và poster. Đã dựng lại cả ba danh mục, kiểm 95 đích PDF, render toàn bộ ba PDF, kiểm ảnh nhúng, nguồn sơ cấp và mẫu dự án CNTT lưu tại máy. [Hồ sơ](../BAO_CAO/README.md) · [Sổ kiểm chứng, nguồn và mã băm ảnh](../reports/v12_academic_dossier_verification.json)

PASS với `python scripts/verify_public_dossier.py` trên 10 SHA công khai và 323 mục ZIP, bao gồm kiểm CRC, 322 SHA nội bộ, so byte với Git và bản Office bên ngoài. ZIP mới có SHA-256 `f054c63f3b6f6c5a97ca2bcb26aa08c353b9ded77917f8041a426ace937992b0`. Đã kiểm cấu trúc lồng, metadata, hình và các loại dữ liệu loại trừ. Đã bỏ thông tin máy in, thuộc tính tùy biến và thumbnail Office cũ khỏi slide/poster. 13 kiểm thử trong repository PASS. `python -m pytest -q tests` trong San-pham giải nén PASS (95 ca, 4 cảnh báo, dùng venv hiện có). Full suite Windows NOT_RUN ở lần biên tập. G0/G1/G2/G7 PARTIAL, G3–G5 PASS, G6 PENDING_STUDENT_EVIDENCE. Turnitin, biên nhận ELIT và xác nhận GVHD còn chờ nhóm. Bước phát hành là kiểm CI của PR, merge rồi kiểm lại 11 blob BAO_CAO trên đúng SHA main.

## Current release checkpoint (03/12/2026)

Mốc phát hành V12 trên `main` là `d97f2d34ae742cccd8032d2a6906a46fbf09803e` sau [PR #436](https://github.com/tbao4151/DA_CNTT/pull/436). Sáu workflow CI hoàn tất thành công tại [commit tích hợp](https://github.com/tbao4151/DA_CNTT/commit/d97f2d34ae742cccd8032d2a6906a46fbf09803e/checks).

G0/G1/G2/G7 hoàn thành một phần. G3–G5 đạt về kỹ thuật. G6 còn thiếu phiên nghiệm thu và cặp nhãn độc lập (`PENDING_STUDENT_EVIDENCE`). [Ma trận G0–G7](DA005_ACCEPTANCE_MATRIX.md) · [Master Plan v1.4](DA005_MASTER_PLAN.md)

Đợt rà soát tài liệu xuất phát từ SHA trên. README, vấn đáp, hồ sơ nộp và runbook đã đối chiếu với [JSON cuối kỳ](../reports/final_submission_verification.json) và trường `Source commit` trong ZIP RC. Cập nhật liên kết ảnh và ví dụ đường dẫn trên Windows.

Kiểm tra cục bộ: cài `markdown-it-py==4.0.0` trong môi trường riêng, chạy `python scripts/check_documentation_paths.py` và `git diff --check`. Kết quả: 105 tệp, 349 liên kết tương đối, 0 lỗi. Bộ kiểm thử `python -m pytest -q tests/test_sentinel_status_contract.py tests/test_architecture_inventory.py` đạt 32/32 sau khi khôi phục tiêu đề snapshot 02/11 mà bộ kiểm kê sử dụng. Đã kiểm cấu trúc PNG của 16 ảnh và thử các trường hợp liên kết thiếu đích, sai chữ hoa/thường và đường dẫn máy cá nhân. Hồ sơ V11-7 và dàn ý slide đã đối chiếu với `v11_7_selection_lock.json`. Bốn schema, 16 cấu hình và ba kiến trúc cho 48 ứng viên. Mô tả lưới trong nhật ký V11-7 cũ thuộc bản ghi lịch sử. Theo dõi CI và review chuyên môn trên [PR #437](https://github.com/tbao4151/DA_CNTT/pull/437). Cấu hình bảo vệ `main` chờ quản trị viên.

Các mục lịch sử bên dưới ghi nhận trạng thái CI và chứng cứ tại từng thời điểm.

## Integration handoff · 2026-11-29

Branch `codex/da005-integrated-20261129` starts at `0c96722`. The existing FastAPI application, Next.js frontend and VMware snapshot runner are the integration points. The separate rolling-window experiment remains offline.

FastAPI now initializes without importing scikit-learn. Training and threshold evaluation load their original implementations on demand. Windows Application Control reported a blocked SciPy extension during the initial import. No OS security settings were changed.

Windows check (exit 0, 120 passed): `.\.venv\Scripts\python.exe -m pytest -q tests/test_live_sessions.py tests/test_vmware_stepwise.py tests/test_zeek_telemetry.py`. Importing `api.main` under `PYTHONPATH=src;scripts` left scikit-learn unloaded.

The new VMware endpoint and Next.js page use the existing bounded connectivity check and guest snapshot exporter. The first API session on Windows completed with 2 linked flows from an 11-flow snapshot and 9 Zeek features per linked flow. Counts apply only to this run. SSH key verification and guest ZeekControl status succeeded. The inspected v3 profile has no Zeek model.

The targeted session, correlation, export, cancellation and profile suite returned 171 passed and 1 skipped on Windows. Next.js typecheck and production build returned 0. Scoped the full pytest invocation to `tests` and assigned short IDs to one oversized fixture to respect the Windows environment limit.

Previous checkpoint: `aa652ce`. Run `.\.venv\Scripts\python.exe scripts/start_vmware_demo.py --help` to inspect the private launch configuration. Open `/vmware-session` on the existing Next.js server. Remaining verification includes a browser-started capture, a browser STOP, report integrity and the full regression result.

## Antigravity takeover · Increment 0 (P0 checkpoint from `c6537c3`)

- Base verified remote HEAD: `c6537c33e35530533eef31677945f3c899c996b5` on branch `codex/da005-integrated-20261129`.
- Preserved Codex's pending local WIP across 6 files: `src/api/vmware_research.py`, `src/api/vmware_capture.py`, `src/api/vmware_sessions.py`, `frontend/src/lib/vmwareSession.ts`, `frontend/src/app/vmware-session/page.tsx`, and `frontend/src/components/VMwareTriage.tsx`. Untracked local user items (`DA005_Archive_And_Cleanup_Branches_FIXED.ps1` and `DA_CNTT/`) were left untouched and unstaged.
- Quick checks before this WIP checkpoint:
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_vmware_api_sessions.py` -> exit 0 (6 passed).
  - `npm.cmd run typecheck` in `frontend/` -> exit 0.
  - Full `tests/` regression & browser live verification: `NOT_RUN` at this checkpoint (scheduled in P1–P3).
- Next steps (WIP): complete P1 conditional Zeek scoring failure boundaries + triage deduplication/idempotency + unit tests, P2 UI provenance & non-zero-fake KPIs, and P3 Windows suite fixes + full regression + localhost/VMware browser verification.

## Antigravity · Increment 1 (P1 completed: conditional Zeek scoring, failure boundaries & SOC triage)

- Base checkpoint: `4cdd7f2`.
- Updated `src/api/vmware_research.py`, `src/api/vmware_capture.py`, `src/api/vmware_sessions.py`, and `scripts/start_vmware_demo.py`:
  - Classified conditional Zeek scoring failures explicitly (`missing_model`, `hash_mismatch`, `schema_mismatch`, `invalid_model`, `library_error`, `scoring_refused`, `unvalidated`, `not_run`) with sanitized `model_reason` while preserving the verified Zeek snapshot and UID correlation when scoring is unavailable or refused.
  - Emitted verified `predictions.json` + `research-alerts.json` (with `alert_ref` and `bundle_sha256`), preserved cooperative STOP cancellation during scoring without leaving partial files, checked evidence digests on `/report` and `/case`, kept analyst confirmation strictly manual (`Unclassified`), and updated `analyst_confirmed` idempotently.
  - Checked the private `<private_lab>\zeek-experiment` metadata: only 16 labeled flows in `reviewed-scan-001` (`independent_ground_truth_verified=False`, 4 normal / 12 scan) plus unreviewed `staging-normal-001` (2) and `staging-scan-001` (18), which does not satisfy the 3-split host-disjoint TRAIN/VALIDATION/TEST contract (`build_labeled_lab_dataset`). No synthetic labels were fabricated as real ground truth; scientific evaluation awaits real multi-host labeled splits.
- Verification after Increment 1 edits:
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_vmware_api_sessions.py tests/test_vmware_scoring_and_triage.py tests/test_zeek_new_log_ui_partition.py tests/test_zeek_new_log_triage.py` -> exit 0 (55 passed, synthetic fixtures).
- Next steps: Increment 2 (P2 UI provenance, model status display, non-zero-fake KPIs, and JSON report viewer on `/vmware-session`) and Increment 3 (P3 Windows suite fixes, full `tests/` regression, and browser/VMware verification).

## Antigravity · Increment 2 (P2 completed: `/vmware-session` provenance, non-zero-fake KPIs & report JSON viewer)

- Base checkpoint: `4822b6f` (also sanitized private directory path wording in Increment 1 handoff note).
- Updated `frontend/src/lib/vmwareSession.ts`, `frontend/src/app/vmware-session/page.tsx`, and `frontend/src/components/VMwareTriage.tsx`:
  - Added explicit Vietnamese labels for all 9 `model_status` states (`not_run`, `unvalidated`, `missing_model`, `hash_mismatch`, `schema_mismatch`, `invalid_model`, `library_error`, `scoring_refused`, `research_only`) and strict fail-closed validation of `vmware_session` envelopes, `analyst_confirmed == triageCount`, `bundle_sha256`, and `alert_ref`.
  - Replaced misleading empty zero counts with explicit states (`Chưa chạy`, `Đang thu…`, `Đang đối chiếu…`, `Chưa chấm điểm`, `Không có`), while keeping real `0` values when `model_status === "research_only"` completes with zero candidates/confirmations.
  - Added in-page verified report inspection ("Xem báo cáo JSON") calling `/{sid}/report`, distinct provenance labels separating `vmware_session` / `guest_zeek_snapshot` from `SYNTHETIC REPLAY`, and explicit research-only triage disclosures.
- Verification after Increment 2 edits (in `frontend/`):
  - `npm.cmd run typecheck` -> exit 0.
  - `npm.cmd run lint` -> exit 0 (no ESLint warnings or errors).
  - `npm.cmd run build` -> exit 0 (`next build` generated all 11 static pages including `/vmware-session`).
- Next steps: execute Increment 3 (P3 Windows suite fixes, full `tests/` regression, and localhost/VMware browser verification).

## Antigravity · Increment 3a (P3 Windows test environment fixes)

- Base checkpoint: `f8c28a7`.
- Assigned concise `ids=[...]` to huge-payload parametrized tests in `tests/test_paired_network_preflight.py`, `tests/test_red_team_audit_verify.py`, and `tests/test_zeek_new_log_review.py` so `PYTEST_CURRENT_TEST` stays within Windows' 32,767-char env limit.
- Added unprivileged Windows symlink skips (`except (OSError, NotImplementedError): pytest.skip(...)`) matching repo convention in `tests/test_lab_evidence_chain.py`, `tests/test_offline_pcap_verify.py`, `tests/test_paired_network_preflight.py`, and `tests/test_zeek_case_workspace.py` while keeping all non-symlink checks executed, and added `scope_refused_snapshot` preservation coverage to `tests/test_vmware_scoring_and_triage.py`.
- Verification after edits:
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_vmware_scoring_and_triage.py tests/test_paired_network_preflight.py tests/test_red_team_audit_verify.py tests/test_zeek_new_log_review.py tests/test_lab_evidence_chain.py tests/test_offline_pcap_verify.py tests/test_zeek_case_workspace.py` -> exit 0 (125 passed, 4 skipped due to Windows unprivileged symlink restriction).
- Next steps: run full `.\.venv\Scripts\python.exe -m pytest -q tests`, then perform live localhost/VMware browser verification.

## Antigravity · Increment 3b (P3 Windows WSL bash stub test skip)

- Base checkpoint: `d3f3047`.
- Initial full `.\.venv\Scripts\python.exe -m pytest -q tests` run completed with `2259 passed, 15 skipped, 1 failed` in 320.24s; the single failure was `tests/test_export_and_fetch_zeek_hostonly.py::test_guest_helper_has_valid_bash_syntax_when_bash_available` because `%SystemRoot%\system32\bash.EXE` is an unconfigured WSL stub without `/bin/bash`.
- Updated `tests/test_export_and_fetch_zeek_hostonly.py` to probe `bash -c true` before skipping when Windows lacks a working WSL distro.
- Verification: `.\.venv\Scripts\python.exe -m pytest -q tests/test_export_and_fetch_zeek_hostonly.py` -> exit 0 (`22 passed, 1 skipped`).
- Next steps: re-run full `.\.venv\Scripts\python.exe -m pytest -q tests`, then verify localhost FastAPI + Next.js + VMware Host-only end-to-end in the browser.

## Antigravity · Increment 3c (P3 full regression verified)

- Verified full suite on SHA `d638f31654c865e82b17688e532879854fb0ca0d`:
  - `.\.venv\Scripts\python.exe -m pytest -q tests` -> exit 0 (`2259 passed, 16 skipped, 3 warnings in 314.62s`).
  - Frontend production build (`npm.cmd run typecheck`, `npm.cmd run lint`, `npm.cmd run build`) already exited 0 on the unchanged `frontend/` tree.
- Next steps: launch localhost FastAPI + Next.js production server against an isolated private session directory and verify browser-started VMware capture, SSE progress, reload persistence, verified JSON report, and cooperative STOP.

## Antigravity · Increment 3d (P3 independent browser + VMware Host-only verification & final handoff)

- Base checkpoint: `4697b4b` (branch `codex/da005-integrated-20261129`; GitHub Actions CI for this branch remains `UNVERIFIED`).
- **Browser MCP blocker & Playwright Chrome execution**:
  - The `chrome_devtools` MCP subagent could not attach to the user's running Google Chrome (`DevToolsActivePort` missing because `chrome://inspect/#remote-debugging` was not enabled). Per safety rules, the user's browser processes were untouched.
  - Executed independent localhost UI + VMware Host-only verification via `playwright-core` launching headless `chrome.exe` against the production Next.js server (`http://127.0.0.1:3000`) and loopback FastAPI (`http://127.0.0.1:8000`) using the v3 operator profile (`627de2c25ef040575c72cbbaca253fa30c7b2a9fd519fcbf399c1a344f43b05d`) and an isolated `<private_lab>\antigravity-run\sessions` directory (`<private_lab>\codex-run` was left untouched). Both local servers were cleanly shut down after verification.
- **Independent browser + VMware Host-only session evidence** (kept separate from earlier Codex sessions; 2/2 benign SSH UID correlation is telemetry linkage only, NOT attack recall/accuracy or live detection):
  - Routes & initial UI: `/`, `/cyber-lab`, `/automated-lab` (`SYNTHETIC REPLAY` tag verified) and `/vmware-session` loaded with 0 console errors, 0 page errors, and 0 unexpected request failures; initial KPIs displayed `Chưa chạy` / `Chưa kiểm tra` (no fake zeros); mobile viewport (`390x844`) had `mobileOverflow: false`.
  - Session 1 (`2800efe1f2614a9abbf2486ece51a0e3`): started from browser UI -> preflight (`Zeek 8.0.11`) -> benign probes -> guest snapshot (`3` snapshot flows, `2` linked flows, `9` Zeek v1 features/flow, snapshot SHA-256 `ebb0ada4e6a29ca97d49d1166c7ac6cc4ddda043665ed7591d437dbf50726ee5`) -> `status: completed`, `model_status: unvalidated` (UI showed `Chưa chấm điểm` and the sanitized `model_reason`, not fake zeros). Reloading `/vmware-session` restored `2800efe1f2614a9abbf2486ece51a0e3` (`Đã hoàn thành`), and `Xem báo cáo JSON` verified `/{sid}/report` SHA-256 integrity.
  - Session 2 (`fce20382e4984103a735f6142751c12f`): started from browser UI -> clicked `Dừng phiên` during execution -> transitioned cleanly to `status: stopped`, `model_status: not_run`, `evidence: null` (`stages: start -> stop_requested -> stopped`), verified via `Xem báo cáo JSON`.
- **Scientific & gate status (G1–G8)**:
  - Code & synthetic test pipeline for conditional Zeek scoring + failure preservation + SOC triage (`Unclassified`) is complete and verified (`2259 passed, 16 skipped` in full `.\.venv\Scripts\python.exe -m pytest -q tests`, exit 0; frontend `typecheck`/`lint`/`build` exit 0).
  - Private `<private_lab>\zeek-experiment` currently lacks 3 independent host-disjoint labeled splits (`TRAIN`/`VALIDATION`/`TEST` with both Normal and Attack classes), so live Zeek AI detection remains `PARTIAL` / `PENDING_STUDENT_EVIDENCE` (`model_status=unvalidated` on real v3 profile). Do not train or claim detection metrics until independent labeled multi-host captures are collected.
- **Verified launch commands (run from `.` in two terminals; replace `<...>` with private paths/hashes outside Git)**:
  - Backend: `.\.venv\Scripts\python.exe scripts/start_vmware_demo.py --profile <private_profile_v3.json> --profile-sha256 <64-hex-sha256> --sessions <private_sessions_dir> --confirm-hostonly` (optionally add `--manifest <private_manifest.json> --manifest-sha256 <64-hex-sha256>` when a pinned Zeek model + 3-split manifest are ready).
  - Frontend: `Set-Location .\frontend; npm.cmd run start` then open `http://127.0.0.1:3000/vmware-session`.

## V3 Final Validation · Increment V3-1 (P0 + P4a: private Zeek readiness audit & pending 2-annotator templates)

- Base checkpoint: `e530e671aa5a6715929cba7fc33d108fc845c479` on branch `codex/da005-integrated-20261129`.
- Added `scripts/audit_zeek_data_readiness.py` and `tests/test_zeek_data_readiness.py`:
  - Read-only, offline inspection of bounded Zeek `conn.log` files and `labels.json` outside Git; deduplicates identical SHA-256 snapshots while preserving canonical annotation metadata; refuses directories inside Git; omits raw paths, IPs, and UIDs.
- Executed audit on private lab logs and in-repo raw datasets -> `reports/zeek_private_data_readiness_20261129.json`:
  - Result: `lab_labeled_training_readiness = PENDING_STUDENT_EVIDENCE` (`14` `.log` files discovered, `11` unique SHA-256 `conn.log` snapshots, `83` unique flows total, `16` single-file unadjudicated labeled flows [`4` class 0, `12` class 1], `2` unpopulated null annotation templates [`2` and `18` flows]). Cannot form host-disjoint `TRAIN`/`VALIDATION`/`TEST` splits from private lab captures alone without fabricating labels or data.
  - Also documented schema incompatibility of in-repo `data/raw/ctu13_scenario_07/capture20110816-2.binetflow` (`argus_binetflow_csv`) and `data/raw/uwf` / `data/raw/unsw_nb15` (`unsw_nb15_tabular_csv`, 42-feature contract kept strictly separate).
- Generated unpopulated 2-annotator templates (`annotator_a.json`, `annotator_b.json`, `null` labels only, marked `PENDING_HUMAN_REVIEW`) via `scripts/prepare_zeek_annotations.py` in a separate private pending folder outside Git without modifying existing captures.
- Verification: `.\.venv\Scripts\python.exe -m pytest -q tests/test_zeek_data_readiness.py` -> exit 0 (`2 passed`).
- Next steps (Increment V3-2): build reproducible official CTU IoT-23 Zeek `conn.log` offline benchmark pipeline, add opt-in `--allow-public-corpus-endpoints` / `--allow-public-corpus-manifest` flags while preserving mandatory RFC1918 checks on new captures, run preflight/baseline/port-ablation/model-export/runtime-benchmark, and record aggregate results.

## V3 Final Validation · Increment V3-2 (P4b + P5: CTU IoT-23 benchmark pipeline, Zeek v1 evaluation, port ablation, JSON model export & runtime benchmark)

- Base checkpoint: `abfca54` on branch `codex/da005-integrated-20261129`.
- Added public-corpus opt-in flags (fail-closed by default; RFC1918 checks remain mandatory on every new capture) across `scripts/export_zeek_model.py`, `scripts/evaluate_zeek_lab.py`, `scripts/score_zeek_new_log.py`, `scripts/benchmark_zeek_new_log_runtime.py`, `scripts/triage_zeek_new_log.py`, and `src/api/main.py` (`/api/v1/new-log-review/verify` + `create-case`).
- Created `scripts/prepare_iot23_zeek_experiment.py` and `tests/test_iot23_zeek_preparation.py`; added regression tests in `tests/test_zeek_model_artifact.py`, `tests/test_zeek_port_ablation.py`, and `tests/test_zeek_new_log_ui_soc.py`.
- Executed full offline benchmark pipeline on 6 host-disjoint Stratosphere Lab CTU IoT-23 (`CC BY 4.0`, DOI `10.5281/zenodo.4743746`) captures (`train=4,663` [4,631 normal / 32 attack], `validation=3,661` [3,645 normal / 16 attack], `test=4,660` [4,646 normal / 14 attack], `0` UID-independent overlaps across splits; `manifest_sha256=940d97442723c0d9da1a3eb937ebf405d93bae0ebd9ff080922265637d07c087`; exported JSON-only model `model_sha256=6b301da05c7c25a5b56df31018731b860788da8a184f7980afc4890849996fd3` without scoring TEST) -> sanitized report saved to `reports/zeek_iot23_offline_benchmark_20261129.json` (`OFFLINE_CORPUS_PASS`, domain-shift caveat explicitly flagged):
  - Baseline 9-feature Logistic Regression (validation threshold `0.40`): Validation (`TP=13, FP=116, TN=3529, FN=3`, Precision `10.08%`, Recall `81.25%`, F1 `17.93%`, FPR `3.18%`, ROC-AUC `0.8478`, AUPRC `0.0557`); Held-out Test (`TP=11, FP=266, TN=4380, FN=3`, Precision `3.97%`, Recall `78.57%`, F1 `7.56%`, FPR `5.73%`, ROC-AUC `0.7508`, AUPRC `0.0236`, support `4,660`).
  - Paired port ablation (`7` features omitting `src_port`, `dst_port`; validation threshold `0.50`): Held-out Test (`TP=11, FP=206, TN=4440, FN=3`, Precision `5.07%`, Recall `78.57%`, F1 `9.52%`, FPR `4.43%`), reducing false positives by `60` on unseen IoT-23 scenarios (`without_ports_only_correct=145` vs `full_only_correct=85`).
  - Offline scoring runtime benchmark against a private Host-only 3-flow benign VMware snapshot (`repetitions=10`, `warmup=2`): `median_batch_ms=0.3295`, `p95_nearest_rank_batch_ms=0.5191`, `input_loading_and_manifest_preflight_ms=330.6445` (excludes Zeek capture/flush wait).
  - UNSW-NB15 baseline (`RandomForestClassifier`, Attack Precision `84.11%`, Recall `98.09%`, F1 `90.57%`) remains strictly separate.
- Verification after edits: `.\.venv\Scripts\python.exe -m pytest -q tests/test_iot23_zeek_preparation.py tests/test_zeek_model_artifact.py tests/test_zeek_port_ablation.py tests/test_zeek_new_log_ui_soc.py tests/test_zeek_new_log_runtime.py tests/test_api_v1.py` -> exit 0 (`92 passed`).
- Next steps (Increment V3-3): wire `--public-corpus-manifest`, `model_origin`, and separated timing (`inference_ms`, `zeek_flush_wait_s`, `session_duration_ms`) into VMware capture/research/UI, verify offline Red Team -> Blue Team fixture handoff + manual `Unclassified` SOC case, create `scripts/launch_local_demo.ps1`, and run frontend typecheck/lint/build.

## V3 Final Validation · Increment V3-3 (P6: VMware conditional scoring integration, UI domain-shift/timing provenance, Red/Blue offline handoff & local launcher)

- Base checkpoint: `17d495d` on branch `codex/da005-integrated-20261129`.
- Backend VMware integration (`scripts/start_vmware_demo.py`, `src/api/vmware_research.py`, `src/api/vmware_capture.py`, `src/api/vmware_sessions.py`):
  - Added `--public-corpus-manifest` opt-in (`DA005_MANIFEST_PUBLIC_CORPUS=1`) while keeping mandatory Host-only RFC1918 CIDR enforcement on every captured snapshot.
  - Emitted `model_origin` (`public_corpus_research_domain_shift` or `pinned_lab_manifest`) and software-only `inference_ms` on `evidence.research`, plus `zeek_flush_wait_s` (`125`) and `session_duration_ms` on `evidence`, and forwarded public-corpus opt-in cleanly during manual VMware SOC triage (`Unclassified`).
- Frontend integration (`frontend/src/lib/types.ts`, `frontend/src/lib/vmwareSession.ts`, `frontend/src/app/vmware-session/page.tsx`, `frontend/src/app/new-log-review/page.tsx`):
  - Rendered explicit domain-shift notice and separated timing breakdown (`125 s` Zeek flush wait vs offline AI `inference_ms` vs total session duration) on `/vmware-session`.
  - Added public-corpus manifest opt-in checkbox on `/new-log-review` while keeping RFC1918 CIDR required for NEW `conn.log` files.
- Added password-free port-checking operator launcher `scripts/launch_local_demo.ps1` and verified `-CheckOnly` preflight exits `0` when `127.0.0.1:8000` & `3000` are free.
- Verified full offline Red Team UCB1 planning -> classic PCAP fixture binding -> IoT-23 Blue scoring -> Red/Blue handoff -> manual `Unclassified` SOC case (`reports/red_blue_offline_handoff_verification_20261129.json`, `SYNTHETIC_PASS`: `flow_count=1`, `research_candidate_count=1`, `offline_new_log_score_publish_duration_ms=3.739600`, `offline_manual_soc_handoff_duration_ms=201.221800`, `case_id=1 verdict=Unclassified`, `execution_enabled=False`).
- Verification after edits:
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_vmware_scoring_and_triage.py tests/test_vmware_api_sessions.py tests/test_zeek_new_log_ui_soc.py tests/test_red_blue_offline_handoff.py` -> exit 0 (`47 passed`).
  - Frontend (`frontend/`): `npm.cmd run typecheck` -> exit 0; `npm.cmd run lint` -> exit 0; `npm.cmd run build` -> exit 0 (11 routes compiled).
- Next steps (Increment V3-4): run full `pytest -q tests`, run headless Chrome Playwright E2E across all routes including offline positive candidate -> manual `Unclassified` SOC case on `/new-log-review` and live VMware capture + STOP with pinned IoT-23 research model on `/vmware-session`, inspect GitHub Actions CI runs, and finalize `docs/V3_ACCEPTANCE_AND_RUNBOOK_20261129.md`.

## V3-4 · Master Plan v1.1 · 2026-11-29

Base `61997691b3afc01f9f6b97710c77f9b1c4522786`. Windows regression `.\.venv\Scripts\python.exe -m pytest -q tests` returned 0 with 2269 passed, 16 skipped, 3 warnings in 310.00 s. Next.js typecheck, lint and production build returned 0. GitHub Actions runs 46224699374 (Python) and 46224699481 (frontend) succeeded on technical base `caf1e41`. No run returned for documentation SHA `6199769`.

Headless Chrome with fresh private session storage exercised the production UI on both loopback servers. Six other page routes returned HTTP 200. The offline fixture on /new-log-review verified one candidate and created an Unclassified case in a separate database. The live benign VMware session completed with Zeek 8.0.11, 5 snapshot flows, 2 linked and 2 linked candidates at threshold 0.40. One Unclassified triage persisted after reload. Verified report source digest 5949be22bc54f0808edc4784c998c9bbe7f74e12d26549a7c22caa778afabadd. Second browser START/STOP returned stopped with null evidence. No browser page exceptions in either exercise. Session took 132797.4 ms including a configured 125 s wait. The legacy inference_ms of 820.26 ms includes exclusion checks, batch scoring and bundle reverification. Pure model time and event-to-alert latency were not measured.

The original private IoT-23 profile had a misplaced STOP path. A separate private copy with canonical marker in the original lock directory passed profile, SSH/clock, scope, manifest, corpus and JSON model verification. Windows script execution policy blocked the PowerShell wrapper. Used its Python and npm entry points directly. Wrapper now quotes paths and starts background processes hidden; syntax checked only. See [acceptance runbook](V3_ACCEPTANCE_AND_RUNBOOK_20261129.md).

| Gate | Status on base | Evidence and next condition |
|---|---|---|
| G0 | PARTIAL | v1.1 scope, sources and RQs recorded; team sign-off pending. |
| G1 | PARTIAL | Pinned six-capture manifest and audit; complete cleaning and endpoint-overlap accounting. |
| G2 | PARTIAL | IoT-23 regression and port ablation; pre-specified additional transfer comparison in runbook. |
| G3 | BLOCKED on guest | Snapshot export works. Direct unprivileged open of the fixed current conn.log after export returned permission denied. Implement and test incremental reader independently. |
| G4 | PARTIAL | Pinned research-only VMware snapshot scores; verify independent scoring and persistence on new records. |
| G5 | PARTIAL | Browser case, reload and digest-checked snapshot report verified. Continuous-mode workflow pending. |
| G6 | BLOCKED | PENDING_STUDENT_EVIDENCE. Independent operator security sessions, adjudication and event times required. |
| G7 | PARTIAL | Local regression/build/browser verified for snapshot; continuous-mode regression and final demo pending. |

## V4 · G1/G2 offline transfer comparison

Base `b1b6c31c82c01b9395a55fd44d2753043709f1aa` (short ID `b1b6c31`, see Git history). Master Plan v1.1. Implemented the pre-specified rule, pinned LR and train-only RF comparison, verified complete capture 8-1 hash and all 10,403 rows. Two shared originator addresses, zero overlapping time/five-tuple keys. Results and commands in [transfer study](IOT23_EXTERNAL_TRANSFER.md) and [aggregate report](../reports/iot23_external_transfer_20261129.json). RF missed all 8,222 C&C rows at the validation-selected threshold despite high AP. No model promotion. Existing rolling port-window diagnostic on the feature branch uses retrospective connection-start ordering; integrating it online requires handling publication order. G1/G2 remain PARTIAL for multi-capture transfer, group uncertainty and additional independent labels. Regression subset: `python -m pytest -q tests/test_iot23_zeek_preparation.py tests/test_zeek_model_artifact.py` returned 0 (20 passed). Next G3/G4: implement bounded incremental ingestion, transactional checkpoints and pinned inference; direct sensor read on VMware currently fails with permission denied.

## P0 Takeover · G3/G4 Foundation Preserved (`269df6e` -> HEAD)

- **Master Plan version**: `v1.1` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)).
- **Base commit**: `269df6e55ecc1e25d17f5e985e82a8ee1005ef51` on branch `codex/da005-integrated-20261129`.
- **Target unmet gates**: `G3` (Continuous Zeek ingestion; guest `/opt/zeek/logs` currently `drwxrws--- root:zeek` returning `Permission denied` for `da005`), `G4` (Live continuous inference & evidence-linked alerts), `G2` (Model optimization & domain-shift mitigation), `G5/G6` (Continuous SOC workflow & live Host-only measurement), `G7` (Full regression, build, live browser E2E & CI).
- **Preserved Codex V4 changes (no reset/revert)**:
  - `src/blue_team_ai/continuous_zeek.py` (transactional SQLite `Journal`, cursor checkpoint, log rotation/restart detection, duplicate UID guard, SHA-256 evidence chaining, manual `Unclassified` triage).
  - `scripts/guest/read_current_conn.py` (bounded incremental `conn.log` reader over SSH stdin cursor protocol with `PermissionError`/`FileNotFoundError`/partial-line handling).
  - `src/api/vmware_monitor.py`, `src/api/main.py`, `src/api/vmware_capture.py`, `src/api/vmware_sessions.py` (async monitor router `/api/v1/vmware-monitor/*` + shared SSH preflight without requiring snapshot sudo rule).
  - `frontend/src/components/VMwareMonitor.tsx` and `frontend/src/app/vmware-session/page.tsx`.
  - `tests/test_continuous_zeek.py` (synthetic stream restart, rotation, atomic rollback, scope/model guards, and monitor API tests).
- **Verification before commit**:
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_continuous_zeek.py tests/test_vmware_scoring_and_triage.py tests/test_vmware_api_sessions.py tests/test_api_v1.py` -> `PASS` (`31 passed, 1 warning`).
  - Frontend (`frontend/`): `npm.cmd run typecheck` -> `PASS`, `npm.cmd run lint` -> `PASS`, `npm.cmd run build` -> `PASS` (11 static pages compiled).
  - Live guest continuous ingestion: `BLOCKED` on guest `Permission denied` (`drwxrws--- root:zeek` on `/opt/zeek/logs`); addressed in next increment via least-privilege root-owned read-only helper.

## P1/P2 · G3/G4 Least-Privilege Guest Reader, Rotation Handling & Separated Timing Provenance

- **Base commit**: `fd7b646` (Master Plan v1.1). Target gates: `G3` (Continuous Zeek ingestion) & `G4` (Live continuous inference & evidence-linked alerts).
- **Least-privilege Ubuntu guest installation (`192.168.77.20`)**:
  - Hardened `scripts/guest/read_current_conn.py` (`#!/usr/bin/python3 -I` shebang, strict zero-CLI-arg check returning exit `64`, safe `FileNotFoundError` handling during mid-rotation stat, exact `sha256=ee6b87ca8b6dff81ba3096b2f483ce314ce9391b577cf7f98df972d5dbf9504b`). Added reproducible installer reference `scripts/guest/install_read_current_conn_helper.sh`.
  - Installed root-owned `0755` `/usr/local/sbin/da005-read-zeek-conn` and `/etc/sudoers.d/da005-zeek-read` (`0440`, validated via `visudo -cf`: `da005 ALL=(root) NOPASSWD: /usr/local/sbin/da005-read-zeek-conn ""`). Kept `/opt/zeek/logs` strictly `2770 root:zeek` and kept `da005` outside group `zeek`.
  - Verified on Ubuntu guest: `sudo -n /usr/local/sbin/da005-read-zeek-conn` returned `{"status":"ok", ...}` (zero `Permission denied`); passing any CLI argument (`/etc/shadow`) was refused (`rc=1`).
- **Continuous pipeline & timing provenance**:
  - `src/api/vmware_monitor.py`: `guest_source()` automatically uses `sudo -n /usr/local/sbin/da005-read-zeek-conn` when authorized via `sudo -n -l`, preserving checked-in fallback for unprivileged mock tests.
  - `src/blue_team_ai/continuous_zeek.py`: Added `event_start_to_observed_ms`, `observed_to_issued_ms`, `inference_duration_ms`, `reviewed_total`, and `latency_summary` (`excludes_independent_attack_event_clock=True`) to evidence records and `Journal.view()`.
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_continuous_zeek.py tests/test_vmware_scoring_and_triage.py tests/test_vmware_api_sessions.py` -> `PASS` (`25 passed, 1 warning`).
- **Next**: P3 (`G2` model optimization with causal 60s temporal-window features, class imbalance & external capture `8-1` + domain-shift comparison), then P4/P5 (`G5`/`G6`/`G7` UI upgrade & live continuous browser/Host-only telemetry E2E).

## P3 · G2 Model Optimization, Causal Temporal Window & Domain-Shift Analysis (`298278b`)

- **Base commit**: `298278b`. Target gate: `G2` (Feature ablation, causal temporal correlation, imbalance handling, non-AI baseline comparison & domain-shift error analysis).
- **Changes**:
  - Added `src/blue_team_ai/temporal_window.py` (`CausalWindowState`, `extract_causal_window_features` implementing 6 strictly backward-looking 60s window features per originator IP under schema v2, zero future leakage).
  - Added `scripts/evaluate_zeek_g2_optimization.py`, `tests/test_zeek_g2_optimization.py`, `docs/ZEEK_G2_MODEL_OPTIMIZATION.md`, and sanitized report `reports/zeek_g2_model_optimization_20261129.json`.
- **Empirical results** (fit on IoT-23 TRAIN `4,663`, select on VALIDATION `3,661`, held-out TEST `4,660` + external `8-1` `10,403` + unseen benign `Somfy-01` `130` + `37` unique VMware Host-only flows across `5` unique snapshots):
  - `lr_causal_window_13feat_tuned` (`C=0.2, class_weight="balanced"`, threshold `0.25`): improved held-out TEST F1 `0.2174`, Precision `0.1282`, Recall `0.7143`, FPR `0.0146`, PR-AUC `0.1818`, ROC-AUC `0.9777` (vs baseline 9-feat LR `F1=0.0756, FPR=0.0573, PR-AUC=0.0236` and vs temporal non-AI rule `F1=0.1818, PR-AUC=0.0753`), while keeping unseen `Somfy-01` FP at `1/130` (`0.77%`).
  - `rf_causal_window_13feat_tuned`: overfit training distribution (`TEST F1=0.0398, Somfy-01 FP=59/130`).
  - Domain shift on `37` unique VMware Host-only flows remained high (`30–32/37` FPs for IoT-23 ML models), empirically confirming RQ3 and keeping deployed JSON artifact labeled `public_corpus_research_domain_shift` without claiming lab FPR readiness.
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_zeek_g2_optimization.py tests/test_iot23_zeek_preparation.py tests/test_zeek_model_artifact.py` -> `PASS`.
- **Next**: P4/P5 (`G5`/`G6`/`G7` upgrade `VMwareMonitor.tsx` timing/correlation provenance, run frontend gates + full regression, execute live continuous + snapshot Chrome E2E on Host-only VMware with external event timestamps, verify CI, and reconcile `G0–G7`).

## P4 · G5 Continuous SOC Monitor UI Upgrade (`731735a`)

- **Base commit**: `731735a`. Target gate: `G5` (Continuous SOC alerts, correlation group display, manual `Unclassified` triage, and separated timing provenance).
- **Changes**: Updated `frontend/src/components/VMwareMonitor.tsx` to display `LIVE CONTINUOUS · ZEEK CONN.LOG` mode badge, `reviewed_total` triage counter, `latency_summary` (median/max pure inference vs sensor-to-alert processing ms with explicit disclaimer), per-record candidate/normal badge, `correlation_group` 8-hex prefix, and individual `inference_duration_ms`, `observed_to_issued_ms`, and `event_start_to_observed_ms` values.
- **Verification**: Frontend `npm.cmd run typecheck`, `npm.cmd run lint`, `npm.cmd run build` -> all `PASS` (`0` errors, 11 static pages compiled).
- **Next**: Run full `pytest -q tests`, execute live Host-only continuous monitoring + Chrome headless E2E on `/vmware-session` with independent external TCP probe timestamps, inspect GitHub CI, and finalize `G0–G7` reconciliation.

## P5 · G7 Final Verification, Live Continuous E2E & Master Plan v1.1 Reconciliation (`9d6e446`)

- **Master Plan version**: `v1.1` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)) on branch `codex/da005-integrated-20261129`, base SHA `9d6e4466c9f8adef4b83491fb19e5037b31996d4`.
- **Verification & builds**:
  - Full Python regression on `9d6e446`: `.\.venv\Scripts\python.exe -m pytest -q tests` -> `PASS` (`2277 passed, 16 skipped, 3 warnings in 295.85s`).
  - Targeted post-fix suite (`tests/test_continuous_zeek.py` Linux inode-reuse & instance-level stat fix + G2 optimization + static doc contracts `tests/test_sentinel_status_contract.py` & `tests/test_architecture_inventory.py`) -> `PASS` (`40 passed, 1 warning in 8.81s`).
  - Frontend gates (`npm.cmd run typecheck`, `npm.cmd run lint`, `npm.cmd run build`) -> `PASS` (verified locally on `9d6e446` and in GitHub Actions `Next.js SOC frontend gates` run `46248269428`, conclusion `success`).
  - Live continuous VMware Host-only + headless Chrome Playwright E2E -> `PASS` (`reports/vmware_continuous_live_verification_20261129.json`, `status: REAL_BENIGN_TELEMETRY_PASS`):
    - All 6 frontend routes (`/`, `/cyber-lab`, `/red-team-lab`, `/automated-lab`, `/new-log-review`, `/vmware-session`) returned HTTP `200`, `0` console/page/request errors, and mobile `390x844` overflow `false`.
    - Live guest reader `/usr/local/sbin/da005-read-zeek-conn` automatically ingested and scored `5` real Zeek flows (`candidates=5`, `reviewed_unclassified_cases=1`, `duplicates=0`, `generation_changes_possible_loss=0`), persisted state across reload, and stopped cleanly (`status: stopped`).
    - Separated timing breakdown: pure ML inference median `0.0785 ms` (`max=0.0915 ms`), sensor-observed-to-issued median `30.508 ms`, and independent benign SSH probe host-to-alert latency `1766 ms` & `5591 ms` (`close->issued`: `1753 ms` & `5580 ms`) — showing Zeek connection-close flush & poll cadence dominate end-to-end detection latency rather than ML inference.

### Master Plan v1.1 G0–G7 Gate Reconciliation

| Gate | Status | Evidence & Remaining Condition |
|---|---|---|
| G0 | PARTIAL | Master Plan v1.1 and Research Questions documented; formal team and advisor sign-off pending. |
| G1 | PARTIAL | CTU IoT-23 6-capture split, external capture `8-1`, and unseen benign `Somfy-01` provenance/cleaning verified; multi-host labeled VMware lab dataset remains `PENDING_STUDENT_EVIDENCE`. |
| G2 | PARTIAL | `lr_causal_window_13feat_tuned` beat 9-feat LR, 7-feat portless LR, RF, and non-AI rules on held-out IoT-23 TEST (`docs/ZEEK_G2_MODEL_OPTIMIZATION.md`, `reports/zeek_g2_model_optimization_20261129.json`); VMware benign domain shift empirically quantified (`30–32/37` FPs); lab-adapted model awaits G6 labeled data. |
| G3 | PASS | Continuous incremental Zeek `conn.log` ingestion via least-privilege `/usr/local/sbin/da005-read-zeek-conn` verified live on Ubuntu guest; checkpoint, rotation, restart, deduplication, and error recovery verified. |
| G4 | PASS (RESEARCH_ONLY_DOMAIN_SHIFT) | Automatic live inference on unlabeled incoming Zeek rows with pinned JSON model (`model_sha256=6b301da...`) and evidence-linked candidate alerts persisted to SQLite; public-corpus domain-shift caveat kept explicit. |
| G5 | PASS | Continuous SOC workflow (`LIVE CONTINUOUS · ZEEK CONN.LOG`, UID search, candidate filter, manual `Unclassified` triage, reload persistence, cooperative `STOP`, and SHA-256 report) verified in headless Chrome with zero errors. |
| G6 | BLOCKED / PENDING_STUDENT_EVIDENCE | Live benign continuous telemetry and independent host probe latency verified (`REAL_BENIGN_TELEMETRY_PASS`); authorized operator-controlled security attack experiments and independent 2-human ground-truth adjudication remain required. |
| G7 | PARTIAL | Full regression, Next.js build, live continuous and snapshot browser E2E, and CI checks verified; academic thesis report and G6 security experiment demo remain pending. |

- **Unresolved blockers & next actions for students/advisor**:
  1. Obtain formal team/advisor sign-off on Master Plan v1.1 (`G0`) and conduct operator-controlled security attack experiments alongside normal Host-only sessions (`G6`), preserving independent ground truth without feeding labels into the detector.
  2. Complete 2-human independent adjudication (`annotator_a.json` / `annotator_b.json`) on captured lab logs to enable domain-adapted calibration/evaluation (`G1`/`G2`/`G6`) before thesis defense (`G7`).

## V5 · Increment V5-1 (P1 — G1/G2): Zeek Checksum Fix, Benign Lab Collection & Domain-Adaptation Study (`c5c429f`)

- **Base commit**: `c5c429f28e16b84ad0dafb7a35e67ffa714a273c` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Root-cause fix on Ubuntu Zeek sensor**:
  - Diagnosed `bad_resp_checksum_flows = 30/37` (`conn_state=OTH`, `resp_pkts=0` on 92.31% of pre-fix VMware flows) caused by virtual NIC TX checksum offloading.
  - Added read-only diagnostic `inspect_zeek_checksum_offload_artifacts` to `src/blue_team_ai/telemetry_quality.py` (never exposes IPs/UIDs/paths).
  - Appended `redef ignore_checksums = T;` to `/opt/zeek/share/zeek/site/local.zeek` and ran `/opt/zeek/bin/zeekctl deploy` (`zeek standalone running`); kept `/opt/zeek/logs` strictly `2770 root:zeek` and `da005` outside `zeek`. Post-fix flows show `0` bad-checksum artifacts and `0` TCP zero-reply artifacts.
- **Independent benign Host-only baseline collection & V5 study**:
  - Added `scripts/collect_hostonly_benign_baseline.py` (dry-run by default; `--execute --confirm-hostonly`) and collected 3 temporally separate sessions outside Git (`benign-cal-01` [13 flows], `benign-cal-02` [16 flows], `benign-heldout-03` [16 flows], all tagged `unadjudicated_operator_benign_session`, `0` bad checksums).
  - Added `scripts/evaluate_zeek_v5_domain_adaptation.py`, `tests/test_zeek_v5_domain_adaptation.py`, `docs/ZEEK_V5_DOMAIN_SHIFT_AND_ADAPTATION.md`, and sanitized `reports/zeek_v5_domain_adaptation_20261129.json`:
    - Compared 8 methods (`rule_tcp_zero_reply`, `rule_window_tcp_zero_reply_ge3`, `lr_v1_9feat_baseline`, `lr_causal_window_13feat`, `lr_causal_window_13feat_calibrated`, `lr_causal_window_13feat_domain_adapted`, `rf_causal_window_13feat`, `isolation_forest_13feat`).
    - On strictly held-out VMware `benign-heldout-03` (16 flows): `lr_v1_9feat_baseline` still produced `6/16` (37.5%) FPs, `isolation_forest_13feat` `2/16` (12.5%), `lr_causal_window_13feat` & `rf_causal_window_13feat` `1/16`, while `lr_causal_window_13feat_calibrated` and `lr_causal_window_13feat_domain_adapted` both achieved **`0/16` (0.00%)** FPs (`attack_recall_status=PENDING_STUDENT_EVIDENCE`).
    - On `exploratory_previously_inspected_test`: `lr_causal_window_13feat_domain_adapted` achieved `F1=0.2381`, `Precision=0.1429`, `Recall=0.7143`, `FPR=0.0129`, `PR-AUC=0.1897` (vs baseline LR `F1=0.0756`), and `1/130` FP on `Somfy-01`.
    - Kept default live model at v1 fallback (`experimental` status for causal v2 pending V5-2 integration & G6 attack evidence).
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_zeek_v5_domain_adaptation.py tests/test_zeek_telemetry.py tests/test_zeek_g2_optimization.py` -> `PASS` (`90 passed`).
- **Next**: Increment V5-2 (P2 — `CausalWindowState` out-of-order/persistence/memory hardening, JSON model v2 artifact, experimental integration into `continuous_zeek.py` + `vmware_research.py` with v1 fallback).

## V5 · Increment V5-2 (P2 — G2/G4): Online 13-Feature Causal Model v2 & Continuous Pipeline Integration (`c10cc0c`)

- **Base commit**: `c10cc0c634f6b26e4243ae2ecf4bd339e4236d48` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Changes**:
  - `src/blue_team_ai/temporal_window.py`: hardened `CausalWindowState` with Zeek publication-vs-start-time out-of-order tracking (`max_ts`, `out_of_order_count`, `last_out_of_order`) guaranteeing zero future leakage when long-lived connections close later, LRU host cap (`max_tracked_hosts`), per-host flow cap (`max_flows_per_host`), and deterministic `to_state()` / `from_state()` checkpointing.
  - `src/blue_team_ai/causal_model_artifact.py`: added non-executable JSON-only v2 artifact builder/validator/scorer (`CAUSAL_ARTIFACT_VERSION=2`, `CAUSAL_FEATURE_SCHEMA_VERSION=2`, `model_maturity="experimental_causal_window_v2"`) for 13-feature causal-window Logistic Regression without importing scikit-learn at inference time.
  - `src/blue_team_ai/trusted_model.py` & `src/api/vmware_research.py`: kept v1 as the sole default fallback and gated v2 loading behind explicit opt-in `DA005_ALLOW_EXPERIMENTAL_V2_MODEL=1` (failing closed with `schema_mismatch` otherwise).
  - `src/blue_team_ai/continuous_zeek.py`: added safe `window_state` SQLite schema migration on `state`, transactional `CausalWindowState` persistence and atomic rollback with `records` on scope/integrity errors, and verified exact offline-vs-online score parity across streaming chunks, restart, and log rotation.
  - `tests/test_causal_online_integration.py`: verified LRU/flow caps, out-of-order no-future-leakage, SQLite rollback of `window_state`, opt-in guard, and `1e-12` parity between online `Journal` and offline batch extraction.
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_causal_online_integration.py tests/test_continuous_zeek.py tests/test_vmware_scoring_and_triage.py tests/test_zeek_model_artifact.py tests/test_zeek_g2_optimization.py` -> `PASS` (`39 passed, 1 warning`).
- **Next**: Increment V5-3 (P3 — G6 independent session protocol, clock sync, blinded 2-annotator export without AI scores, and post-session metric + detection-latency evaluator).

## V5 · Increment V5-3 (P3 — G6): Independent Session Protocol, Blinded 2-Annotator Export & Post-Session Evaluation Toolkit (`a873a69`)

- **Base commit**: `a873a6990ed97f18911418505df27e8bdb682a9e` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Changes**:
  - Added `src/blue_team_ai/g6_experiment_eval.py`:
    - `build_session_protocol`: records offline G6 session metadata, operator identity, UTC clock-sync check (`skew_ms <= 2000 ms`), `labels_isolated_from_detector=True`, and independent operator event clocks outside the detector.
    - `export_blinded_journal_annotations`: verifies SHA-256 integrity of every SQLite record via `Journal.verify`, reconstructs clean Zeek ASCII `conn.log` bytes, and emits `annotator_a.json` / `annotator_b.json` (all `null` labels, zero AI scores/candidates/verdicts) + `blinded_export_manifest.json` compatible with existing `review_zeek_annotation_agreement.py`, `prepare_zeek_disagreements.py`, and `finalize_zeek_adjudication.py`.
    - `evaluate_continuous_journal_against_ground_truth`: fail-closed verification of `final_labels.json` + optional `session_protocol.json` + SQLite integrity, rejecting null/unadjudicated labels or tampered rows, computing Confusion Matrix, Precision, Recall, F1, FPR, PR-AUC, ROC-AUC, Wilson 95% CI, and strictly separating `pure_inference_ms`, `sensor_observed_to_alert_ms`, and `independent_detection_latency_ms` (explicitly `NOT_MEASURED_NO_INDEPENDENT_EVENT_CLOCK` when independent event timestamps are absent).
  - Added CLI `scripts/g6_experiment_toolkit.py` (`init-session`, `export-blinded`, `evaluate-session`), refusing any input/output path inside the Git repository.
  - Added `tests/test_g6_experiment_toolkit.py`: verifies blinded zero-AI-leak export -> 2-annotator disagreement workflow -> final adjudication -> post-session metric & separated latency evaluation -> fail-closed SQLite tamper and null-label refusal.
- **Verification**:
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_g6_experiment_toolkit.py tests/test_continuous_zeek.py tests/test_zeek_adjudicated_labels.py tests/test_zeek_annotation_agreement.py tests/test_zeek_final_label_verify.py` -> `PASS` (`53 passed, 1 warning`).
  - `powershell -ExecutionPolicy Bypass -File scripts/launch_local_demo.ps1 ... -ConfirmHostOnly -CheckOnly` -> `PASS` (`exit 0`, loopback ports `8000` & `3000` free).
- **Next**: Increment V5-4 (P4 — G7 academic student/advisor lab guide `docs/DA005_LAB_EXPERIMENT_GUIDE.md`, final V5 + contract regression, CI check, and final handoff).

## V5 · Increment V5-4 (P4 — G7): Academic Lab Guide, Final Verification & Gate Reconciliation (`cba03c5`)

- **Master Plan version**: `v1.1` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)) on branch `codex/da005-integrated-20261129`, base SHA `cba03c5191c5630a731008da66ad28d7799e9e1b`.
- **V5 checkpoint sequence**:
  - `c10cc0c` (**V5-1 · P1 G1/G2**): Zeek NIC TX checksum offload diagnosis & guest fix (`redef ignore_checksums = T;`), 3 independent benign Host-only sessions (`45` post-fix flows, `0` checksum artifacts), and 8-method domain-adaptation/calibration/anomaly study (`reports/zeek_v5_domain_adaptation_20261129.json`, `docs/ZEEK_V5_DOMAIN_SHIFT_AND_ADAPTATION.md`).
  - `a873a69` (**V5-2 · P2 G2/G4**): Hardened `CausalWindowState` (out-of-order safety, LRU host cap, flow cap, `to_state`/`from_state`), JSON-only v2 artifact (`causal_model_artifact.py`), and continuous `Journal` v2 integration gated by `DA005_ALLOW_EXPERIMENTAL_V2_MODEL=1` with v1 fallback preserved.
  - `cba03c5` (**V5-3 · P3 G6**): Independent session protocol + clock-sync (`build_session_protocol`), blinded 2-annotator export excluding AI scores (`export_blinded_journal_annotations`), and post-session evaluator (`evaluate_continuous_journal_against_ground_truth`) with separated `pure_inference_ms`, `sensor_observed_to_alert_ms`, and `independent_detection_latency_ms` (`scripts/g6_experiment_toolkit.py`).
  - **V5-4 · P4 G7**: Created academic lab guide [DA005_LAB_EXPERIMENT_GUIDE.md](DA005_LAB_EXPERIMENT_GUIDE.md) covering prerequisites, isolated architecture, startup/preflight, evidence collection, 2-human blinded ground-truth verification, post-session evaluation, G0–G7 criteria, and limitations.
- **Verification after all V5 edits**:
  - `.\.venv\Scripts\python.exe -m compileall -q app.py src scripts` -> `PASS` (`exit 0`).
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_zeek_v5_domain_adaptation.py tests/test_causal_online_integration.py tests/test_g6_experiment_toolkit.py tests/test_continuous_zeek.py tests/test_zeek_g2_optimization.py tests/test_sentinel_status_contract.py tests/test_architecture_inventory.py tests/test_zeek_model_artifact.py tests/test_vmware_scoring_and_triage.py tests/test_vmware_api_sessions.py` -> `PASS` (`80 passed, 1 warning in 19.93s`).
  - Unchanged `frontend/` tree: prior build + GitHub Actions `Next.js SOC frontend gates` (`46248269428`) = `PASS`; prior full Windows regression (`2277 passed, 16 skipped` on `9d6e446`) and Linux `Mini-SIEM quality gates` (`46249424733` on `c5c429f`) = `PASS`.

### Updated Master Plan v1.1 G0–G7 Gate Status after V5

| Gate | Status | V5 Evidence & Remaining Condition |
|---|---|---|
| G0 | PARTIAL | Master Plan v1.1, RQs, and academic Lab Guide documented; formal team/advisor sign-off pending. |
| G1 | PARTIAL | CTU IoT-23 provenance, `8-1`, `Somfy-01`, and 3 clean Host-only benign sessions verified; multi-host G6 labeled attack captures remain `PENDING_STUDENT_EVIDENCE`. |
| G2 | PARTIAL | Domain-shift root cause solved on sensor (`ignore_checksums`) + `lr_causal_window_13feat_domain_adapted` cut held-out VMware benign FP `6/16 -> 0/16` while beating baseline/RF/IsolationForest/rules on `eTEST`; v2 kept `experimental` until G6 attack validation. |
| G3 | PASS | Continuous Zeek `conn.log` ingestion via least-privilege `/usr/local/sbin/da005-read-zeek-conn` + post-checksum clean telemetry verified live (`benign-cal-01..03`, `benign-heldout-03`). |
| G4 | PASS (v1 default / v2 experimental) | Continuous Journal supports pinned v1 (default) and opt-in 13-feature causal v2 with atomic `window_state` checkpoint/rollback and offline-online parity. |
| G5 | PASS | Continuous SOC UI, UID search, `Unclassified` triage, reload persistence, STOP, and SHA-256 verification verified in headless Chrome (`REAL_BENIGN_TELEMETRY_PASS`). |
| G6 | READY_FOR_OPERATOR_EXECUTION / PENDING_STUDENT_EVIDENCE | Blinded 2-annotator export, `session_protocol.json` clock-sync, post-session metrics/detection-latency toolkit, and lab guide are implemented and verified; actual operator-controlled security experiments + 2-human labels remain pending. |
| G7 | PARTIAL | V5 modules, 80 targeted V5/contract tests, launcher CheckOnly preflight, and lab guide verified; full CI check after V5-4 push, academic thesis report, and G6 demo remain pending. |

- **Next actions for Codex / Students**:
  1. Confirm GitHub Actions `Mini-SIEM quality gates` passes on the V5-4 commit (and run full `pytest -q tests` if desired before defense).
  2. Execute operator-controlled benign + authorized security sessions under [DA005_LAB_EXPERIMENT_GUIDE.md](DA005_LAB_EXPERIMENT_GUIDE.md), run `g6_experiment_toolkit.py export-blinded` + 2-human adjudication + `evaluate-session`, then decide promotion of causal v2 from `experimental` to default.

## V6 · Increment V6-1 (P0 + P1): Full Regression, Domain-Adapted v2 Export & Live VMware Continuous Validation (`379c355`)

- **Base commit**: `379c35545973c511490b771898e053d1ef3f7968` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **P0 synchronization & post-V5 baseline**:
  - Verified GitHub Actions `Mini-SIEM quality gates` run `46251719369` (`cba03c5`) = `completed / success`.
  - Executed full Windows Python regression after V5: `.\.venv\Scripts\python.exe -m pytest -q tests` -> **`2282 passed, 16 skipped, 3 warnings in 302.68s` (`exit 0`)**.
- **P1 domain-adapted v2 export & live VMware validation**:
  - Extended `src/blue_team_ai/causal_model_artifact.py` with optional target-domain benign calibration (`target_benign_logs`, weighted re-balancing + constrained validation threshold selection + disjoint `target_calibration_source_sha256` provenance). Added reproducible exporter `scripts/export_zeek_causal_v2_model.py` and `--allow-experimental-v2-model` flag to `scripts/start_vmware_demo.py` (v1 remains sole default fallback).
  - Exported pinned domain-adapted v2 JSON model (`model_sha256=05cde0495e589d77f1efc9105a76497b9d31784c54068979f445440213803731`, `selected_threshold=0.15`, `manifest_sha256=940d974...`, `test_scored=False`) using IoT-23 TRAIN/VALIDATION + `benign-cal-01`/`02` outside Git.
  - Verified live continuous Host-only monitoring (`status=REAL_BENIGN_TELEMETRY_PASS`, `reports/vmware_v2_live_validation_20261129.json`) with real SSH/UDP-DNS/TCP benign flows, clean FastAPI restart persistence, and exact offline-online parity (`max_abs_diff = 0.0`):
    - **v1 fallback (`6b301da...`, threshold `0.40`) on `5` live benign flows**: `5/5` candidate alerts (`5` benign FPs, score `[0.7435..0.9926]`, median `0.7657`).
    - **v2 experimental causal domain-adapted (`05cde049...`, threshold `0.15`) on exact same `5` live benign flows**: **`0/5` candidate alerts (`0` benign FPs)**, score `[0.0028..0.0101]` (median `0.0044`), median pure inference `0.0966 ms` (`max=0.1854 ms`), median sensor-observed-to-alert `31.001 ms`, `tracked_hosts=1`, `buffered_flows=5`, `out_of_order_count=0`, `window_state_json_bytes=436 B`, `journal_sqlite_bytes=36,864 B`, `tracemalloc` peak `18,600 B`.
  - Kept `v2_default_promotion = NOT_PROMOTED_PENDING_G6` pending G6 operator-controlled security attack validation.
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_causal_v2_export.py tests/test_causal_online_integration.py tests/test_continuous_zeek.py` -> `PASS` (`9 passed, 1 warning`).
- **Next**: Increment V6-2 (`P2` Zeek sensor health check module, backend preflight/API/Journal telemetry health & unit tests).

## V6 · Increment V6-2 (P2): Zeek Sensor Health Check & Continuous Telemetry Quality Integration (`9dad0b8`)

- **Base commit**: `9dad0b88b4a84951ca549702416c6f19dee43ee1` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Changes**:
  - Added `src/blue_team_ai/sensor_health.py`: `assess_sensor_health`, `summarize_telemetry_health`, and `combine_zeek_record_frames` classifying `healthy`/`degraded`/`unhealthy` without masking bad checksums, high missingness rates, UTC skew > 2s, unauthorized reader, or stopped Zeek daemon, plus explicit `ignore_checksums_tradeoff` disclosure.
  - Added read-only `inspect_guest_sensor_health(profile)` to `src/api/vmware_capture.py` (preserving existing `network_preflight` signature), `GET /api/v1/vmware-monitor/sensor-health` to `src/api/vmware_monitor.py`, and `window_state_summary` + `telemetry_health` diagnostics inside `Journal.view()` (`src/blue_team_ai/continuous_zeek.py`).
  - Added `tests/test_sensor_health.py`: tests healthy/degraded/unhealthy classification, raw IP/UID redaction, and mocked API `/sensor-health` contract.
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_sensor_health.py tests/test_continuous_zeek.py tests/test_causal_online_integration.py tests/test_zeek_telemetry.py` -> `PASS` (`96 passed, 1 warning`).
- **Next**: Increment V6-3 (`P3` unified 9-step Live Demo Flow + Sensor Health UI + 4-mode clarity in `VMwareMonitor.tsx` / `vmware-session/page.tsx` + frontend `typecheck`/`lint`/`build`).

## V6 · Increment V6-3 (P3): Integrated 9-Step Demo Tracker, Sensor Health UI & Mode Clarity (`cc8ed8d`)

- **Base commit**: `cc8ed8d2973fa54751d3ec6cd8b3734833765dd2` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Changes**:
  - Updated `frontend/src/components/VMwareMonitor.tsx`: added real-state 9-step Unified Live Demo Flow tracker (`1. START` through `9. Báo cáo & G6`), live Zeek Sensor Health panel + `Kiểm tra cảm biến` trigger calling `/api/v1/vmware-monitor/sensor-health`, `telemetry_health` warning banner, `Causal Window v2` state summary (`tracked_hosts`, `buffered_flows`, `out_of_order_count`, `state_bytes`), and explicit `(v2 Experimental Causal Window)` vs `(v1 Fallback)` model badge.
  - Updated `frontend/src/app/vmware-session/page.tsx`: added concise 4-mode separation bar clarifying `Dataset Mode (/)`, `Synthetic Replay (/automated-lab, /red-team-lab — EXECUTION OFF)`, `Snapshot Mode`, and `Live Continuous Mode`.
- **Verification (`frontend/`)**:
  - `npm.cmd run typecheck` -> `PASS` (`exit 0`).
  - `npm.cmd run lint` -> `PASS` (`No ESLint warnings or errors`).
  - `npm.cmd run build` -> `PASS` (`11/11` static pages compiled).
- **Next**: Increment V6-4 (`P4` harden G6 event-to-UID/correlation-group latency linkage in `g6_experiment_eval.py`, test full CLI chain & prepare student G6 staging kit outside Git).

## V6 · Increment V6-4 (P4): G6 Event-to-UID/Correlation-Group Linkage & CLI Chain Verification (`cdb48d3`)

- **Base commit**: `cdb48d35e116776310ded2d07b93e5152dfb42ec` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Changes**:
  - Hardened `src/blue_team_ai/g6_experiment_eval.py`: added optional `linked_uids` and `linked_correlation_groups` fields on `independent_events` inside `build_session_protocol`, priority-ordered latency linkage (`uid` -> `correlation_group` -> tight time-window only for unlinked events), and explicit `matched_tp_alerts_for_latency` + `unlinked_tp_alerts_excluded_from_latency` accounting so unrelated alerts never skew `independent_detection_latency_ms`.
  - Expanded `tests/test_g6_experiment_toolkit.py`: verified explicit `linked_uids` and `linked_correlation_groups` latency linkage, exclusion of unrelated alerts (`NOT_MEASURED_NO_MATCHED_TP_LINK`), and full end-to-end CLI subprocess chain (`g6_experiment_toolkit.py init-session` -> `export-blinded` -> `review_zeek_annotation_agreement.py` -> `prepare_zeek_disagreements.py` -> `finalize_zeek_adjudication.py` -> `verify_zeek_final_labels.py` -> `evaluate-session`).
  - Created ready-to-use student G6 template outside Git (`v6-g6-ready-template` with `events_template.json` and `README_G6_CHECKLIST.txt`).
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_g6_experiment_toolkit.py tests/test_zeek_adjudicated_labels.py tests/test_zeek_annotation_agreement.py tests/test_zeek_final_label_verify.py` -> `PASS` (`47 passed, 1 warning in 4.52s`).
- **Next**: Increment V6-5 (`P5 + P6` author `DA005_SYSTEM_ARCHITECTURE.md`, `DA005_DEMO_RUNBOOK.md`, `DA005_ACCEPTANCE_MATRIX.md`, run live Chrome headless E2E with experimental v2 + Sensor Health UI, run targeted regression + CI check, and finalize handoff).

## V6 · Increment V6-5 (P5 + P6): Academic Docs, Live v2 Browser E2E & Acceptance Reconciliation (`b6534de`)

- **Base commit**: `b6534deb3d96f9846a8991ff8c653d6021353115` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **V6 checkpoint sequence**:
  - `9dad0b8` (**V6-1 · P0/P1**): Post-V5 full regression (`2282 passed, 16 skipped`), domain-adapted v2 exporter (`export_zeek_causal_v2_model.py`), live continuous validation (`reports/vmware_v2_live_validation_20261129.json`, `0/5` FPs vs v1 `5/5` FPs, `max_abs_diff=0.0`, restart persistence verified).
  - `cc8ed8d` (**V6-2 · P2**): Zeek Sensor Health Check (`src/blue_team_ai/sensor_health.py`), guest probe (`inspect_guest_sensor_health`), `/sensor-health` API, and `Journal.view()` `window_state_summary` + `telemetry_health` (`96 passed`).
  - `cdb48d3` (**V6-3 · P3**): 9-step Live Demo Flow tracker, Sensor Health panel, v1/v2 maturity badge, and 4-mode clarity UI (`npm run typecheck/lint/build` = `PASS`).
  - `b6534de` (**V6-4 · P4**): Hardened `g6_experiment_eval.py` UID/correlation-group latency linkage + unrelated-alert exclusion + full CLI chain tests (`47 passed`) + `v6-g6-ready-template` staging kit.
  - **V6-5 · P5/P6**: Created thesis-grade documentation [DA005_SYSTEM_ARCHITECTURE.md](DA005_SYSTEM_ARCHITECTURE.md), [DA005_DEMO_RUNBOOK.md](DA005_DEMO_RUNBOOK.md), and [DA005_ACCEPTANCE_MATRIX.md](DA005_ACCEPTANCE_MATRIX.md).
- **Live Chrome Headless Browser E2E (Experimental v2 + Sensor Health UI)**:
  - Evidence: `reports/vmware_v6_integrated_demo_e2e_20261129.json` (`status: REAL_BENIGN_TELEMETRY_PASS`).
  - All 6 routes (`/`, `/cyber-lab`, `/red-team-lab`, `/automated-lab`, `/new-log-review`, `/vmware-session`) HTTP `200`, `0` console/page/non-aborted request errors (`aborted_navigation_requests_count=3`), mobile `390x844` overflow `false`.
  - Sensor Health UI reported `HEALTHY` (`Zeek 8.0.11`, `Reader OK`, `ignore_checksums T`). Live v2 continuous monitoring ingested `3` real Host-only benign flows (`candidates=0`, `duplicates=0`, `Causal Window v2 tracked_hosts=1 buffered_flows=3 state_bytes=339`, `telemetry_health degraded=false warnings=[]`, median inference `0.0624 ms`, median sensor-to-alert `30.696 ms`), persisted across page reload, and stopped cleanly (`status=stopped`). Ports `8000` & `3000` verified free.
- **Final V6 + contract verification**:
  - `.\.venv\Scripts\python.exe -m compileall -q app.py src scripts` -> `exit 0`.
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_causal_v2_export.py tests/test_sensor_health.py tests/test_g6_experiment_toolkit.py tests/test_causal_online_integration.py tests/test_continuous_zeek.py tests/test_zeek_v5_domain_adaptation.py tests/test_sentinel_status_contract.py tests/test_architecture_inventory.py` -> **`46 passed, 1 warning in 10.25s`**.

### Updated Master Plan v1.1 G0–G7 Status after V6

| Gate | Status | V6 Evidence & Remaining Condition |
|---|---|---|
| G0 | PARTIAL | Master Plan v1.1, Architecture, Lab Guide, Runbook & Acceptance Matrix complete; formal team/advisor sign-off pending. |
| G1 | PARTIAL | IoT-23 provenance, `8-1`, `Somfy-01`, and 3 clean VMware benign baseline sessions (`45` flows, `0` checksum errors) verified; G6 multi-session labeled attack dataset remains `PENDING_STUDENT_EVIDENCE`. |
| G2 | PARTIAL | Domain-adapted 13-feature causal v2 artifact (`05cde049...`) verified live (`0/5` benign FPs vs v1 `5/5`, `max_abs_diff=0.0`); kept `experimental` pending G6 attack recall verification. |
| G3 | PASS | Continuous incremental Zeek ingestion, `ignore_checksums`, Sensor Health Check (`sensor_health.py`, `/sensor-health`), rotation, restart, dedup verified live. |
| G4 | PASS (v1 default / v2 experimental) | Continuous Journal supports v1 fallback & v2 opt-in with SHA-256 lineage, `window_state` persistence, and atomic rollback. |
| G5 | PASS | 9-step Live Demo UI, Sensor Health panel, 4-mode clarity, triage, reload persistence, STOP & SHA-256 report verified in headless Chrome (`0` errors). |
| G6 | READY_FOR_OPERATOR_EXECUTION / PENDING_STUDENT_EVIDENCE | Independent protocol, blinded 2-annotator export, UID/correlation-group latency linkage, full CLI chain (`47 passed`), and `v6-g6-ready-template` ready; awaiting student/advisor execution of authorized lab attack + benign sessions. |
| G7 | PARTIAL | Full regression (`2282 passed, 16 skipped`), frontend build (`11/11`), live v2 Chrome E2E, CI checks, and complete Runbook/Architecture/Acceptance docs verified; final academic defense thesis & G6 demo pending. |

- **Next actions for Codex / Students**:
  1. Check GitHub Actions CI run completion on the latest V6 code commits (`b6534de`) and re-run `pytest -q tests/` if preparing final submission.
  2. Follow [DA005_DEMO_RUNBOOK.md](DA005_DEMO_RUNBOOK.md) & [DA005_LAB_EXPERIMENT_GUIDE.md](DA005_LAB_EXPERIMENT_GUIDE.md) to collect G6 authorized attack + benign sessions, perform 2-human blinded adjudication, run `g6_experiment_toolkit.py evaluate-session`, and finalize thesis defense materials.

## V7 · Increment V7-1 (P0 + P1): System Hardening Audit Fixes (`a25bf5f`)

- **Base commit**: `a25bf5f01ba76afda125b5997b23bd78c482a052` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **P0 verification**: Confirmed GitHub Actions `Mini-SIEM quality gates` run `46253495269` (`b6534de`, full V6 Python code/tests) completed with `conclusion = success`.
- **P1 audit bugs found & fixed**:
  1. **Transient Ubuntu/Zeek outage during reconnect (`src/api/vmware_monitor.py`)**: `MonitorSessions.run` previously left `capture.network_preflight` outside the reconnect handler, failing an already-running session on a transient `CaptureFailure`. Added `ever_monitored` guard so post-monitoring `CaptureFailure` enters `("running", "reconnecting")` with exponential backoff (`max 15s`) while preserving fail-closed `preflight_failed` before monitoring starts.
  2. **Silent SQLite evidence integrity suppression in `/sensor-health` (`src/blue_team_ai/sensor_health.py`, `src/api/vmware_monitor.py`)**: Catching `ValueError` together with empty storage masked tampered `Journal` rows as `healthy`. Added `evidence_integrity_ok: bool = True` and separate `ValueError` handling -> appends `journal_evidence_integrity_failed` and sets `health_status = "unhealthy"`.
  3. **Stale green Sensor Health & early-STOP green checkmarks in UI (`frontend/src/components/VMwareMonitor.tsx`)**: Cleared stale `sensor` state on API/SSH failure with explicit `sensorError` alert, and removed `session?.status === "stopped"` from `demoSteps` #2 (`Preflight`) and #4 (`Continuous Monitoring`) so early STOPs never look falsely green.
  4. **One-click launcher missing v2 opt-in switch (`scripts/launch_local_demo.ps1`)**: Added `-AllowExperimentalV2Model` forwarding `--allow-experimental-v2-model` (default off, keeping v1 fallback as default).
- **Verification**:
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_sensor_health.py tests/test_continuous_zeek.py tests/test_causal_online_integration.py` -> `PASS` (`11 passed, 1 warning in 18.29s`).
  - `launch_local_demo.ps1 ... -AllowExperimentalV2Model -ConfirmHostOnly -CheckOnly` -> `PASS` (`exit 0`).
  - `frontend/` `npm.cmd run typecheck`, `npm.cmd run lint`, `npm.cmd run build` -> `PASS` (`11/11` routes).
- **Next**: Increment V7-2 (`P2` exact verification of frozen v2 artifact `05cde049...` at threshold `0.15` vs v1 `6b301da...` across all cohorts).

## V7 · Increment V7-2 (P2): Exact Frozen Exported Artifact v2 (`0.15`) Verification (`9819288`)

- **Base commit**: `9819288c0f6f5c9ba162f03f14319658103f7ec2` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Changes**:
  - Added `scripts/verify_frozen_v2_artifact.py` and `tests/test_verify_frozen_v2_artifact.py` verifying byte-for-byte SHA-256 reproducibility (`rebuilt_sha256 == frozen_sha256`), schema/manifest/target-calibration lineage, `0.0` offline-online parity across `14` live V6 continuous SQLite flows, and exact cohort performance at the frozen `selected_threshold = 0.15` vs v1 `0.40` (`reports/zeek_v2_frozen_artifact_eval_20261129.json`):
    - **Reproducibility & Parity**: `reproducible_exact_sha256_match = True` (`05cde0495e589d77f1efc9105a76497b9d31784c54068979f445440213803731`); `offline_online_parity_max_abs_diff = 0.0`.
    - **VMware Benign Cohorts**:
      - `vmware_in_calibration_benign` (`29`): v1 `19/29` (65.52%) -> v2 **`0/29` (`0.00%`)**
      - `vmware_strictly_heldout_benign` (`16`, strictly unseen): v1 `6/16` (37.50%) -> v2 **`0/16` (`0.00%`)**
      - `vmware_live_v6_benign_sessions` (`14` real live flows): v1 `14/14` (100.00%) -> v2 **`0/14` (`0.00%`, max score `0.0115`)**
    - **Public IoT-23 Cohorts (`v2 threshold = 0.15`)**:
      - `iot23_validation` (`3,661`): `F1=0.5185`, `PR-AUC=0.5748`, `FPR=0.0011` (vs v1 `F1=0.1793`, `PR-AUC=0.0557`).
      - `exploratory_previously_inspected_test` (`4,660`): `F1=0.2316`, `P=0.1358`, `R=0.7857`, `FPR=0.0151`, `PR-AUC=0.1976`, `ROC-AUC=0.9827` (vs v1 `F1=0.0756`).
      - `unseen_benign_somfy_7_1` (`130`): `FP=1/130` (`0.77%` vs v1 `9/130`).
      - `external_8_1` (`10,403`): `TP=8222, R=1.0000, PR-AUC=0.9995, ROC-AUC=0.9979`, **however at `threshold=0.15` `FP=2067` (`FPR=0.9477`, `F1=0.8883`)** due to host-burst causal-window bleed on the heavily C&C-saturated capture (reinforcing keeping v2 `experimental` until G6).
- **Verification**: `.\.venv\Scripts\python.exe -m pytest -q tests/test_verify_frozen_v2_artifact.py tests/test_causal_v2_export.py` -> `PASS` (`2 passed in 1.44s` + export tests).
- **Next**: Increment V7-3 (`P3 + P4` sync `DA005_SYSTEM_ARCHITECTURE.md`, `DA005_DEMO_RUNBOOK.md`, `DA005_ACCEPTANCE_MATRIX.md`, add laptop/VMware student G6 checklist, run final V7 + contract tests, and write complete Codex handoff).

---

## V7 · Increment V7-3 (P3 + P4): Final Hardening Sync, G6 Readiness & Complete Codex Handoff (`98da10e`)

- **Base commit**: `98da10ede26e2d0a23b15acf48b27a89904aa671` on branch `codex/da005-integrated-20261129` (Master Plan `v1.1`).
- **Completed V7 Increments**:
  - `9819288` (`V7-1`, P0+P1): Fixed mid-session `CaptureFailure` recovery (`ever_monitored` keeps session `("running", "reconnecting")` for transient SSH/Zeek drops while pre-monitoring failures remain `preflight_failed`), fail-closed `journal_evidence_integrity_failed` on `/sensor-health` when SQLite integrity raises `ValueError`, cleared stale `sensor` state and early-`STOP` green steps in `frontend/src/components/VMwareMonitor.tsx`, and added `-AllowExperimentalV2Model` switch in `scripts/launch_local_demo.ps1`.
  - `98da10e` (`V7-2`, P2): Added `scripts/verify_frozen_v2_artifact.py` and `reports/zeek_v2_frozen_artifact_eval_20261129.json` proving byte-for-byte SHA-256 reproducibility (`rebuilt_sha256 == frozen_sha256`), `0.0` offline-online parity over `14` live V6 flows, `0/16` held-out VMware benign FP, and `0/14` live V6 benign FP (`0.00%` vs v1 `14/14`), while transparently reporting `external_8_1` (`FP=2067/2181`, `FPR=0.9477` at threshold `0.15` due to host-burst causal-window bleed, `PR-AUC=0.9995`) so v2 stays `experimental` until G6 lab evidence.
  - `V7-3` (this commit, P3+P4): Synced [DA005_ACCEPTANCE_MATRIX.md](DA005_ACCEPTANCE_MATRIX.md) (§2.3), [DA005_SYSTEM_ARCHITECTURE.md](DA005_SYSTEM_ARCHITECTURE.md) (§4), and [DA005_DEMO_RUNBOOK.md](DA005_DEMO_RUNBOOK.md) (§2 `-AllowExperimentalV2Model`, §4 exact G6 CLI pipeline flags, §4.1 Student Laptop & VMware G6 Checklist); updated private external G6 kit checklist outside Git.
- **Current Master Plan v1.1 Gate Snapshot (`G0–G7`)**:
  - `G0`: `PARTIAL` (Architecture, Master Plan v1.1, Lab Guide synced; awaits formal student/advisor sign-off).
  - `G1`: `PARTIAL` (Provenance-locked IoT-23 + 3 benign VMware captures verified; awaits 2-human labeled multi-session G6 attack+benign dataset).
  - `G2`: `PARTIAL` (Frozen v2 artifact verified `0/16` held-out VMware FP and `0/14` live V6 benign FP; awaits G6 `Attack Recall` + `external_8_1` `0.15` burst trade-off resolution before default promotion).
  - `G3`: `PASS` (Incremental live ingestion, least-privilege Zeek helper, rotation/restart/dedup, `sensor_health`, transient reconnect recovery).
  - `G4`: `PASS` *(v1 fallback default / v2 experimental opt-in)* (`max_abs_diff = 0.0`, fail-closed SQLite SHA-256 chain).
  - `G5`: `PASS` (`/vmware-session` 9-step SOC UI, health gate, triage, stop & JSON evidence export).
  - `G6`: `READY_FOR_OPERATOR_EXECUTION` / `PENDING_STUDENT_EVIDENCE` (Toolkit & runbook verified end-to-end; awaits student authorized lab execution + 2-annotator blind labeling).
  - `G7`: `PARTIAL` (Docs, tests, Next.js build synced; awaits G6 report & final thesis submission).
- **Frozen Model & Corpus Metadata (Outside Git)**:
  - **v1 Default Fallback**: `zeek-iot23-research-model.json` (`sha256=6b301da05c7c25a5b56df31018731b860788da8a184f7980afc4890849996fd3`, `feature_schema_version=1`, 9 features, threshold `0.40`).
  - **v2 Experimental Opt-in**: `zeek-causal-v2-domain-adapted.json` (`sha256=05cde0495e589d77f1efc9105a76497b9d31784c54068979f445440213803731`, `feature_schema_version=2`, 13 causal features, `selected_threshold=0.15`, `test_scored=False`, `reproducible_exact_sha256_match=True`).
  - **Public IoT-23 Corpus Manifest**: `manifest.json` (`sha256=940d97442723c0d9da1a3eb937ebf405d93bae0ebd9ff080922265637d07c087`).
- **Reference Launch Commands**:
  - Pre-flight check (`PASS` gate): `powershell -ExecutionPolicy Bypass -File scripts/launch_local_demo.ps1 -ProfilePath <PRIVATE_PROFILE_JSON> -ProfileSha256 <PROFILE_SHA256> -SessionsDir <PRIVATE_SESSIONS_DIR> -ManifestPath <PRIVATE_MANIFEST_JSON> -ManifestSha256 <MANIFEST_SHA256> -PublicCorpusManifest -ConfirmHostOnly -CheckOnly`
  - Experimental v2 one-click launch: add `-ProfilePath <PRIVATE_PROFILE_V2_JSON> -ProfileSha256 <V2_PROFILE_SHA256> -AllowExperimentalV2Model`.
- **Verification & CI Status**:
  - `.\.venv\Scripts\python.exe -m compileall -q app.py src scripts` -> `PASS`.
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_sensor_health.py tests/test_continuous_zeek.py tests/test_verify_frozen_v2_artifact.py tests/test_g6_experiment_toolkit.py tests/test_causal_online_integration.py tests/test_sentinel_status_contract.py tests/test_architecture_inventory.py` -> `PASS` (`45 passed, 1 warning in 19.38s`).
  - Prior V7-1 checks (`9819288`): `frontend/` `npm.cmd run typecheck` + `lint` + `build` (`11/11` routes) -> `PASS`; `launch_local_demo.ps1 ... -AllowExperimentalV2Model -ConfirmHostOnly -CheckOnly` -> `PASS`.
  - Prior full Windows regression (`a25bf5f`): `2282 passed, 16 skipped` (`PASS`).
  - GitHub Actions CI: Run `46253495269` (`b6534de`, verified in P0) = `PASS`; runs on V7 commits (`9819288`, `98da10e`, `V7-3`) = `UNVERIFIED_LOCALLY` (no `gh` CLI; private repo unauthenticated REST API returned `404`).
- **Remaining Manual Student / Next Codex Actions**:
  1. **Operator / Students (G6 execution)**: Run isolated `VMnet2` attack + benign control sessions per `docs/DA005_DEMO_RUNBOOK.md` §4.1, execute `export-blinded`, perform independent 2-human labeling, and complete `review -> prepare --acknowledge-private-uids -> finalize --confirm-manual-evidence-review -> verify_zeek_final_labels -> evaluate-session`.
  2. **Next Codex Priority**: Inspect G6 `evaluate-session` metrics on both v1 and v2; investigate burst-threshold tuning (`0.15` vs `0.25` / host-window smoothing) so `external_8_1` FP bleed is controlled while maintaining VMware benign `0%` FP and strong G6 `Attack Recall` before considering default promotion.
  3. **Closure (G0 / G7)**: Verify latest GitHub Actions CI run for V7, complete advisor/student G0 sign-off, and compile final thesis/defense report.

## V8.1 · G2 comparison lock and P0 takeover

Master Plan v1.1, base and remote `f8751f29ec98db3ea022f4ca32d0da14d4904657`. Reviewed V7 checkpoints 9819288, 98da10e and f8751f2. Actions API verified backend run 46256740536 and frontend run 46256670287 completed successfully. Backend run 46256670265 was cancelled and the docs-only tip had no run. Windows frontend typecheck, lint and build (11/11) PASS. Full Windows pytest started on the unchanged V7 source.

Pinned the complete official 34-1 connection log outside Git by byte length and SHA-256 before parsing records or labels. The existing manifest, earlier research reports and private capture inventory contain no prior 34-1 evaluation. The frozen offline protocol is [zeek_v8_comparison_protocol.json](../reports/zeek_v8_comparison_protocol.json). The 8-1 capture is exploratory. Next run the paired comparison once, publish the outcome, and validate the G6 evidence chain. G6 remains PENDING_STUDENT_EVIDENCE.

## V8.2 · G2 paired transfer result and V7 regression

Master Plan v1.1, base `20440d788e6c2d7f517158edc664b03d4f2cb49d`. Full V7 Windows regression `python -m pytest -q -rs tests`: PASS, 2287 passed, 16 skipped, 3 warnings in 302.97 s (13 symlink, one shell, two opt-in tests). Capture 34-1 uses the official field alias `det_label`; the parser accepts both exact schemas. This normalization preceded the first completed 34-1 scoring run.

Run `python scripts/evaluate_zeek_v8_comparison.py --corpus CORPUS --v2-model V2 --exploratory RAW8 --heldout RAW34 --output NEW_JSON`. Five parser/frozen-artifact regression tests passed. [Aggregate results](../reports/zeek_v8_paired_capture_eval.json) include source pins, flow-overlap checks, six paired methods, changes in FP/TP, ranking and uncertainty. G2 PARTIAL. Resetting history removes all 2067 v2 false positives on exploratory 8-1. The registered corroboration policy failed on 34-1: 809 fewer FP but 5160 additional FN. One originator address also occurs in earlier captures. No replacement test or model promotion. Next validate G6 evidence binding and technical readiness.

## V8.3 · G6 evidence and VMware readiness

Master Plan v1.1, base `e7d834a`. The old CheckOnly tested port availability and path existence. The revised launcher validated both actual pinned models, the training manifest, VMnet2 isolation and the live sensor. Rejected a stale v1 profile with an inconsistent STOP directory and used the valid previously pinned continuous profile. Both live VMs had a single enabled VMnet2 NIC, host forwarding disabled. Config and staging paths are in the private operator kit.

PASS: one fresh Chrome session per model using `node scripts/continuous-sensor-smoke.mjs MODEL_SHA` in frontend after preflight and launch. Real sensor-health SSH traffic, START, automatic scoring, reload, STOP and verified download. Each journal held one flow, no duplicates, page errors or parity difference. Both fresh exports contained only null annotation templates. [Readiness evidence](../reports/vmware_v8_readiness.json). These are technical checks. No operator experiment or human annotation was performed.

The G6 evaluator now reads SQLite in read-only mode, binds labels to the canonical source digest, preserves reviewed exports on retry, rejects changed sealed evidence and suppresses ambiguous or unsynchronized detection latency. The optional paired assessment verifies the two-reviewer chain and original model scores before publishing offline comparisons. `seal-session` binds the predeclared purpose and independent timestamps to a stopped session. The student commands are in the [operator worksheet](DA005_G6_OPERATOR_WORKSHEET.md). PASS: 47 G6/adjudication tests, 12 G6/sensor/continuous tests, including a synthetic sealed evaluation. Second full Windows run in progress. The 34-1 comparison reproduced byte for byte (LF SHA-256 bb9cf8ec715b857cb1f2b536b9e8dbd6e63a1cc47383ae0c6d4f7f2b5b17f73d). G6 PENDING_STUDENT_EVIDENCE. Next reconcile CI and gate status in the academic report.

## V8.4 · G7 technical verification and defense dossier

Master Plan v1.1. Code base `7c9e9fa`. Full Windows `python -m compileall -q app.py src scripts` and `python -m pytest -q -rs tests` PASS (2287 passed, 16 skipped, 3 warnings in 297.47 s). The second Windows run included the V8 evaluator; the targeted 47-test G6 chain also passed after the last clock and explicit-link checks. Source checkpoint [Mini-SIEM quality gates](https://github.com/tbao4151/DA_CNTT/actions/runs/46259553909) and [Next.js SOC frontend gates](https://github.com/tbao4151/DA_CNTT/actions/runs/46259553889) both completed successfully. Prior G2-only [CI](https://github.com/tbao4151/DA_CNTT/actions/runs/46259012434) also passed. The final handoff/documentation increment changes no executable source.

Re-executed the complete V7 frozen verification from the pinned manifest, three VMware logs and four read-only SQLite backups. Entire parsed JSON report equaled the V7 report, rebuilt v2 SHA matched and max score difference was 0.0. Replayed the actual V8 sealed review and `evaluate-session --review-sha256 ... --compare-models ...` CLI on two **synthetic** journal fixtures with the real v1/v2 pins. Both review chains and all four confusion counts matched the corresponding live-scorer fixture. These fixture labels have no G6 evidentiary value.

Updated [academic report](DA005_RESEARCH_REPORT_V8.md), [acceptance matrix](DA005_ACCEPTANCE_MATRIX.md), architecture, lab guide and demo instructions. G0/G1/G2/G7 PARTIAL; G3/G4/G5 PASS; G6 technical path verified, independent lab evaluation PENDING_STUDENT_EVIDENCE. No independent event count, attack recall or event-to-alert latency is available for an acceptance session. Keep v1 default. On the lab laptop the private workspace contains `v8-operator/launch-config.json` with verified launch references. Next: students and supervisor follow the worksheet for separate control and authorized security sessions, lock two blind annotations and the adjudication, then run the paired assessment. Any future model selection based on 34-1 requires another unopened test capture.

## V8.5 · Windows regression, controlled restart and benign VMware verification

Master Plan v1.1, base `65be0007ed3bd50b2963db87c3496d050b2a47bc`. G6 technical readiness was checked against the stopped journal, browser download, pinned model and synthetic review chain. The per-model verification summaries are retained on the lab host.

The original continuous session was already stopped and there was no current snapshot session. Both DA005 listener process trees were identified before shutdown. Both ports were released and the prior journal SHA-256 remained identical across shutdown.

| Windows check | Result |
|---|---|
| `python -m compileall -q app.py src scripts` | PASS, exit 0 |
| `python -m pytest -q -rs tests` | PASS, exit 0. 2,287 passed, 0 failed, 16 skipped, 3 warnings in 316.17 s. Skips comprised 13 Windows symlink cases, one unavailable Bash case and two opt-in UNSW cases. |
| Targeted pytest for G6, annotation, adjudication, final verification, journal, sensor and models | PASS, exit 0. 100 passed, 2 skipped, 1 warning. These tests are also in the full suite. |
| Frontend `npm.cmd run typecheck`, `lint`, `build` | PASS, each exit 0. No ESLint warnings or errors. Production build generated 11/11 pages. |
| Two existing synthetic fixtures, sealed protocol, blinded export, locked review verification and `evaluate-session --review-sha256 ... --compare-models ...` | PASS, exit 0. Both complete parsed paired reports matched their prior fixture reports. |

Windows execution policy `Restricted` blocked the PowerShell wrapper before VMware preflight. The documented Python launcher `scripts/start_vmware_demo.py --check-only` ran with the pinned profile and manifest, plus checks of the frontend build and free loopback ports. Two running VM configurations each had one enabled NIC on VMnet2. Host route and forwarding, sensor guest routes and forwarding, Zeek 8.0.11, least-privilege reader and clock checks passed. CheckOnly returned 0 separately for v1, v2 and the final v1 restore. Services ran via the Python launcher and the production npm start command. OS security policy was preserved.

`node scripts/continuous-sensor-smoke.mjs MODEL_SHA` passed in Chrome on separate, sequential, fresh monitoring stores. The fixed read-only sensor probe supplied benign traffic. All seven application page routes returned HTTP 200 per model. Reload, STOP and browser download succeeded. Every exported record matched the verified journal, SQLite integrity was OK and pinned offline replay reproduced all live scores.

| Live model | Threshold | Scored flows | Candidates | Duplicates | Page errors | Median inference ms | Clock skew s | Max absolute replay difference |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| v1 default, schema 1, 9 features | 0.40 | 2 | 0 | 0 | 0 | 0.1028 | 0.343 | 0.0 |
| v2 opt-in, schema 2, 13 features | 0.15 | 1 | 0 | 0 | 0 | 0.1048 | 0.103 | 0.0 |

Both technical sessions were confirmed stopped in their own session databases. Default v1 was restored on the original session store. The VMware page and health API returned HTTP 200, sensor health was healthy and monitoring was idle. G0/G1/G2/G7 PARTIAL, G3/G4/G5 PASS, G6 PENDING_STUDENT_EVIDENCE. Next, the students and supervisor must approve scope and quantitative criteria, collect separate acceptance sessions with independent UTC event records, and lock two blind annotations and adjudication. Attack recall and independent event-to-alert latency remain unmeasured.

## G2 error analysis and G6 benign event linkage

Master Plan v1.1, base `6f3d555`. G2 PARTIAL. On the pinned public 34-1 capture, both frozen models scored the original flow sequence before joining publisher subtypes. The four confusion counts per model reproduce the V8 report. DDoS accounts for 14,320 of the 16,000 v2 false negatives. This is post-hoc descriptive analysis. [Counts and source pin](../reports/zeek_v8_34_1_error_by_label.json) · [Research report](DA005_RESEARCH_REPORT_V8.md).

G6 technical calibration PASS. The existing v1 service passed the Python launcher’s `--check-only`. The G6 toolkit ran `init-session`, then the monitor captured four unique flows in a fresh benign calibration. A separate Windows client recorded two real clock reads over pinned SSH. Both matched exactly one blinded flow by five-tuple and time. STOP, SQLite integrity, report-to-journal equality, `export-blinded`, `seal-session` and source pins were verified. Separate A/B packets contain only the blind log, that reviewer’s blank form and the external observations. The independent human evaluation is NOT_RUN. G6 PENDING_STUDENT_EVIDENCE. Next, obtain the approved acceptance scope and frozen design, then collect the designated sessions. No full regression was repeated.

## V9 · Interrupted session recovery, monitor control hardening & Master Plan v1.2 (`6f3d555`)

- **Master Plan version**: `v1.2` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)), base and remote `6f3d555418d9dea807620e253dfe76e780d80646` on branch `codex/da005-integrated-20261129`.
- **Preserved interrupted WIP & V9 changes**:
  - Preserved uncommitted V8.6 analysis (`docs/DA005_RESEARCH_REPORT_V8.md`, `reports/zeek_v8_34_1_error_by_label.json`, `## G2 error analysis and G6 benign event linkage` above).
  - Upgraded Master Plan to `v1.2` clarifying Red/Blue/SOC separation, 4 operational modes (`Dataset / Offline`, `Synthetic Replay`, `Snapshot`, `Live Continuous`), checkpoint provenance, and submission milestones through `04/12/2026`.
  - Preserved V9 fixes in `frontend/src/components/VMwareMonitor.tsx` (decoupled `session` state from `report` fetch so `Dừng giám sát` remains enabled on `/report` failure; tightened `demoSteps` #3 `healthy`, #7 `candidates > 0`, #9 `stopped && !!report`; fixed exact 50-record export boundary pagination and added `page_summary_range`), plus Playwright Chrome regression `frontend/scripts/monitor-controls-smoke.mjs`.
  - Synced [DA005_ACCEPTANCE_MATRIX.md](DA005_ACCEPTANCE_MATRIX.md) (`v1.2`, G2 `34-1` subtype breakdown, G5 V9 control hardening).
- **Independent V9 live benign session reconciliation (private local operator storage outside Git)**:
  - Session `e9e98df3286046a5aedf2d8ffcc05ac2` confirmed `stopped` (`started_at: 2026-11-29T16:02:50.526974+00:00`, `finished_at: 2026-11-29T16:03:00.411154+00:00`, `start -> monitoring (Zeek 8.0.11) -> stop_requested -> stopped`), matching `sessions.sqlite3`.
  - Read-only `Journal.view()` SHA-256 integrity verification = `PASS`. Browser export JSON (`sha256=dce29962d6b9f605f7197d5e173e59c2fa004c51eadc4a88239bf7ca3fe5a51b`) matched SQLite journal (`sha256=a69d170867615e9426971ada878ef8b4c8c336a0805cd4b84ed0b144896c4b22`) identically across counts (`scored=2`, `candidates=1`, `duplicates=0`, `reviewed_total=0`, `generation_changes_possible_loss=0`), pinned model metadata (`v1` `6b301da05c7c25a5b56df31018731b860788da8a184f7980afc4890849996fd3`, `threshold=0.40`, `input_manifest_sha256=940d97442723c0d9da1a3eb937ebf405d93bae0ebd9ff080922265637d07c087`), `latency_summary` (`sample_count=2`, `median_inference_ms=0.0566`, `max_inference_ms=0.0571`, `median_observed_to_issued_ms=30.36`, `excludes_independent_attack_event_clock=True`), and `records`.
  - Offline replay parity against pinned artifacts on raw journal Zeek lines: Flow 1 `live_v1 = 0.491520153943` (`candidate=True`) vs `replay_v1 = 0.491520153943` (`diff = 0.0`), Flow 2 `live_v1 = 0.220308239066` (`candidate=False`) vs `replay_v1 = 0.220308239066` (`diff = 0.0`); `MAX_ABS_DIFF_V1 = 0.0`. Offline causal `v2` (`05cde049...`, threshold `0.15`) scored `[0.011234654375, 0.006801122773]` (`0/2` candidates).
  - **Scientific limitation**: The single candidate in this benign technical session is an unadjudicated domain-shift candidate only — NOT a true positive or proof of live attack detection.
- **Verification**:
  - Directly re-executed after takeover:
    - `node scripts/monitor-controls-smoke.mjs` (in `frontend/` against `http://127.0.0.1:3000/vmware-session`) -> `PASS: STOP despite report failure, degraded/zero-candidate indicators, full-page export` (`exit 0`).
    - `.\.venv\Scripts\python.exe -m pytest -q tests/test_sentinel_status_contract.py tests/test_architecture_inventory.py tests/test_sensor_health.py tests/test_continuous_zeek.py` -> `PASS` (`41 passed, 1 warning in 17.38s`).
  - Prior-agent V9 logs preserved in local operator directory (not re-run unless edited in V9-2): `typecheck`, `lint`, `next build` (`11/11` routes) `PASS`, and `80 passed, 1 warning in 28.27s` targeted pytest.
- **Gate status**: `G0`/`G1`/`G2`/`G7` `PARTIAL`; `G3`/`G4`/`G5` `PASS`; `G6` `PENDING_STUDENT_EVIDENCE` (keep `v1` default, `v2` experimental opt-in).
- **Next**: Increment V9-2 (`VMwareMonitor.tsx` session-wide latency aggregation across multi-page exports + `correlation_group` chip filter, extended browser smoke regression, frontend typecheck/lint/build + live verification).

## V9-2 · Multi-page export latency aggregation & correlation-group SOC filter (`809839c`)

- **Base commit**: `809839c5951d91c985e897a12257335b7e515e33` on branch `codex/da005-integrated-20261129` (Master Plan `v1.2`).
- **Changes**:
  - `frontend/src/components/VMwareMonitor.tsx`:
    - Added `computeMedian` + `summarizeExportLatency(records)` and wired `latency_summary: summarizeExportLatency(records)` into `download()`, ensuring exported reports spanning multiple `50`-record pages aggregate `sample_count`, `median_inference_ms`, `max_inference_ms`, and `median_observed_to_issued_ms` across all exported session records rather than only the final fetched page (`excludes_independent_attack_event_clock: true` preserved).
    - Added derived `correlation_group` candidate chip bar (`Cụm tương quan`) with 8-hex group prefix, candidate count, max score, active toggle (`aria-pressed`), and `Tất cả cụm` reset so SOC operators can isolate correlated candidate bursts without altering scores or manual verdicts.
  - `frontend/scripts/monitor-controls-smoke.mjs`:
    - Preserved all V9-1 assertions and added a `55`-record multi-page export + `correlation_group` chip filter Playwright browser test (`MONITOR_URL` configurable, default `http://127.0.0.1:3000/vmware-session`).
- **Verification**:
  - `npm.cmd run typecheck` (`tsc --noEmit`) -> `PASS` (`exit 0`).
  - `npm.cmd run lint` (`next lint`) -> `PASS` (`No ESLint warnings or errors`).
  - `npm.cmd run build` (`next build`) -> `PASS` (`11/11` routes compiled).
  - `node scripts/monitor-controls-smoke.mjs` against freshly built `next start` on `http://127.0.0.1:3000/vmware-session` -> `PASS`:
    - `PASS: STOP despite report failure, degraded/zero-candidate indicators, full-page export`
    - `PASS: multi-page session latency aggregation & correlation-group chip filter`
  - Confirmed private V9 SQLite journal SHA-256 unchanged (`a69d170867615e9426971ada878ef8b4c8c336a0805cd4b84ed0b144896c4b22`).
- **Remaining tasks before 04/12/2026**:
  1. Obtain formal team & advisor sign-off on Master Plan `v1.2` scope and acceptance thresholds (`G0`).
  2. Execute isolated Host-only G6 benign + authorized security sessions with external operator UTC timestamps, run `export-blinded`, complete 2-human blind annotation & adjudication, and execute `evaluate-session --compare-models` (`G1`/`G2`/`G6`).
  3. Finalize draft slides, poster, filtered evidence figures, and defense thesis report (`G7`).

## V9-3 · Phạm vi chứng cứ SOC và bản demo gửi góp ý · 30/11/2026

- Master Plan v1.2, base local = remote `92450f9ea57d838d232ff5634e3e95d5ad7a55b7` trên `codex/da005-integrated-20261129`. G0 chờ ký duyệt. Hạng mục độc lập G5/G7 yêu cầu JSON đủ mọi flow của phiên, chỉ rõ mẫu thống kê và đối chiếu được với journal. WIP ngoài tracking của người dùng được giữ riêng.
- Trong JSON, `summary_scope` gắn latency với toàn bộ bản ghi và telemetry với trang cuối `(after_id, through_id]`. Giữ nguyên cấu trúc trường của V9-2. Kiểm tra số triage khi xuất, tránh giới hạn tham số JS khi lấy max trên phiên dài. Giao diện ghi rõ phạm vi trang 50 dòng; replay/API ghi rõ giới hạn suy luận của replay.
- **PASS · fixture / phần mềm.** Trong `frontend/`: `npm.cmd run typecheck`, `npm.cmd run lint`, `npm.cmd run build` (11/11), `node scripts/monitor-controls-smoke.mjs`. Chrome fixture kiểm tra STOP khi report lỗi, đúng biên 50, xuất 55 dòng dù đang lọc, telemetry 5 dòng cuối, cụm ngoài trang và triage xen giữa hai trang. Chrome qua API thật chạy 1 vòng replay và tải JSON: 5 flow tổng hợp, 6 sự kiện, 0 cảnh báo AI được xác minh.
- **PASS · backend có trọng tâm.** Chạy `.venv/Scripts/python -m pytest -q` với `tests/test_red_blue_offline_handoff.py`, `tests/test_red_team_synthetic_benchmark.py`, `tests/test_continuous_zeek.py`, `tests/test_soc_integration.py` và `tests/test_zeek_research_queue_soc_e2e.py::test_pinned_queue_to_unclassified_soc_case_to_read_only_verification` (31 passed), rồi `tests/test_live_sessions.py` (4 passed). Cảnh báo deprecation TestClient/httpx. Full regression V9-3 trên Windows: `NOT_RUN`.
- **PASS · offline.** Dùng `load_protocol`, `load_models`, `convert_iot23_labeled_conn_log` và hai scorer hiện có. Kiểm hash capture 34-1; đưa 23.145 flow sạch vào từng mô hình theo thứ tự gốc, nối nhãn tác giả bằng UID sau suy luận. Tất cả TP/FP/TN/FN của bốn nhóm khớp [bảng phân tích](../reports/zeek_v8_34_1_error_by_label.json). Giữ v1 ở 0,40 và v2 opt-in ở 0,15.
- **PASS · VMware kỹ thuật.** Hai VM đang chạy trên VMnet2. `launch_local_demo.ps1 -CheckOnly` với profile v1 và manifest ghim đạt; chính launcher chạy FastAPI/Next.js loopback. Session store riêng mới `v93-demo` ngoài Git. `node scripts/continuous-sensor-smoke.mjs MODEL_SHA_V1` dùng đầu dò sức khỏe SSH, START, reload, STOP và download. Sau khi khởi động lại dịch vụ đã sửa, đọc lại phiên đã dừng và đối chiếu JSON với từng dòng SQLite ở `mode=ro`, kiểm `integrity_check`, SHA và điểm replay. [Tổng hợp và hash](../reports/vmware_v93_verification.json). 2 flow, 2 ứng viên, 0 triage; trung vị suy luận 0,1051 ms và reader tới kết quả 24,658 ms.
- **Bàn giao.** [Hai ảnh Chrome đã cắt vùng tổng hợp và diễn giải học thuật](DA005_RESEARCH_REPORT_V8.md), [kiến trúc](DA005_SYSTEM_ARCHITECTURE.md), [ma trận](DA005_ACCEPTANCE_MATRIX.md) và [demo](DA005_DEMO_RUNBOOK.md). G3/G4/G5 `PASS`; G0/G1/G2/G7 `PARTIAL`; G6 `PENDING_STUDENT_EVIDENCE`. Cần nhóm và GVHD khóa phạm vi, thực hiện các phiên acceptance có mốc UTC độc lập, hai phiếu mù và hòa giải. Attack recall và event-to-alert latency live: `NOT_RUN`. Tra CI theo SHA của milestone trên GitHub Actions.

## V10 · Đóng gói sản phẩm và hồ sơ góp ý · 30/11/2026

Master Plan v1.2. Base local = remote `394a28375d6d70f92732fe32ce286a6723e1340c`, nhánh `codex/da005-integrated-20261129`. API, frontend, toolkit và ngưỡng đóng băng tại SHA này. Ba CI của SHA sản phẩm đều thành công. G0 chờ nhóm/GVHD xác nhận. Hạng mục G7 lần này là cài được demo, mở được hồ sơ học thuật và truy nguyên hiện vật theo SHA.

- **G6 · PENDING_STUDENT_EVIDENCE.** Nhóm xác nhận chưa có hồ sơ mới. Kiểm kê kho riêng phân biệt template/fixture với hai phiên `calibration/benign_control`. Với từng phiên, tính lại hash của protocol và events, chạy `read_journal_evidence` (SQLite read-only) và `journal_binding`, đối chiếu binding trong seal và nội dung conn.log mù. PASS trên 5 flow/1 sự kiện và 4 flow/2 sự kiện. Số nhãn đã điền trong cả hai cặp phiếu A/B đều bằng 0. Hậu kiểm này xác nhận tính nhất quán nội bộ. Acceptance, recall và event-to-alert latency độc lập: NOT_RUN. [Worksheet](DA005_G6_OPERATOR_WORKSHEET.md) đã chỉ rõ cách chọn đúng SessionsDir của dịch vụ đang chạy.
- **G7 · Diễn tập PASS.** `GET /api/v1/health`, `/vmware-monitor/current`, report và sensor-health xác nhận hai cổng loopback, phiên STOP, Zeek 8.0.11 healthy, reader OK, v1 0,40. Hai model, profile và manifest khớp pin. Chrome tải lại JSON từ phiên STOP, SHA-256 bằng digest V9-3. Chrome chạy một vòng `/automated-lab` với yêu cầu ngoài loopback và tới VMware bị chặn trong trang dự phòng. Báo cáo tải từ UI ghi 5 flow fixture, 6 sự kiện, 0 flow thật và 0 cảnh báo AI xác minh. Không mở phiên VMware mới.
- **G7 · Cài đặt PASS theo readme.txt.** Dùng source xuất từ Git vào thư mục mới. Python 3.12.9: tạo venv, cài requirements-app.txt, pip check. Lần đầu resolver chọn NumPy 2.5.5; Windows Application Control chặn DLL khi import. Dùng NumPy 2.5.4 như máy demo, pip check và import thành công; Uvicorn thực trả health OK và hoàn tất replay 1 vòng trong môi trường riêng, không có profile VMware. Frontend: `npm.cmd ci`, `npm.cmd run build` đạt 11/11, Node 24.15.0 trên Windows (CI dùng Node 20). Không chạy lại full regression ở V10.
- **Hồ sơ học thuật.** Đọc bảng Word và các blob Git tại SHA sản phẩm. Đối chiếu số đếm/chỉ số UNSW hai ngưỡng, validation/exploratory IoT-23, ba cohort benign VMware, 8-1, sáu phương án của 34-1, nhóm nhãn, số liệu V9-3 và nguyên byte hai ảnh Chrome. Số liệu đã kiểm tra khớp theo độ làm tròn của Word. Các phần lịch sử v1.1/V8 giữ tham chiếu thời điểm đo; Phụ lục C dùng Master Plan v1.2/V9-3. Word SHA-256 `2e69da134e79cacc5bedde4f73922f92b4e7cbfa25e835c1a1d1cb5b1db859c2`. Tóm tắt PDF độc lập 2 trang đã kiểm tra số trang, hai ảnh và số liệu, SHA-256 `6d8a803bd0d33455f1fff1ebc9802e8a1003165ddfad06d8f8e0238048947aed`. Hai tệp bàn giao riêng cùng source qua ZIP local.
- **Danh mục nộp.** [readme.txt](../readme.txt) hướng dẫn cài mới, khởi động, demo và kiểm SHA-256. Gói dùng blob của commit, bỏ ba tệp corpus thô được liệt kê trong readme, kèm VERSION.txt và manifest SHA-256. Cấu hình lab, dữ liệu thô riêng, WIP và kết quả build không đưa vào gói. Bước tiếp theo là lấy góp ý cho báo cáo trước tối 01/12 và hoàn thiện các điều kiện còn mở trước hạn 04/12. G3/G4/G5 PASS; G0/G1/G2/G7 PARTIAL.

## V11-0 · Master Plan v1.3 — định hướng nghiên cứu mở rộng · 30/11/2026

- Baseline bàn giao V10: `a624b9d7c76186fe20fdde7d99fc9d8c6d2b7bcc`; mã sản phẩm V9-3 `394a28375d6d70f92732fe32ce286a6723e1340c` có ba CI PASS. Giữ gói V10 và các frozen artifact; v1 mặc định 0,40, v2 opt-in 0,15. Không ghi đè baseline.
- Theo yêu cầu nhóm, [Master Plan v1.3](DA005_MASTER_PLAN.md) bổ sung mục tiêu hơn 100.000 flow TRAIN Zeek sạch duy nhất, taxonomy đa lớp, benchmark theo capture, tích hợp model opt-in và cảnh báo có nhóm hành vi dự đoán. Dataset UNSW-NB15 vẫn tách biệt. Kế hoạch mở rộng chưa được GVHD xác nhận.
- Red Team giữ policy chọn kịch bản, nghiên cứu điều phối mô phỏng vô hại trên dịch vụ giả lập chuyên dụng và lưu lượng nền xen kẽ; không có cơ chế thực thi tấn công, lệnh tùy ý hay tự mở rộng scope. Thực nghiệm an ninh thực tế do người có thẩm quyền trực tiếp kiểm soát. Nhãn/sự kiện Red Team tách khỏi inference. Mô phỏng, replay và live security evidence được báo riêng.
- Next: V11-1 kiểm kê nguồn log công khai có nhãn, kiểm tra license/schema/hashes, split theo capture/host/session, dedup và đếm TRAIN thật; báo support từng lớp. Sau đó V11-2 benchmark trên VALIDATION và TEST chưa quan sát; giữ V10 nếu không đạt hoặc thiếu tài nguyên. Cập nhật tài liệu/commit theo milestone, không mở rộng ngoài định hướng.
- Lượt V11-0 chỉ thay đổi tài liệu. Chưa tải dataset mới, chưa train model, chưa triển khai mô phỏng, chưa chạy test/CI mới. G0/G1/G2/G7 PARTIAL; G3/G4/G5 PASS của V10; G6 PENDING_STUDENT_EVIDENCE. Mở rộng V11 chưa nghiệm thu.

## V11-1 · Corpus và khóa thiết kế V11-2

Master Plan v1.3, base `14eb5b11517eb8eb711e9d76f0ac7c0d3f88b725`. Fast-forward từ V10, WIP ngoài tracking và worktree chẩn đoán được bảo toàn. G0 chờ ký. G1 mục tiêu V11-1 PASS. Đã lấy 36.400.827 byte log CTU từ 12 capture. 261.804 flow hoàn chỉnh trước/sau làm sạch, TRAIN 189.036, VALIDATION 37.041, TEST 35.727. Phân hoạch theo capture, phiên và địa chỉ thiết bị nguồn. 0 UID / khóa UTC + 5-tuple trùng giữa split. Có địa chỉ originator phụ dùng lại. [Báo cáo và giới hạn](DA005_V11_RESEARCH.md) · [Manifest](../reports/v11_iot23_manifest.json)

Lệnh `python scripts/prepare_iot23_v11.py --output <private_lab>/v11-iot23`, chạy lại với `--verify reports/v11_iot23_manifest.json`. SHA-256 manifest LF `2d2a1fc18999757dd378fb7fad932a4979d609762489fdf906421c2eea898e6d`. Thư mục corpus là digest này dưới output. `python -m pytest -q tests/test_iot23_v11.py tests/test_iot23_zeek_preparation.py` đạt 7/7. Chỉ aggregate và code được đưa lên Git. G2 tiếp theo là fit, chọn trên VALIDATION, ghim artifact và đánh giá TEST theo protocol. G6 PENDING_STUDENT_EVIDENCE.

## V11-2 · Khóa lựa chọn trước TEST

Base V11-1 `a657b308b67456c08c847deaa1659cfb12301810` đã push và xác minh remote. CI Mini-SIEM quality gates của V11-1 PASS. Master Plan v1.3, G2 PARTIAL. Chạy `python scripts/benchmark_iot23_v11.py select --corpus <corpus-digest-dir> --artifacts <private-selection-dir>` với Python 3.12.9, sklearn 1.9.1, NumPy 2.5.4, pandas 2.3.3, scipy 1.18.1 và skops 0.16.0. Đã fit 18 estimator trên TRAIN và xét 18 tổ hợp kiến trúc, schema và họ thuật toán trên VALIDATION. Bản ghi lựa chọn `4fb48997e498b8e04a7d5abef7df65e53f1d81290c52dad9e97d432c12f3a215`. Artifact riêng trong `selection-01` cạnh thư mục corpus. [Lock, tham số và toàn bộ kết quả validation](../reports/v11_selection_lock.json)

Đại diện đa lớp là direct HGB, 9 feature, nhiệt độ 4, ngưỡng detector 0,40 và ngưỡng nhận nhóm 0,50. Macro F1 VALIDATION 0,2705 và benign FPR 77,02%. Chất lượng phân nhóm và gánh nặng cảnh báo sai là giới hạn lớn. TEST NOT_RUN tại checkpoint này. Kế tiếp nạp lại ba artifact với pin, đối chiếu VALIDATION sau khi nạp, chấm một lần hai capture TEST và so với v1/v2. Compile PASS. Bộ test corpus, benchmark, continuous, handoff và fixture đạt 43/43, sau đó nhánh benchmark đạt 4/4 bao gồm kiểm tra mới cho xuất chứng cứ. G6 PENDING_STUDENT_EVIDENCE.

## V11-2 · Benchmark TEST và export offline

Master Plan v1.3. SHA khóa lựa chọn `84930dd315996051b800a0842af3c99b102076f5` đã push và xác minh trước TEST. G2 benchmark offline PASS. Chạy `benchmark_iot23_v11.py evaluate` theo runbook với artifact ghim. Ba đại diện tái lập ma trận VALIDATION và Brier sai khác tối đa 1e-12, sau đó chấm 35.727 flow từ 48-1 và Malware 7-1 cùng frozen v1/v2. HGB direct có macro F1 0,1692, 19.038 Unknown, 4/101 benign FP. LR nhị phân có macro F1 0,9600, 14 FN và 3 FP. HGB có 0/30 C&C đúng nhóm. V11 chỉ đủ cho nghiên cứu opt-in, độ tin cậy đa lớp còn hạn chế. [Báo cáo](DA005_V11_RESEARCH.md) · [Số liệu đầy đủ](../reports/v11_heldout_evaluation.json)

Một file JSONL riêng ở `test-evidence-01` ngoài Git, 35.727 quyết định, 27.225 ứng viên, 27.044 cụm, SHA `51740095f0f90e1690817dcae93bc267cedcb247190768719523c611b14f6b36`, đọc lại từng dòng PASS. Các metric đó là offline public. Mục tiếp theo là kiểm chứng tích hợp opt-in và fixture an toàn, V10 dùng cho demo chính. G6 PENDING_STUDENT_EVIDENCE.

## V11-3 & V11-4 · Interrupted session recovery, opt-in multiclass monitor & offline fixture verification (`62d3d7e`)

- **Master Plan version**: `v1.3` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)), base and remote `62d3d7e79bf0c98749bb60b9cf0880681f4cc514` on branch `codex/da005-integrated-20261129`.
- **Recovered & reconciled V11-3/V11-4 work**:
  - Preserved all 15 interrupted project files without reset/clean (`v11_inference.py`, `continuous_zeek.py`, `vmware_monitor.py`, `vmware_research.py`, `start_vmware_demo.py`, `benchmark_iot23_v11.py`, `verify_v11_benign_export.py`, `simulate_zeek_v11.py`, `fixture_service.py`, `VMwareMonitor.tsx`, `continuous-sensor-smoke.mjs`, `monitor-controls-smoke.mjs`, `test_v11_monitor.py`, `test_v11_fixture_service.py`, `v11_benign_monitor.json`).
  - Re-ran read-only `verify_v11_benign_export.py::verify()` against the stopped VMnet2 benign session (`88e19e2f4a5240dbbc5a4cb6c00bb24e`): exact byte-for-byte match with `reports/v11_benign_monitor.json` (`browser_export_sha256=65954de2d4282bacaafe502d2146973808185d0f3b2dc0c12094fe91077beb7f`, `journal_sha256=e2217696a71073f5a2344873289396677994977e7d12f75c425ff80b62d85b82`, `journal_integrity=PASS`, `scored=1`, `candidates=1`, `score=0.841726472569428`, `predicted_category="Other Attack"`, `conditional_category_score=0.5569883885933614`, `unknown=False`, `offline_replay_max_abs_difference=0.0`, `median_inference_ms=40.1175`, `median_observed_to_issued_ms=71.386`). Explicitly recorded as unadjudicated benign domain-shift candidate only (`g6=PENDING_STUDENT_EVIDENCE`).
  - Verified temporary V11 Next.js/API test listeners (`--port 8111`, `-H ::1 -p 3000`) with `node scripts/monitor-controls-smoke.mjs` (`2/2` PASS), then cleanly stopped only those two temp PIDs while leaving stable V10 demo services on `127.0.0.1:8000` (`e007be315cda4833b1b59287ef04ee92`, `stopped`) and `127.0.0.1:3000` untouched (`HTTP 200`).
  - Audited offline V11-4 simulation artifacts (`ucb1` & `random`, `12` flows each) read-only (`PRAGMA integrity_check = ok`, `export.json` matches SQLite, zero Red Team scenario labels leaked into `conn.log`, `max_batch_online_difference = 0.0`) and published sanitized [v11_fixture_simulation.json](../reports/v11_fixture_simulation.json).
- **Verification**:
  - Directly re-executed targeted Python suite (`tests/test_v11_monitor.py`, `tests/test_v11_fixture_service.py`, `tests/test_iot23_v11.py`, `tests/test_continuous_zeek.py`, `tests/test_vmware_scoring_and_triage.py`, `tests/test_sentinel_status_contract.py`, `tests/test_architecture_inventory.py`) -> `PASS` (`59 passed, 1 warning in 20.07s`).
  - Directly re-executed `node scripts/monitor-controls-smoke.mjs` on `http://[::1]:3000/vmware-session` -> `PASS` (`2/2` browser checks).
  - Prior-agent full Windows regression recorded before takeover (`2298 passed, 16 skipped, 3 warnings in 363.29s`) preserved for reference without mechanical re-run.
- **Gate status**: `G0`/`G1`/`G2`/`G7` `PARTIAL`; `G3`/`G4`/`G5` `PASS`; `G6` `PENDING_STUDENT_EVIDENCE` (V10 remains stable baseline demo).
- **Next**: Execute `V11-6` (expanded 21-capture / 14-host-disjoint IoT-23 corpus + taxonomy v2 + portless/behavioral & softened imbalance benchmark on fresh held-out TEST captures).

## V11-6 · Expanded 22-Capture Corpus & Model Quality Improvement Study (`73351d0` -> `c5ce02f`)

- **Master Plan version**: `v1.3` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)), base `c5ce02faaa9431910a5d26d993cf244a7a429b55` (`V11-6a` corpus/protocol lock committed BEFORE opening new TEST).
- **Corpus expansion (`DA005-IoT23-V11.6`)**:
  - Built 22-capture, 14-subject-host-disjoint corpus (`395,773` clean flows: `TRAIN=287,767`, `VALIDATION=65,203`, `TEST=42,803` across `honeypot-5-1`, `39-1`, `44-1`, `49-1`, `0` cross-split UID/5-tuple/subject-IP overlap) in [v11_6_iot23_design.json](../reports/v11_6_iot23_design.json) and [v11_6_iot23_manifest.json](../reports/v11_6_iot23_manifest.json) using `iot23-behavior-v2` taxonomy. **Provenance audit correction (V11-7a)**: within V11-6 `TEST`, `malware-44-1` (`237`) was V3 `TRAIN` (in-training for `Frozen v1`/`v2`) and `honeypot-5-1` (`1,374`) was V3 `TEST` (previously inspected in V3/V5/V7); only `malware-39-1` (`21,257`) and `malware-49-1` (`19,935`) (`41,192` flows) were genuinely unseen project-wide prior to V11-6, and `selection_lock` (`02:40:46Z`) was verified via filesystem mtime + `git diff c5ce02f..04fbad9` rather than a separate pre-evaluation Git commit. Both `TRAIN` (`Normal 75,547`, `Port Scan 115,599`, `DoS/DDoS 53,961`, `Other Attack 27,478`, `C&C 15,182`) and `VALIDATION` (`Normal 2,894`, `Port Scan 31,247`, `Other Attack 23,970`, `DoS/DDoS 7,040`, `C&C 52`) cover all 5 classes cleanly.
- **Pre-registered selection & held-out evaluation (`experimental_research_only`, `LOCK_SHA256 = 7e87e01d0506f79955f0b18376d738d16675166bfa28767a9ffd693f97557dd0`)**:
  - Compared 3 feature schemas (`flow_v1`, `behavioral_portless_v3`, `behavioral_causal_v3` in `src/blue_team_ai/behavioral_features.py`), 4 weighting/estimators (`lr_balanced`, `hgb_balanced`, `hgb_sqrt`, `rf_sqrt`), and 3 architectures (`binary`, `direct`, `two_stage`) under constraint `benign_fpr <= 0.15` & `coverage >= 0.65` ([v11_6_selection_lock.json](../reports/v11_6_selection_lock.json)).
  - **Validation**: `V11-6 direct` (`hgb_balanced`, `T=3.0`, `th=0.35`, `rej=0.50`) achieved `Macro F1 = 0.4508` (vs V11-2 `0.2705`) and cut `benign FPR` from `77.02% -> 0.62%`. Behavioral ablation showed removing ports alone spikes validation benign FPR (`75.4–76.0%`), whereas adding 60s causal windows (`behavioral_causal_v3`) restores validation benign FPR to `3.11–3.84%`.
  - **V11-6 TEST Comparison (`42,803` flows, exploratory non-fresh overall; `DoS/DDoS support=1`, [v11_6_heldout_evaluation.json](../reports/v11_6_heldout_evaluation.json))**:
    - `V11-6 Binary HGB`: `Macro F1 = 0.9604`, `Attack Recall = 99.99%`, `benign FPR = 14.04%` (`232/1,653`), `AP = 0.9999` (vs frozen `v1` `0.3955`, frozen `v2` `0.0366`).
    - `V11-6 Two-Stage HGB`: `Macro F1 = 0.4390`, `Weighted F1 = 0.9957`, `benign FPR = 14.04%` (`232/1,653` vs V11-2 `41.74%`), **`C&C Recall = 67.5%` (`27/40` vs V11-2 `4/40`)**, `coverage = 100.0%` (`unknown = 1` vs `V11-2` `548` & `V11-6 Direct` `8,804`). (`V11-6 Direct` got `Macro F1 = 0.3646`, `benign FPR = 27.59%`, `C&C Recall = 25.0%`.)
  - **VMware Benign Domain-Shift Check**: Without target VMware calibration, all IoT-23-only V11 models still trigger FPs on VMware (`benign-heldout-03`: `V11-6 Binary/Two-Stage = 8/16`, `V11-6 Direct / V11-2 = 11/16`, `benign-vmnet2-01 = 1/1` vs target-adapted **`Frozen v2 = 0/16` & `0/1`**). Detailed report & per-capture table: [DA005_V11_6_MODEL_IMPROVEMENT.md](DA005_V11_6_MODEL_IMPROVEMENT.md).
- **Baseline & stability preserved**:
  - Kept V10 (`v1` 0.40 default, `v2` 0.15 opt-in) untouched and verified loopback services (`127.0.0.1:8000` + `127.0.0.1:3000`) healthy (`HTTP 200`). G6 remains `PENDING_STUDENT_EVIDENCE`.
- **Next**: Execute `V11-7` (`V11-7a` provenance correction commit first -> `V11-7b` target-domain benign calibration + feature/architecture lock pushed before evaluation -> `V11-7c` opt-in V11-7 integration & mixed Red/Blue fixture simulation).

## V11-7 · Target-Domain Benign Adaptation & Final Opt-In Integration (`edb1c6de` -> `V11-7c`)

- **Master Plan**: `v1.3` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)); V10 (`v1` 0.40 default / `v2` 0.15 opt-in) and frozen V11-2 lock preserved untouched.
- **Pre-evaluation selection lock (`V11-7b`, commit `edb1c6de75ef965ed5e9534cb9872d31eaa13c0f` pushed before `evaluate`)**:
  - Added 29 target VMware benign flows (`benign-cal-01` 13 + `benign-cal-02` 16) to TRAIN and evaluated 48 combinations across 3 schemas (`flow_v1`, `flow_behavioral_v4`, `portless_behavioral_v3`), 2 estimators (`hgb_balanced`, `hgb_sqrt`), and `alpha in {0.0, 0.05, 0.15, 0.30}` in [v11_7_selection_lock.json](../reports/v11_7_selection_lock.json) (`SHA-256 = 16dd9c3ba27cbda47d4e5f29b66cd110e3a15a6b767d1317c7ffab920391b462`).
  - Locked validation winner: `v11_7_direct` (`flow_v1`, `hgb_balanced`, `alpha=0.05`, `T=[3.0]`, `th=0.35`, `rej=0.35`, VAL `Macro F1 = 0.4313`, `Recall = 0.9457`, `FPR = 0.0059`, `Coverage = 0.9307`, `43e2e867b5c6...`).
  - Locked two-stage candidate: `v11_7_two_stage` (`flow_behavioral_v4` 15 cols, `hgb_balanced`, `alpha=0.15`, `T=[1.5, 3.0]`, `th=0.50`, `rej=0.35`, VAL `Macro F1 = 0.4094`, `Recall = 0.8613`, `FPR = 0.0035`, `Coverage = 0.8258`, VAL `C&C P/R/F1 = 0.2500/0.2308/0.2400`, `1b7e7e7ddbf7...`). Binary representative: `v11_7_binary` (`flow_v1`, `hgb_sqrt`, `alpha=0.15`, VAL `Macro F1 = 0.7189`, `929f580c122d...`).
- **Held-out & exploratory evaluation ([v11_7_heldout_evaluation.json](../reports/v11_7_heldout_evaluation.json))**:
  - Validation reload parity: `PASS` (`atol=1e-12`).
  - Untrained VMware benign domain shift (`03` 16 + `live_v11` 1 + `prior_sessions_untrained` 11 = 28 flows): **`0/28` FPs** across all three V11-7 models (`0/16`, `0/1`, `0/11`), down from `21/28` (`v11_2`/`v11_6` direct) and `16/28` (`frozen_v1`).
  - IoT-23 TEST-all (`42,803` flows, `DoS/DDoS support=1`): `v11_7_binary` `Macro F1 = 0.9672` (`FPR = 0.1162`); `v11_7_direct` `Macro F1 = 0.3928`, `Weighted F1 = 0.9923`, `FPR = 0.2807`, `Recall = 1.0000`, `unk = 114`, `C&C Recall = 0.4250`; `v11_7_two_stage` `Macro F1 = 0.4881`, `Weighted F1 = 0.9979`, `FPR = 0.0557`, `Recall = 0.9998`, `unk = 0`, `C&C Recall = 0.5500`. On `39-1+49-1` unseen by V3 & V11 TRAIN (`41,192` flows): `v11_7_direct` `Macro F1 = 0.5457` (`FPR = 0.3824`), `v11_7_two_stage` `Macro F1 = 0.5739` (`FPR = 0.2206`). Unresolved cross-family limitation on `validation_17_1_dos_reference` (`7,040` DoS flows): `DoS/DDoS F1 = 0.0` for both.
- **V11-7c Opt-in Inference & Mixed Red/Blue Simulation ([v11_7_mixed_fixture_simulation.json](../reports/v11_7_mixed_fixture_simulation.json), [DA005_V11_7_DOMAIN_ADAPTATION.md](DA005_V11_7_DOMAIN_ADAPTATION.md))**:
  - Extended [behavioral_features.py](../src/blue_team_ai/behavioral_features.py) (`FLOW_BEHAVIORAL_V4_COLUMNS`, `augment_v1_feature_row`), [v11_inference.py](../src/blue_team_ai/v11_inference.py) (`V11_7_LOCK`, `V11_7_LOCK_SHA256`, `REGISTERED_LOCKS`, `two_stage` loading), [vmware_research.py](../src/api/vmware_research.py) (`DA005_V11_LOCK_SHA256`, `DA005_V11_ARCH`), and [simulate_zeek_v11.py](../scripts/simulate_zeek_v11.py) (`sanitize_attack_fixture_lines`, mixed attack-fixture mode).
  - Across 4 mixed 6-round runs (`direct` + `two_stage` x `ucb1` + `random`, `24` flows each, `network_flows_observed = 0`, `ground_truth_status = fixture_only`, `max_batch_online_difference = 0.0`, `journal_integrity = PASS`), `direct` detected `6/6` attack fixtures (`3 C&C`, `3 Port Scan`) and `two_stage` detected `4/6` (`3 C&C`, `1 Port Scan`, `2 Normal`), while both flagged synthetic `FixtureService` http/dns rows (`14/18` `ucb1`, `16/18` `random`) as `DoS/DDoS` due to domain mismatch between real VMware captures and toy in-memory fixtures.
- **Verification & Remaining Gate**: Verified via targeted `compileall`, `pytest`, V10 service health check (`8000`/`3000`), and staged secret/privacy scan. `G6` remains `PENDING_STUDENT_EVIDENCE` pending live student-operated lab attack + benign sessions.

## V11-8 · Final AI Runtime Integration, Live VMware Chrome E2E, 4-Track Mixed Evaluation & DoS Root-Cause Analysis (`7c8bbe6` -> `V11-8c`)

- **V11-8a Runtime Opt-In Integration (`7a04d6df`)**:
  - Added `feature_count` to `V11Scorer.metadata` in [v11_inference.py](../src/blue_team_ai/v11_inference.py) and propagated `architecture` + `feature_count` into SQLite `Journal` lineage ([continuous_zeek.py](../src/blue_team_ai/continuous_zeek.py)); extended [start_vmware_demo.py](../scripts/start_vmware_demo.py) (`--v11-lock-sha256`, `--v11-arch`) and [launch_local_demo.ps1](../scripts/launch_local_demo.ps1) (`-AllowExperimentalV11Model`, `-V11LockSha256`, `-V11Arch`); polished [VMwareMonitor.tsx](../frontend/src/components/VMwareMonitor.tsx) (`architecture`, `feature_count`, `predicted_binary_class`, `Unknown/Unclassified`, manual triage label) and [vmware-session/page.tsx](../frontend/src/app/vmware-session/page.tsx) (pipeline bar).
  - Verified FastAPI runtime end-to-end on REAL locked V11-7 `.skops` models ([verify_v11_7_runtime.py](../scripts/verify_v11_7_runtime.py), [v11_8_runtime_integration.json](../reports/v11_8_runtime_integration.json)): `direct` (`9` features, `14` scored, `5` candidates, `0/4` VMware benign FPs, `11.6914 ms` median, `delta=0.0`, reload `true`, `reviewed_total=1`, `stopped`) and `two_stage` (`15` features, `14` scored, `4` candidates, `0/4` VMware benign FPs, `13.0401 ms` median, `delta=0.0`, reload `true`, `reviewed_total=1`, `stopped`).
- **V11-8b Live VMware Benign Verification & Chrome E2E (`8bac5b32`, [v11_8_live_benign_vmware.json](../reports/v11_8_live_benign_vmware.json))**:
  - Passed `--check-only` preflight on Ubuntu Zeek `8.0.11` and ran isolated live Chrome E2E (`continuous-sensor-smoke.mjs` + `monitor-controls-smoke.mjs` PASS) for BOTH `v11_7_direct` (`scored=2`, `candidates=0`, `Normal: 2`, `17.0155 ms` median, `export == sqlite == offline_replay`, `page_errors=0`) and `v11_7_two_stage` (`scored=2`, `candidates=0`, `Normal: 2`, `29.6495 ms` median, `export == sqlite == offline_replay`, `page_errors=0`), then restored V10 demo services on `127.0.0.1:8000` & `127.0.0.1:3000`. Strictly distinct from archived `0/28` runs; `g6 = PENDING_STUDENT_EVIDENCE`.
- **V11-8c Four-Track Mixed Evaluation & DoS Root-Cause ([evaluate_mixed_traffic_v11_8.py](../scripts/evaluate_mixed_traffic_v11_8.py), [v11_8_mixed_traffic_evaluation.json](../reports/v11_8_mixed_traffic_evaluation.json), [v11_8_dos_root_cause_analysis.json](../reports/v11_8_dos_root_cause_analysis.json))**:
  - Track A explained `FixtureService` `http/80` FPs (`8/8` `DoS/DDoS`, `0/1` `dns/53` due to `TRAIN dst_port=80` `14,402 DoS` vs `160 Normal` and `0` VMware HTTP calibration flows); Track B (12-round public exploratory outside V11 TRAIN) showed `two_stage` `Benign FPR = 0.0` (`0/26` `random`, `0/32` `ucb1`), `Attack Recall = 1.0`, `Weighted F1 = 0.9206/1.0000`, `direct` `Attack Recall = 1.0`, `Weighted F1 = 0.7975/0.8758`, `FPR = 0.2308/0.1935`; Track C replayed `28` untrained VMware benign flows (`0/28` FPs, `delta = 0.0`) plus `42`-flow mixed VMware+Public (`direct` `0/28` benign FP / `14/14` attack, `two_stage` `0/28` benign FP / `13/14` attack, `not_live_attack_evidence`); DoS analysis proved `17-1` `7,040` DoS rows achieved `7,040/7,040` binary detection (`0` missed as Normal) but mimicked `Port Scan`/`Okiru` fanout (`7,039` dst IPs on port `52869`), justifying no validation-leaky retrain.
- **Full Documentation & Remaining Gate**: See [DA005_V11_8_FINAL_INTEGRATION.md](DA005_V11_8_FINAL_INTEGRATION.md). **G6 stays `PENDING_STUDENT_EVIDENCE`** until student-operated live lab attack + benign adjudication sessions are captured and sealed.

## V12 · Final Product, Unified Web Mixed-Traffic AI Demo & Delivery (`V12-1` -> `V12-3`)

- **Master Plan version**: `v1.4` ([DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md)), branch `codex/da005-integrated-20261129`, preserving V10 (`v1` 0.40 default / `v2` 0.15 opt-in) and frozen V11 locks untouched.
- **`V12-1` Web Mixed-Traffic AI Backend & UI (`ea1c8c17c63193936b0f5213a6c5421a8ee697c8`)**:
  - Added [mixed_ai_sessions.py](../src/api/mixed_ai_sessions.py) (`/api/v1/mixed-ai-sessions/{catalog, "", {sid}, {sid}/events, {sid}/stop, {sid}/records/{record_id}/review, {sid}/report}`), mounted in [main.py](../src/api/main.py) without modifying V10 `create_live_router`. Fails closed (`available=False`, HTTP `503`) on clean source without private `.skops`/corpus, enforces server-side allowlist (`v11_7_direct`, `v11_7_two_stage`, `ucb1`/`random`, 3 provenance datasets), isolates per-session `conn.log` + SQLite `Journal`, blocks Red->Blue label leakage, and separates `operational_summary` from `post_hoc_evaluation`.
  - Added [MixedTrafficLab.tsx](../frontend/src/components/MixedTrafficLab.tsx) on [automated-lab/page.tsx](../frontend/src/app/automated-lab/page.tsx) above preserved V10 `Synthetic Replay` (defaulting `all` so CI `stepwise-browser-smoke.mjs` stays compatible) and updated [AppShell.tsx](../frontend/src/components/AppShell.tsx).
  - Verified on `ea1c8c17`: `15 passed` targeted pytest (`tests/test_v12_mixed_ai_sessions.py`, `test_live_sessions.py`, `test_v11_8_*`, `test_v11_monitor.py`), frontend `typecheck`/`lint`/`build` (`11/11`), and GitHub Actions CI passes (`DA005 Step-by-Step browser smoke` `#46353836965`, `Next.js SOC frontend gates` `#46353837228`).
- **`V12-2` Live Chrome E2E & Filtered Screenshots (`17bb70653ed593b1f58529e388733c483b1b8a46` + `_vmware_sources` fix)**:
  - Fixed observed g6-cal filename lookup and extracted `_vmware_sources()` in [mixed_ai_sessions.py](../src/api/mixed_ai_sessions.py) (reloaded running backend + verified).
  - Ran Playwright Chrome E2E (`frontend/scripts/mixed-ai-demo-smoke.mjs` + `monitor-controls-smoke.mjs`, [v12_web_mixed_demo_verification.json](../reports/v12_web_mixed_demo_verification.json)): all `7/7` Next.js routes returned HTTP `200` with `0` page errors; `v11_7_direct` + `vmware_benign_plus_public_attack_v11_8` + `ucb1` (`6` rounds, `18` flows: `16 Normal, 1 C&C, 1 Port Scan`, `0/16` benign FP, `2/2` attack TP, `reviewed_total=1`, `7.7725 ms` median, `Journal PASS`, `max_batch_online_difference=0.0`); `v11_7_two_stage` + `public_iot23_mixed_v11_8` + `random` (`4` rounds, `12` flows: `10 Normal, 1 C&C, 1 Port Scan`, `0/10` benign FP, `2/2` attack TP, `9.2576 ms` median, `Journal PASS`, `delta=0.0`); V10 `Synthetic Replay` fallback & `/vmware-session` (`HEALTHY`, `Zeek 8.0.11`, V10 `v93-demo` `2` flows / `2` candidates) verified. Captured clean filtered figures [v12-mixed-ai-demo.png](figures/v12-mixed-ai-demo.png) and [v12-vmware-session.png](figures/v12-vmware-session.png).
- **`V12-3` Official Documentation, Slide/Poster Outline & Delivery Package**:
  - Updated Master Plan (`v1.4`), architecture, research, runbook, acceptance matrix, handoff, `README.md`, `readme.txt`; created [DA005_SLIDE_AND_POSTER_OUTLINE_V12.md](DA005_SLIDE_AND_POSTER_OUTLINE_V12.md) and [build_v12_delivery.py](../scripts/build_v12_delivery.py) (preserving V10 ZIP/Word read-only and generating `DA005_Bao_cao_V12_GVHD.docx`, 2-page `DA005_Tom_tat_V12_GVHD.pdf`, `San-pham/`, `SHA256SUMS.txt`, and `DA005_V12_GVHD.zip` outside Git).
  - **Official G0–G7 Gate Reconciliation (correcting any V11-8 summary wording that might suggest broader PASS)**: **`G0`, `G1`, `G2`, `G7`: `PARTIAL`**; **`G3`, `G4`, `G5`: `PASS`**; **`G6`: `PENDING_STUDENT_EVIDENCE`**. Remaining items for final defense before `04/12/2026`: official team/advisor sign-off (`G0`), student-operated live VMware attack + benign adjudication (`G6` & `G1`/`G2`/`G7`), optional additional HTTP/80 benign calibration, and final thesis/slide/poster presentation.

## 03/12/2026 · Chốt hồ sơ cuối kỳ DA005

Master Plan v1.4, base `7ae0b724f9705a348d21857a3ce9f3a3b598fae5`, nhánh tích hợp. G0/G1/G2/G7 PARTIAL, G3/G4/G5 PASS, G6 PENDING_STUDENT_EVIDENCE.

- Word do nhóm chỉ định là bản học thuật đổi tên. Bản phát hành giữ năm chương, đối chiếu bảng kết quả, bổ sung kiểm kê G6 và xác nhận chuyên ngành. Đã dựng PDF 62 trang A4 bằng Word, cập nhật ba mục lục/danh mục. Bộ 13 slide và poster đúng mẫu (593,725 × 841,022 mm) có bản chỉnh sửa và PDF. Bản hành chính lưu riêng ngoài Git.
- Hai phiên calibration có seal và journal STOP gồm 5 và 4 flow. Đã đối chiếu hash protocol, events, log mù và UID. Bản A hỗ trợ AI có 2 nhãn 0 và 7 null, bản B còn 9 null. Số phiên acceptance hợp lệ tìm thấy bằng 0. Chưa có Recall live hay event-to-alert latency. Dùng lại worksheet, toolkit và quy trình hòa giải hiện có.
- Kho artifact Mixed AI có thể đặt qua DA005_PRIVATE_ROOT trên máy bàn giao. Chạy `python -m pytest -q tests/test_v12_mixed_ai_sessions.py tests/test_g6_experiment_toolkit.py` đạt 3 tests, 4 warnings. Compileall đạt. Không chạy lại full Windows suite. Backend UNSW trả 100 dự đoán trên mẫu 100 flow. Chrome replay thật chạy Direct/UCB1, Two-Stage/Random và V10 fallback. Cả 7 route HTTP 200, 0 lỗi trang. JSON hai phiên đạt kiểm tra journal và sai lệch chấm lại bằng 0.
- Tiền kiểm profile v1 bằng `scripts/start_vmware_demo.py --check-only` đạt trên Host-only. Lần mở trình duyệt đầu tiên hết thời gian chờ trạng thái sensor sau khi đổi backend. Sau khi API trả HEALTHY, chạy lại `frontend/scripts/continuous-sensor-smoke.mjs` đạt. Phiên kỹ thuật dùng health probe có 1 flow/1 ứng viên, reload/STOP/export đạt, hash raw và evidence so khớp trực tiếp với SQLite. Phiên đã dừng và chưa được gắn nhãn độc lập.
- Đối chiếu 198 ô số của các bảng UNSW, Zeek binary và multiclass với JSON, kiểm trang và mở lại các PDF. Kết quả thu gọn tại [final_submission_verification.json](../reports/final_submission_verification.json). Quy trình đóng gói và bổ sung bản scan nằm trong [hồ sơ cuối kỳ](DA005_FINAL_SUBMISSION.md).
- PENDING: bản scan kế hoạch có chữ ký, xác nhận cho ra phản biện, giờ khóa thực tế và biên nhận Turnitin/ELIT. Người dùng xác nhận tên chuyên ngành. Hướng dẫn liên kết trong kế hoạch Khoa yêu cầu quyền trường. Không có phiên acceptance hoặc bằng chứng hai người gắn nhãn hoàn chỉnh. Bước tiếp theo: đóng gói từ commit đã khóa, giải nén kiểm lại, đồng bộ nhánh và đối chiếu CI.

### Đối chiếu ZIP và CI sau đóng gói

- Source commit `e4ddf761752a64f68a5690cde6f1f96ee29290bf`. [Mini-SIEM quality gates, run 46954197166](https://github.com/tbao4151/DA_CNTT/actions/runs/46954197166) hoàn tất **PASS** trên đúng SHA này.
- `python scripts/package_final_submission.py --materials <ho-so> --output <thu-muc>/52300179_52300274.zip` đã chạy. ZIP gồm 311 tệp, 16.874.676 byte, SHA-256 `7163f77641e1addde0f2e64a4dc9d8ac632539c68ec5ea7c7b57b506d708d2a5`. Giải nén vào thư mục mới, CRC và toàn bộ 310 SHA trong manifest khớp, không thừa tệp. Đã mở lại ba PDF, Word và hai PowerPoint. Bộ slide có 13 trang ghi chú. Scan kế hoạch chưa được đính kèm.
- Từ source giải nén: FastAPI health 200, catalog thiếu artifact, POST Mixed 503, một vòng Synthetic Replay hoàn thành và xuất JSON. `npm ci --no-audit --no-fund` và `npm run build` **PASS**, gồm lint/types và 11/11 trang. npm báo cảnh báo bảo mật cho Next.js 14.2.28 đang khóa; phạm vi bàn giao là demo cục bộ trên loopback.
- Đã tăng đối chiếu lên 246 ô số riêng biệt với nguồn JSON, gồm số liệu theo nhãn 34-1 và các lần kiểm chứng lành tính. Cả hai bìa PDF thể hiện đúng chuyên ngành người dùng xác nhận. Word gốc trước/sau trùng SHA-256.
- Trên laptop phiên kỹ thuật đã STOP; API và giao diện loopback sẵn sàng cho demo. Bước tiếp theo thuộc nhóm và GVHD: kiểm thông tin trên ELIT, ký/scan kế hoạch, xác nhận phản biện, sinh lại ZIP kèm scan, nộp và lưu hai biên nhận. G6 tiếp tục chờ phiên acceptance và hai phiếu thực sự độc lập.

## 03/12/2026 · RC phần mềm, kiểm định tầng subtype và bàn giao

Master Plan v1.4. Base sau fetch `deefe0ebf7f4da99c422c549df814c68f6a5da54`, local và remote trùng nhau. G2 PARTIAL và G6 PENDING_STUDENT_EVIDENCE. Hai mục untracked và worktree thí nghiệm riêng có từ đầu. ZIP tiền nhiệm đã băm lại, SHA-256 `7163f77641e1addde0f2e64a4dc9d8ac632539c68ec5ea7c7b57b506d708d2a5`. Trước khi fit đã ghi Python/dependency, pin model và lock, kết quả demo trước đó cùng SHA gói cũ ngoài Git. Dung lượng trống khi bắt đầu trên E khoảng 27 GiB.

| Mức | Phát hiện, vị trí và cách kiểm lại | Kết quả RC |
|---|---|---|
| Critical (dependency) | Audit lock cũ trong `frontend` báo Next.js và cross-spawn critical, bốn high, một moderate. Đây là phân loại của registry. | Next 15.5.29, cross-spawn 7.1.2, PostCSS của Next 8.5.34. Audit sau clean install trả 0. React giữ 18.3.1. [Bản vá của Next](https://nextjs.org/blog/november-2026-security-release) |
| High (provenance) | `_load_cap_by_cat` từng ghép CSV theo vị trí. Fixture đổi nội dung nhãn cùng số dòng hoặc thay UID có pin tương ứng. | `tests/test_v12_mixed_ai_sessions.py` kiểm tra cả SHA lẫn liên kết UID. |
| High (tính toàn vẹn khi STOP) | Một worker Mixed ghi journal qua thread. Hủy task asyncio từng cho STOP trả trước khi worker kết thúc. START đồng thời cũng từng nạp nhiều artifact trước khóa. | Test chặn có kiểm soát ở bước nạp và ở bước ghi. START thứ hai trả 409, STOP đợi worker, kết quả xuất ổn định sau STOP. |
| High (quy trình G6) | CLI từng cho xuất đánh giá với purpose acceptance khi thiếu ba pin review. Chạy ca tổng hợp trong `tests/test_g6_experiment_toolkit.py`. | CLI yêu cầu chuỗi review/niêm phong, đường dẫn report luôn ngoài Git. Bản acceptance thiếu pin bị từ chối trước khi ghi. |
| Medium | `src/api/mixed_ai_sessions.py` có thể trả hậu kiểm khi phiên còn chạy và thông báo lỗi từ provider. Đường đọc catalog không giới hạn kích thước như loader. | Hậu kiểm chỉ mở khi phiên kết thúc. Lỗi nguồn được rút gọn. Catalog dùng trình đọc có giới hạn. |
| Medium | Loader V11 chung từng nhận pin lock tùy ý, loader benchmark V11-6 tin cả namespace sklearn/numpy/scipy. | Pin phải thuộc sổ đăng ký ở runtime. Loader benchmark dùng chung danh sách kiểu được phép. |
| Medium / Low | Reload mất phiên Mixed cùng triage trên màn hình. Seed 0 bị đổi thành 42. Script Chrome cũ ghi vào minh chứng lịch sử và đòi đúng 2 flow tại thời điểm chạy. | Khôi phục ID theo tab, giữ seed 0, kiểm tra reload/triage/STOP thật. Ảnh và JSON tùy chọn ghi vào thư mục mới. ZIP có sáu mô-đun test công khai. |

**G2 · Đánh giá thăm dò.** Khóa thiết kế SHA-256 `8600519017e8c8c9b4698e8b0a9dbbbe3ebab9cf2df9cbab324535db296cc108` trước fit. Một ứng viên HGB, seed 1106, 212.220 flow Attack TRAIN. Giữ tầng binary Two-Stage, bỏ hai cổng ở tầng subtype. Mỗi capture validation được chấm với nhiệt độ subtype chọn từ ba capture còn lại. Dữ liệu có lịch sử sử dụng, một địa chỉ originator chung giữa TRAIN/VALIDATION, không đánh giá độc lập theo thời gian hay thiết bị. Không dùng dữ liệu TEST cho fit hoặc lựa chọn. Tính lại chỉ số lịch sử từ ma trận nhầm lẫn, đối chiếu 17-1 với phân bố dự đoán. Nguồn IoT-23 theo CC BY 4.0 và DOI trong manifest.

| Chỉ số trên cùng 65.203 flow | Đối chứng ghép cặp | Ứng viên bỏ cổng subtype |
|---|---:|---:|
| Macro F1 gộp / trung bình capture | 0,4094 / 0,4681 | 0,4153 / 0,4228 |
| Weighted F1 / coverage | 0,5807 / 0,8258 | 0,4970 / 1,0000 |
| Binary Attack Recall / benign FPR | 0,8613 / 0,0035 | 0,8613 / 0,0035 |
| Latency p50 / p95, ms từ hàng đặc trưng (64 dòng) | 7,53 / 8,63 | 7,81 / 8,96 |
| Parity trên 64 dòng / FP trên VMware lưu trữ | 0 / 0 trên 16 | 0 / 0 trên 16 |

Quyết định theo tiêu chí đã khóa là **không promote**. C&C và Port Scan tăng, Other Attack giảm, DoS F1 vẫn bằng 0. Dữ liệu 17-1 có duration/byte sẵn có và fanout rộng, khác hai cụm DoS TRAIN chủ yếu thiếu duration/byte; nhiều subtype có hình thái tương tự. Thay cổng ở tầng subtype chưa khắc phục được dịch miền này. Chi tiết từng lớp, support, confusion matrix, capture, hiệu chỉnh, pin và kích thước artifact trong [benchmark](../reports/v11_rc_subtype_benchmark.json). Tái lập bằng `python scripts/benchmark_subtype_ablation.py --corpus <corpus-v11-6> --artifacts <selection-01-v11-7> --vmware-log <benign-heldout-03-conn.log> --output-dir <thu-muc-moi-ngoai-git>` với requirements V11 ghim.

**G3–G7 · Kiểm chứng trên Windows.** Python 3.12.9 compileall PASS. Targeted 18 passed, 4 warnings. Full `python -m pytest -q tests/` đạt 2.317 passed, 16 skipped, 7 warnings, 352,45 s. Node 24.15.0, npm 11.12.1. `npm.cmd ci`, audit, typecheck, lint, build PASS, 11/11 trang được dựng. Chrome trên backend thật và V11-7 thật kiểm 7 tuyến, Direct/UCB1 và Two-Stage/Random, triage, refresh, STOP và export, V10 fallback. 0 lỗi console/page/5xx. Tại 390/820/1440 px bảy trang không tràn ngang và Tab đặt focus được. Mocked monitor controls kiểm riêng lỗi report và STOP. Bản thử cổng web khác 3000 bị guard VMware trả 403 đúng thiết kế. Lượt đạt dùng localhost:3000 trên IPv6 loopback với backend riêng. VM có một NIC trên VMnet2, preflight qua host và guest. V1 sensor HEALTHY, 1 flow, 1 ứng viên, 0 trùng, median inference 0,1205 ms, reload/STOP/export PASS. SHA từng dòng và bằng chứng khớp SQLite. Hai CSV UNSW khớp checksum gốc, API có dự đoán cho yêu cầu 100 flow. [Số đo hệ thống](../reports/v12_rc_verification.json)

**G6.** Hai bộ protocol do operator lập, đều là calibration benign (5+4 flow), SHA thiết kế/sự kiện/log mù khớp seal. Bốn phiếu mù gốc còn trống. Phiếu A hỗ trợ AI của đợt trước không thay thế đánh giá độc lập. Không tìm thấy phiên acceptance trong kho operator. G0/G1/G2/G7 PARTIAL, G3/G4/G5 PASS trong phạm vi kỹ thuật, G6 PENDING_STUDENT_EVIDENCE. Bước kế tiếp sau commit sản phẩm là đóng ZIP từ SHA cụ thể, giải nén kiểm SHA và chạy từ bộ source độc lập, đối chiếu Actions. Nhóm và GVHD phụ trách ký xác nhận và hai phiên acceptance có người đánh giá độc lập.

### Kiểm chứng phát hành RC · 03/12/2026

- ZIP mới `DA005_RC_20261203/52300179_52300274.zip` trong Downloads, 16.908.548 byte, 321 tệp. SHA-256 `1b64876ff199c937c25228ad1c466a0f48d2f02b433f1e205c4cf7580ed755b2`. Kiểm CRC, giải nén vào thư mục mới, rà tên/nội dung nhạy cảm và khớp đủ 320 SHA. `VERSION.txt` và Git đều xác nhận source `85ae897df128464a9a39a5588051c804f10b4100`. ZIP cũ vẫn khớp digest đã lưu ở P0.
- Trên source SHA này, hai workflow hoàn tất **PASS**. [Mini-SIEM quality gates](https://github.com/tbao4151/DA_CNTT/actions/runs/46962136732) · [Next.js SOC frontend gates](https://github.com/tbao4151/DA_CNTT/actions/runs/46962136825)
- Word chính trong RC đã cập nhật Chương 4, Chương 5, bảng G6 và chỉ mục nguồn. Mở lại Word, hai PowerPoint và ba PDF từ ZIP. Báo cáo 64 trang, slide 13 trang có ghi chú, poster 1 trang theo mẫu. Đối chiếu 719 ô thuộc 27 bảng với bản tiền nhiệm (ô G6 cập nhật); 246 ô số kiểm lại trực tiếp với JSON. Giữ đủ 12 thành phần hình ảnh trong gói Word. Dựng lại ba mục lục/danh mục trong Word, kiểm 83 liên kết PDF trỏ tới trang có số in khớp. Đã render toàn bộ PDF và kiểm tra chữ tiếng Việt, thông tin nhóm, phạm vi trang và các giá trị mới. Scan kế hoạch ký thật chưa có.
- Source giải nén dùng Python 3.12.9 và virtualenv mới, `pip install -r requirements-app.txt "numpy==2.5.4"`, `pip check` và `pytest -q tests` đạt 95 passed, 4 warnings. Frontend giải nén dùng `npm ci --ignore-scripts --no-audit --no-fund`, typecheck, lint, build đạt. Lượt đầy đủ với lifecycle scripts và audit đã chạy trong bản build RC cùng lockfile. Chrome với backend và frontend từ ZIP sạch thấy Mixed bị khóa, POST trả 503, một vòng V10 hoàn thành và tải JSON (0 flow mạng, 0 cảnh báo AI xác minh).
- Chạy lại đúng 16 ca skip với `pytest -q -rs`: 13 ca cần quyền symlink, một ca Bash và hai ca opt-in cần model UNSW vừa fit. Không thay quyền máy. Đã dừng các server kiểm thử sau khi monitor STOP, giữ hai tiến trình demo cũ trên loopback. Khởi động bản RC từ source mới theo runbook khi chuyển bản trình diễn. Trạng thái G6 và các xác nhận hành chính vẫn phụ thuộc sinh viên/GVHD. Checkpoint tiếp theo chỉ ghi biên bản phát hành này.
