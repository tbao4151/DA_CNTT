# Live session frontend provenance guard (2026-11-18)

Scope: frontend-only validation for the existing synthetic SSE foundation. The dashboard rejects session snapshots unless `mode=synthetic_replay`, `provenance.source=hardcoded_synthetic_zeek_fixture`, all execution/VMware/inference flags are false, verified attack/AI alert counts are zero, and every snapshot event is marked `synthetic_replay`. Incoming SSE progress events are likewise rejected when their source differs. A mismatch produces a visible error rather than being presented as genuine lab telemetry.

This is defensive UI contract validation, not cryptographic provenance verification. A malicious server could forge all fields; no original VMware capture, AI inference, independently labeled evaluation, or browser QA is claimed. No backend model or network execution was changed.

Ở mốc 18/11, phạm vi kiểm thử dự kiến gồm typecheck, build Next.js, START, SSE, STOP, tải lại phiên và xuất JSON. Trường hợp âm tính dùng snapshot hoặc sự kiện SSE sai nguồn. PR #393 ghi riêng việc tích hợp phần nền SSE.
