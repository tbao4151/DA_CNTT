# DA005 — Repository development instructions

These instructions apply to all development tasks in this repository, including resumed sessions, scheduled runs, and short requests such as "tiếp tục phát triển".

## Required startup procedure

1. Read the complete current versions of [docs/DA005_MASTER_PLAN.md](docs/DA005_MASTER_PLAN.md) and [docs/CODEX_HANDOFF.md](docs/CODEX_HANDOFF.md) before implementing changes. Repeat after a branch change, context compaction or handoff. Do not rely solely on earlier chat context.
2. Inspect the checked-out branch, HEAD, worktree and relevant remote state. Preserve existing local changes. If the required documents are missing or stale, retrieve the tracked versions or report the discrepancy before proceeding.
3. Identify the Master Plan version, base commit, highest-priority unmet G0–G7 gate, relevant evidence and acceptance criterion. State these briefly, then proceed with authorized work without unnecessary confirmation.
4. Select the smallest meaningful increment that advances the research objective. Reassess alignment with the Master Plan at each checkpoint. Do not redefine research scope or acceptance criteria without explicit approval.

## Research and implementation invariants

- DA005 is an AI-assisted network-log analysis and attack-detection research prototype: Blue Team / Mini-SIEM is the primary research contribution; SOC supports investigation and evaluation.
- Prioritize data quality, independent model evaluation, continuous Zeek ingestion, real inference and automatic evidence-linked alerts. Distinguish offline benchmarks, synthetic fixtures, live telemetry and independently evaluated lab results.
- Preserve dataset provenance, split independence, feature schema, model integrity and ground-truth separation. No fabricated labels, metrics, alerts or claims. Do not tune using a final held-out test set. Report domain shift and limitations.
- Keep security experiments within explicitly authorized isolated lab conditions under operator control. Development automation focuses on defensive monitoring, safe test fixtures, analysis and evaluation; no autonomous exploitation, external targeting, malware execution or destructive activity.
- Never commit credentials, tokens, private configuration, raw private logs or sensitive evidence. Do not weaken safety or security controls to make tests pass.

## Delivery and handoff

- Preserve existing work; avoid destructive Git commands, force pushes, branch deletion and unapproved merges. Use the agreed integration branch. Coordinate with other agents before editing the same worktree.
- Run relevant tests and review the diff before committing. Commit and push small verified checkpoints when authorized; do not incur paid costs without approval.
- Update docs/CODEX_HANDOFF.md for each development increment: plan version, base SHA, gate, changes, commands, test results, evidence references, unresolved blockers, and next action. Clearly distinguish PASS, PARTIAL, NOT_RUN, BLOCKED and UNVERIFIED.
- Keep the Master Plan written for academic and general readership. Put agent workflow instructions in this file, and mutable progress in the handoff. Changes to the research plan require an explicit decision and version history.

## Completion check

Before claiming completion, reconcile each result with the relevant Master Plan acceptance criterion. Verify evidence rather than relying on generated summaries. If a condition is not met, record the limitation and continue with independent feasible work.
