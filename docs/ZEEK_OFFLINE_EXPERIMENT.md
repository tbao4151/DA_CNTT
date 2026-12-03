# DA005 Cyber Lab — offline Zeek experiment CLI (research only)

## Optional read-only research queue to existing SOC case check

After a private, separately pinned NEW-log research queue has been exported and **an analyst explicitly created** an Unclassified SOC case, `scripts/verify_zeek_soc_case_link.py` can additionally verify that the selected `record_index` and `research_alert_ref` belong to the complete original queue. Supply the existing mandatory `--model`, `--expected-model-sha256`, `--log`, `--expected-log-sha256`, `--report`, `--manifest`, `--expected-manifest-sha256`, `--db`, `--case-id`, `--record-index` and `--cidr` flags, plus **all three** optional flags:

~~~powershell
--research-alert-bundle "$HOME/DA005-private/zeek-experiment/new/research-alerts.json" `
--expected-research-alert-bundle-sha256 "<independently-recorded-64-character-lowercase-SHA256>" `
--research-alert-ref "<selected-original-64-character-reference>"
~~~

The queue JSON must be a distinct private file alongside the original NEW `conn.log`. The verifier rechecks all declared capture partitions, recomputes the entire research queue from pinned source/model/report, verifies the original candidate reference and reads the existing SQLite case in read-only mode. It does **not** create cases, change the original SOC audit note, authenticate ground truth or prove that the queue originally caused case creation. Omitting the three optional flags retains the previous verifier behavior. Optional `--timing-json` includes a separate software-only queue recheck stage; it is not event-to-alert latency. Synthetic CI checks are not Windows/VMware measurements.


This command runs a **local, offline** Logistic Regression experiment on
independently annotated Zeek ASCII conn.log files. It does **not** capture
traffic, create attacks, save a deployable model, generate alerts, or touch
Dataset Mode's UNSW-NB15 benchmark/SOC database. Synthetic CI fixtures are
software tests, **not** evidence of real attack-detection performance.

## Prepare evidence before running

On student-owned, authorized VMware **Host-only** environments, preserve the
original Zeek conn.log bytes, record Zeek version, VM/host identity,
isolation settings, time window, scenario/normal activity and independent
labeling evidence. Use **at least three distinct host groups**, pre-assign
train/validation/test by host **before** viewing test results and keep test
untouched for one final evaluation. Each split needs both Normal (0) and
Attack (1) labels. Assign labels from independent scenario/analyst evidence,
**not** model predictions or inferred from a port or protocol. Never upload
private logs, IP addresses, annotation files or lab notebooks to GitHub.

Create a **private folder outside the Git repository**, e.g.
$HOME/DA005-private/zeek-experiment/, containing the following files. Use
relative POSIX-style forward slashes in JSON paths, including on Windows.

Manifest v1 (illustrative placeholders, not a runnable lab result):

~~~json
{
  "manifest_version": 1,
  "captures": [
    {
      "log_path": "train/conn.log",
      "labels_path": "train/labels.json",
      "source_sha256": "<actual lowercase 64-character SHA-256>",
      "session_id": "train-001",
      "host_group": "vm-group-train",
      "split": "train",
      "label_method": "controlled_scenario_record",
      "label_reference": "private-notebook-train-001"
    },
    {
      "log_path": "validation/conn.log",
      "labels_path": "validation/labels.json",
      "source_sha256": "<actual validation SHA-256>",
      "session_id": "validation-001",
      "host_group": "vm-group-validation",
      "split": "validation",
      "label_method": "manual_analyst_review",
      "label_reference": "private-notebook-validation-001"
    },
    {
      "log_path": "test/conn.log",
      "labels_path": "test/labels.json",
      "source_sha256": "<actual test SHA-256>",
      "session_id": "test-001",
      "host_group": "vm-group-test",
      "split": "test",
      "label_method": "controlled_scenario_record",
      "label_reference": "private-notebook-test-001"
    }
  ]
}
~~~

## Prepare private UID annotation templates (offline helper)

Instead of manually transcribing Zeek UIDs, use the non-network helper on **each**
original, authorized `conn.log`. From the repository root on Windows:

~~~powershell
py -3.12 scripts/prepare_zeek_annotations.py --log "$HOME/DA005-private/zeek-experiment/train/conn.log" --output "$HOME/DA005-private/zeek-experiment/train/labels.json"
~~~

The output is a **new** annotation-v1 JSON containing the exact source SHA-256
and every UID mapped to `null` (not 0 or 1). No labels are guessed from
protocol, port, timestamp, IP or AI predictions. Use independent, documented
lab scenario records or analyst review to replace **every** `null` with an
integer `0` (Normal) or `1` (Attack). Do not convert uncertain flows to
Normal merely to fill the template; investigate or exclude/recollect the
capture before research. The tool refuses duplicate UIDs, invalid Zeek logs,
oversized annotation templates, pre-existing outputs and output paths inside
the Git repository. It never overwrites the source log.

Before creating a manifest entry, validate the completed annotation against
the **same unchanged** raw log:

~~~powershell
py -3.12 scripts/prepare_zeek_annotations.py --log "$HOME/DA005-private/zeek-experiment/train/conn.log" --verify-labels "$HOME/DA005-private/zeek-experiment/train/labels.json"
~~~

Verification rejects missing/extra UIDs, `null`, booleans, strings,
non-binary labels, duplicate JSON keys, malformed JSON, oversized inputs
and mismatched raw-source SHA-256. It does **not** authenticate the labeler's
independence, scenario authorization or whether an Attack actually occurred.
The labels JSON contains UIDs and belongs in a private folder **outside**
the repository. The manifest still requires separate, truthful session IDs,
host-disjoint split assignments, label methods and private evidence references;
this helper neither creates those nor changes train/validation/test.

Each labels.json must include **every UID in its corresponding conn.log**
exactly once, with independently assigned binary integer labels (not booleans):

~~~json
{
  "source_sha256": "<same SHA-256 as corresponding conn.log>",
  "labels_by_uid": {
    "<actual Zeek UID for a normal flow>": 0,
    "<actual Zeek UID for an independently confirmed test scenario>": 1
  }
}
~~~

The placeholders are format illustrations only. Do not fabricate UIDs,
ground truth or digests. On Windows, calculate exact source hashes with
Get-FileHash -Algorithm SHA256 PATH_TO_CONN_LOG and use lowercase hex in JSON.

## Validate a private manifest without training (preflight)

After completing UID annotations and assigning host-disjoint splits in the
private manifest, run this **read-only** preflight first:

~~~powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --preflight
~~~

This command reuses the experiment's bounded manifest, SHA-256, annotation,
UID and host/session split checks, then prints JSON with aggregate per-split
Normal/Attack flow counts, host-group counts, session counts and small-sample
warnings. It **does not fit a model, score held-out test predictions, save
reports, generate alerts or contact a network**. Its output deliberately omits
private paths, UIDs, IPs, host names and label-reference strings. It refuses
incomplete labels and invalid splits rather than silently substituting values.

`structural_validation_passed=true` only means the provided files and
declared split structure passed software checks. It does **not** prove that
the VM network was Host-only, that an Attack occurred, that labels are true,
or that a model will converge. With fewer than two host groups in a split,
host-variability diagnostics cannot compare machines within that split.
Keep the untouched test partition sealed until the final planned experiment.
Use exactly one of `--preflight` and `--output`; the existing `--output`
research workflow remains unchanged.

## Optional all-capture declared-CIDR gate (offline, fail-closed)

The standalone scope checker can now also be applied to **every capture** in
the same private experiment manifest. Add one or more explicit `--cidr`
arguments (up to four canonical RFC1918 IPv4 networks, each /16 or narrower)
to **either** `--preflight` or `--output`. The check uses the original,
SHA-256-verified log bytes already loaded for the experiment; an out-of-scope
source or destination in **any** train, validation or test capture refuses
the entire operation before model fitting or report creation.

~~~powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --cidr "192.168.56.0/24" --preflight
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --cidr "192.168.56.0/24" --output "$HOME/DA005-private/zeek-experiment/scoped-report.json"
~~~

The CIDR above is illustrative; use the **actual independently verified**
VMware Host-only network(s). Do not expand scope to conceal unexpected
endpoints. The CLI remains backward-compatible when `--cidr` is omitted:
`declared_scope_screened=false` and
`all_endpoints_within_declared_scope=null` explicitly mean **not checked**.
When requested and successful, both fields become `true`; they assert
address membership only, **not** physical network isolation, authorization,
log authenticity, label correctness or AI detection. No CIDR/IP/UID is added
to the aggregate preflight or experiment JSON. This is an opt-in research
safety gate, not a network connection or live traffic control.

## Execute on Windows (Python 3.12.9)

From the repository root after installing requirements.txt:

~~~powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --output "$HOME/DA005-private/zeek-experiment/first-report.json"
~~~

Output must be a **new** JSON file inside the private manifest directory;
existing reports are never overwritten. The CLI reads only local files,
refuses absolute/traversal/symlink escapes in input paths, caps each Zeek log
at 15 MiB, each annotation at 2 MiB, manifest at 256 KiB, 3–30 captures
and 30,000 total flows. It rejects duplicate JSON keys, mismatched hashes,
missing/extra UID labels and cross-split host reuse. Invalid inputs do not
create reports. It does not infer labels or auto-select train/test splits.

## Descriptive probability quality (report v2)

The offline report also includes `validation_probability_diagnostics` and
`test_probability_diagnostics`, calculated from the corresponding split's
predicted Attack probabilities and independently supplied labels. Each contains
the **Brier score** (mean squared probabilistic error, lower is better), a
five-bin **Expected Calibration Error** (ECE, lower is better), prevalence,
sample size and fixed-width reliability bins (counts, mean predicted Attack
probability, observed Attack frequency). Empty bins have `null` averages;
the rightmost bin includes probability 1.0. A `small_sample_warning` is raised
for fewer than 100 flows or any occupied bin containing fewer than 20 flows.

These are **descriptive diagnostics, not probability calibration**. ECE depends
on binning and sample size; good Brier/ECE on a tiny or shifted dataset does not
establish reliable deployment probabilities. The validation threshold is still
chosen exclusively by validation F1 and false-positive tie-breaking, without
using these diagnostics. The held-out test diagnostics are computed **once,
after model/threshold selection** and must not be used to retune or recalibrate
the model. Report v2 preserves the previous `validation_metrics`,
`test_metrics` and provenance fields. It contains no raw IP/UID or
label-reference strings, but **aggregated bins can still reveal information
about very small groups**; keep experiment reports private.

## Flow-level rate uncertainty (report v3)

Report v3 retains all v2 fields and adds `validation_detection_uncertainty`
and `test_detection_uncertainty`. Each contains **95% Wilson score
intervals** for Attack Precision (TP / (TP + FP)), Attack Recall
(TP / (TP + FN)) and False Positive Rate (FP / (FP + TN)), with explicit
numerator/denominator counts. If the denominator is zero, the estimate
and bounds are JSON `null` (not a fabricated zero). A small-denominator
warning is raised if any of the three denominators is below 30.

**Scientific limitation:** These are *descriptive flow-level* binomial
intervals that assume independent flows. Multiple flows from the same
machine, session or scenario are often correlated, so these intervals can
be **too narrow** and are not host-cluster-adjusted confidence intervals.
Host-disjoint train/validation/test prevents some leakage but does not
make flows within a split independent. Do not claim statistically reliable
real-world detection from these bounds alone. With genuine multi-host
captures, report host/scenario-level variability separately. Held-out
test intervals are computed only after model and threshold selection,
never used for tuning. Synthetic CI results remain non-scientific.

The report includes SHA-256 source hashes, train/validation/test support,
confusion counts, Precision/Recall/F1/FPR and validation-selected threshold.
It intentionally excludes raw IPs, UIDs and label-reference strings. The
report is unsigned; hashes do not prove the truth of labels; the Logistic
Regression probabilities are not calibrated. Do not treat tiny sample
scores as deployable detection performance. Preserve experiment protocol,
original files and final test result separately; do not repeatedly tune on test.

Synthetic-only developer regression:

~~~powershell
py -3.12 -m pytest -q tests/test_zeek_lab_cli.py
~~~

Next: collect genuine independently labeled captures, assess calibration,
false positives and host/scenario shift before AI-to-SOC alert integration.

## Host-group variability (report v4)

Report v4 retains the v3 Wilson flow-level diagnostics and adds
`validation_host_variability` and `test_host_variability` at the
**fixed, validation-selected threshold**. Each section contains per-group
TP/FP/TN/FN, support, Attack Precision/Recall/FPR and unweighted
across-group min/max/mean of each defined rate. Undefined denominators are
JSON `null`, not zero. A single host group or a group with fewer than
30 flows triggers an explicit warning. The anonymous group numbers are
local to each report and do not identify machines across reports; raw
host-group names, UIDs, IP addresses and label references are omitted.

The `host_group` field is **declared by the operator**, not authenticated.
The report does not verify that host groups are genuinely independent or
that scenario labels are correct. Group means and ranges are descriptive,
not cluster-adjusted confidence intervals; they may be unstable when
groups have different attack prevalence, tiny supports or missing classes.
With only one host group in a split, there is no within-split host
variation to estimate. Do not interpret synthetic CI fixtures as lab
measurements. The test section is computed once after fitting and
validation-only threshold selection; never use test group variability to
choose thresholds, model parameters or collection scenarios.

Keep reports in the private experiment directory. Even aggregated
small-group counts may reveal sensitive details when combined with
external lab notebooks. Record genuine host/scenario provenance and
isolation evidence separately on the student Windows/VMware environment.


## Optional private held-out prediction trace (research, not automated SOC)

After **pre-registering** host-disjoint train/validation/test splits and verifying
independent labels, the experiment can produce a **separate, opt-in private
test-flow trace** instead of the aggregate report. It fits the same train-only
Logistic Regression and validation-selected threshold; test labels do **not**
influence fitting, threshold choice or predicted probabilities.

~~~powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --cidr "192.168.56.0/24" --trace-output "$HOME/DA005-private/zeek-experiment/private-heldout-trace.json"
~~~

The output is a **new, exclusive JSON file** within the private manifest
directory, outside the Git repository. It contains the existing aggregate
research report plus `private_test_trace` v1: for each held-out test flow,
the original source SHA-256, Zeek UID, model Attack probability, fixed-threshold
binary prediction, operator-supplied label and TP/FP/TN/FN outcome. It does not
include raw IP addresses or private label-reference strings. UIDs and per-flow
labels remain sensitive; **never upload this trace to public GitHub**.
Join UID and source SHA to the original privately held conn.log for manual
analyst review. The trace does not create SOC cases, deploy a model, verify
ground truth, run network traffic or produce live alerts.

`--trace-output`, `--output` and `--preflight` are mutually exclusive.
Existing aggregate reports remain unchanged and contain no test-flow UIDs.
The trace is a **one-time held-out analysis**: do not iterate model choices
based on its false positives/false negatives and then report the same test
set as untouched. For further tuning, collect a fresh independently labeled
holdout. Synthetic CI fixtures demonstrate only the software contract.

## Blue Team UI: read-only private held-out prediction review

After running the **existing** offline experiment with `--trace-output`, start the local
Streamlit app (`py -3.12 -m streamlit run app.py`) and navigate to **Cyber Lab · Blue Team**.
Upload one of the original **held-out test** Zeek `conn.log` files, then optionally upload
the private trace JSON in the research review section. Keep both files outside GitHub.

The UI checks the original log SHA-256, exact UID coverage for that log, the
private trace's declared schema, validation-selected threshold, probability/
verdict consistency, unique SHA/UID keys and confusion totals against the
operator-supplied labels.
The reviewer also recomputes the reported held-out Precision, Recall, F1 and
false-positive rate from those trace confusion counts and rejects missing,
non-numeric or inconsistent rates (including zero-denominator cases). This
also recomputes the held-out 95% Wilson interval counts, estimates, bounds
and small-denominator warning from the same confusion matrix, rejecting
missing, modified or malformed uncertainty diagnostics (report v4/v5/v6).
These are descriptive **flow-level** intervals, not host/session-adjusted
confidence intervals. The check establishes internal arithmetic only; an
attacker who rewrites the trace and all derived metrics consistently can still
forge a self-consistent report. It shows a **read-only**, label-free list of up to 500
research Attack candidates and their actual Zeek IP/timestamps, sorted by
research probability. The trace may include other test captures; this view
does **not** verify their original bytes. Uploading a trace neither fits/loads
a model nor writes alerts, SOC cases, database rows or network traffic.

A passing check only establishes **internal consistency of supplied files**.
It cannot authenticate who trained the model, whether labels are correct, or
whether VMware Host-only was truly isolated. It is NOT live detection and
must not be presented as a deployed AI alert queue. The separate manual
`Unclassified` case action still requires explicit operator confirmation and
does not import a research AI verdict or score. Do not select thresholds or
retrain using the untouched held-out test trace.


## Analyst-confirmed research candidate to local SOC case (offline only)

On the **Cyber Lab · Blue Team** page, load the original held-out test
`conn.log` and the private `--trace-output` JSON together. The read-only
trace review must pass SHA-256, UID coverage, threshold and confusion-count
checks before any candidate is selectable. The analyst can then explicitly
select a predicted-Attack candidate among the **first 500 Zeek rows**, tick
a consent checkbox and press **Mở hồ sơ nghiên cứu Unclassified**.

Only this deliberate click calls `create_research_candidate_case`. The server
revalidates the entire trace and source bytes, verifies that the chosen row is
a predicted-Attack candidate and atomically creates a **New / Unclassified**
case in `runtime/cyber_lab_cases.sqlite3`. Confidence remains null.
The initial audit note records source SHA-256, private trace SHA-256, Zeek UID,
research-only probability and locked validation threshold; operator-supplied
ground-truth labels are **not** copied into the case. The typed Zeek export
continues to require the original source bytes and snapshot consistency.
Dataset Mode and its SQLite store remain untouched.

This is **manual analyst triage of a research hypothesis**, not an AI-to-SOC
automatic alert, authenticated attack, deployed model or real-time detection.
The source file, trace, SQLite and research note are all mutable and not
forensic-grade. Repeated explicit clicks for the same original source SHA-256 and Zeek
UID reuse the first research case (including its original audit note), even if
a later valid research trace changes its threshold. The lookup and insert are
atomic in SQLite, and this is **not** an authentication mechanism. Distinct
source files with the same UID can create distinct research cases; ordinary
manual cases still allow duplicates. Keep private traces/logs/cases outside public GitHub and
do not tune the held-out test based on this review. The student must verify
the workflow on Windows with independently annotated, authorized VMware
Host-only evidence; synthetic CI does not replace that acceptance test.

Developer regression: `py -3.12 -m pytest -q tests/test_zeek_research_triage.py`.


## Private trace source-set consistency (28/10/2026)

The read-only Blue Team private trace reviewer now rejects a report unless its
held-out `provenance.test.source_sha256` list matches **exactly** the source
SHA-256 set in the private per-flow trace and its declared test flow count
matches the number of trace rows. The report and trace feature schema versions
must also agree with the supported Zeek feature contract. This prevents a
self-consistent trace for a different test source from silently appearing under
an unrelated experiment's aggregate provenance. Existing private trace files
created by the official v4 experiment CLI already contain these fields.

This is **internal consistency only**: the JSON, labels, model-training claims,
source collection context and physical Host-only isolation are not
cryptographically authenticated. The reviewer still checks original bytes and
UIDs for only the supplied log, not other test captures. Do not infer real
attack detection or operational alerts from this check.


## Cross-capture normalized flow overlap guard (28/10/2026)

The offline experiment's dataset builder now rejects reuse of the exact
normalized Zeek identity `(uid, event_time_utc, src_ip, src_port, dst_ip,
dst_port, proto)` **between any two declared captures**, even when their
raw log bytes have different SHA-256 values (for example, due to an extra
header comment). The same identity contract is shared with the existing
NEW-log TRAIN/VALIDATION/TEST partition-exclusion screen. The check happens
before model fitting and applies to preflight, evaluation, and private model
export. Failed validation must not create an experiment report.

This is a conservative exact-identity screen only. Rewritten UIDs, times or
endpoints can evade it, and a legitimate repeated UID at a different event
time is not automatically rejected. It cannot authenticate host/session
provenance, ground-truth annotations, physical VMware isolation or the
completeness of the declared capture history. Keep independently pinned
original captures and labels, and never tune using held-out TEST results.


## Optional strict annotation byte pinning before preflight and fitting (28/10/2026)

The legacy manifest v1 checks each `conn.log` against its `source_sha256`
and checks that each annotation declares the same source hash. This does **not**
detect a subsequently edited `labels_by_uid` map when its source hash stays
unchanged. For an independently frozen experiment, add `labels_sha256`
(lowercase, 64 hex characters) to **each** capture object. Its value is the
SHA-256 of the **complete raw labels.json bytes**, not of `conn.log`, a
canonicalized JSON object, or the source hash stored inside labels.json.

On Windows, calculate each digest before running the experiment:

~~~powershell
(Get-FileHash -Algorithm SHA256 "$HOME/DA005-private/zeek-experiment/train/labels.json").Hash.ToLowerInvariant()
~~~

Repeat for validation and test; record these digests in a separate private
research notebook before any model evaluation. Then add each digest to its
corresponding manifest entry, for example:

~~~json
"labels_sha256": "<independently recorded lowercase SHA-256 of labels.json>"
~~~

Run the same opt-in gate for both the read-only preflight and the final
offline experiment:

~~~powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --require-label-sha256 --preflight
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --require-label-sha256 --output "$HOME/DA005-private/zeek-experiment/pinned-report.json"
~~~

With `--require-label-sha256`, **every** capture must have a valid
`labels_sha256` and every annotation must match its exact bytes before
fitting, scoring or writing a report. A supplied pin is always checked, even
without the flag; the flag prevents a partially pinned manifest from being
accepted. Existing v1 manifests and CLI commands remain compatible without
the flag. Aggregate reports expose `all_annotation_sha256_pins_required`
and `annotation_chain_verified=false`; preflight also retains
`label_truth_verified=false`. The pin flag is an integrity control only.
An operator can alter labels and re-pin the digest; it **does not** prove
blind reviewer independence, adjudication-chain consistency, authentic
attack ground truth, Host-only isolation, or freedom from test leakage.
For independently adjudicated labels, run
`scripts/verify_zeek_final_labels.py` with five independently recorded
hashes before constructing the frozen experiment manifest. Never commit
private annotations, hashes linked to sensitive captures, or reports.


## Optional manifest-wide Zeek telemetry quality screen (29/10/2026)

The offline research CLI supports an **explicit opt-in** quality gate across
**every** pinned capture in TRAIN, VALIDATION and TEST, using the existing
read-only `inspect_zeek_telemetry_quality` contract. The flag requires an
explicit private RFC1918 `--cidr` (repeat for each approved subnet).
A valid manifest checksum alone does not establish Host-only isolation.

Run private preflight **before** training or selecting thresholds:

```powershell
py -3.12 scripts/evaluate_zeek_lab.py `
  --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" `
  --require-label-sha256 `
  --require-telemetry-quality `
  --cidr "192.168.56.0/24" `
  --preflight
```

Once independently approved, repeat the same flags with `--output` for a
new private aggregate report or `--trace-output` for a new private test trace.
The optional `telemetry_quality` section aggregates flow counts, fixed
protocol buckets, six optional-field missing-value counts, timestamp-order
violations and warning frequencies **per split**. It contains no raw UID,
host/session ID, IP, port, path or free-text service. Existing CLI modes,
manifest schema and reports are unchanged **without** this opt-in.

Malformed/changed bytes, out-of-scope endpoints, duplicate UIDs and invalid
feature projections fail closed before model fitting. Short captures, missing
optional measurements and out-of-order timestamps are **descriptive warnings**,
not automatic exclusions, imputations, attack labels or detection-latency
measurements. All captured inputs remain operator supplied; this screen does
not independently verify physical isolation, provenance, ground truth, or
real-world AI accuracy. No live network access or Red Team action occurs.

Synthetic-only regression: `py -3.12 -m pytest -q tests/test_zeek_lab_cli.py`.
The students must separately collect authorized Host-only logs, record original
SHA-256 and isolation evidence, and retain independent annotations/holdout.


## Optional UID-independent cross-split overlap screen (29/10/2026)

The existing research input guard rejects byte-identical logs and reused normalized
UID/time/five-tuples. A regenerated Zeek log can change UIDs without changing
an event's timestamp and five-tuple. For an additional conservative offline
check, append `--require-uid-independent-overlap` to either `--preflight`,
`--output` or `--trace-output` in `scripts/evaluate_zeek_lab.py`.

The opt-in compares normalized event timestamp, source/destination IP and port,
and protocol across TRAIN, VALIDATION and TEST, deliberately excluding UID.
A cross-split match refuses the experiment **before model fitting or report
creation**, even if each file's SHA-256 and UID differ. A passing report adds
only an aggregate `uid_independent_overlap_screen` with the number of screened
flows and zero cross-split matches; no raw addresses, UIDs or timestamps are
exported. Without the flag, the existing CLI output and behavior are unchanged.

This exact screen is conservative: distinct connections can share a timestamp
and five-tuple, especially with coarse timestamps, so a rejection requires
private analyst investigation rather than rewriting timestamps or hashes to
force a pass. Conversely, changing timestamps/ports can evade this screen.
It cannot authenticate capture independence, operator-assigned host groups,
labels, authorization or VMware Host-only isolation. Never tune TEST or claim
real detection accuracy from synthetic fixtures.


## One-switch strict offline input gates (29/10/2026)

For an independently prepared **private** Zeek research manifest, the new
`--strict-input-gates` option combines the three existing opt-in checks:
`--require-label-sha256`, `--require-telemetry-quality`, and
`--require-uid-independent-overlap`. It requires at least one explicit
`--cidr` for the operator-declared Host-only lab scope. Every capture must
have a separately recorded `labels_sha256` and pinned `source_sha256`.
The exact same checks apply to `--preflight`, `--output`, and
`--trace-output`; no network capture or active Red Team action is enabled.

Run **preflight first** on Windows 11 PowerShell:

```powershell
py -3.12 scripts/evaluate_zeek_lab.py `
  --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" `
  --cidr "192.168.56.0/24" `
  --strict-input-gates `
  --preflight
```

Use the actual independently checked Host-only CIDR, not the example unless it
matches the lab. After reviewing the private preflight and freezing labels,
replace `--preflight` with `--output "$HOME/DA005-private/zeek-experiment/strict-report.json"`
(or a new private `--trace-output` path) without dropping the flags.
Outputs retain the existing aggregate quality, label-pin and overlap fields;
legacy commands and output schemas are unchanged when the flag is omitted.

This is a **convenience safety gate, not a scientific certificate**: a
conservative exact timestamp/five-tuple collision can reject independent
flows; a clean result cannot establish physical isolation, authentic capture,
independent annotation, host/session provenance, ground-truth accuracy or
operational attack detection. Do not edit evidence to force a pass. Keep
original PCAP, Zeek logs, independent checksums and annotation decisions
outside the public repository. Regression tests use synthetic fixtures only.


## Optional independent manifest byte pin (29/10/2026)

The existing report records `input_manifest_sha256`, but that hash is calculated
from the manifest **at evaluation time**. It cannot reveal that someone changed
split assignments, session/host declarations or annotation references after
the analyst reviewed preflight. The optional
`--expected-manifest-sha256 <64 lowercase hex>` checks the **exact manifest
JSON bytes** against a separately recorded digest *before* parsing inputs,
training or creating a report. The option works with `--preflight`,
`--output` and private `--trace-output`, and may be combined with
`--strict-input-gates`. Without the option, CLI behavior and report schema
remain unchanged. With it, the aggregate result includes
`"manifest_sha256_pin_verified": true` (no manifest contents or private
identifiers are exported).

After preparing the manifest and reviewing the intended TRAIN, VALIDATION
and untouched TEST assignments, record the digest in an **independent private
lab notebook** (not in the manifest itself):

```powershell
$manifest = "$HOME/DA005-private/zeek-experiment/manifest.json"
$pin = (Get-FileHash -Algorithm SHA256 $manifest).Hash.ToLowerInvariant()
$pin # Record this value outside the repository and preserve the original manifest.
```

Use that *previously recorded* value for both preflight and final evaluation:

```powershell
py -3.12 scripts/evaluate_zeek_lab.py `
  --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" `
  --expected-manifest-sha256 "<PREVIOUSLY_RECORDED_LOWERCASE_SHA256>" `
  --cidr "<ACTUAL_HOST_ONLY_CIDR>" `
  --strict-input-gates `
  --preflight
```

After analyst approval, repeat the **same pin and flags**, replacing
`--preflight` with a **new** private `--output` report path (or
`--trace-output` for a private held-out trace). If any manifest byte changes
(including whitespace), the old pin fails; investigate and document the
change instead of silently replacing the recorded digest. A changed log or
label file remains subject to its own independent SHA-256 pin.

This is a byte-consistency control, **not** a digital signature, immutable
timestamp, proof of preregistration, physical Host-only isolation, independent
ground truth, genuine capture, or model validity. Anyone who can replace both
the manifest and the separately recorded pin can bypass it. The test fixture
and CI results are synthetic and do not substitute for student-run Windows/
VMware evidence or measured attack-detection performance.


## Optional strict Zeek ASCII header typing (29/10/2026)

Use `--require-zeek-types` with `--cidr` for **both** preflight and final
report when the private TRAIN/VALIDATION/TEST sources are real Zeek ASCII
`conn.log` files. This checks `#fields` and `#types` for all declared
captures before model fitting; missing or incompatible declarations fail.
The flag is deliberately independent of `--strict-input-gates` to preserve
existing synthetic/minimal fixtures. It does not authenticate a capture,
independent labels, physical Host-only isolation or a real attack.


## Optional manifest-wide Zeek connection-start UTC window (29/10/2026)

The pinned single-log quality CLI supports paired UTC event-start bounds. The
experiment CLI now also accepts `--event-start-utc` and `--event-end-utc`
**together**, in exact `YYYY-MM-DDTHH:MM:SSZ` format, to screen **every**
TRAIN/VALIDATION/TEST `conn.log` before fitting or writing a report. These
are inclusive bounds for Zeek **connection-start `ts`**, not a live-capture
clock or end-of-connection guarantee. A missing/reversed/malformed bound, or
one flow outside the window, refuses the entire experiment. `--cidr` is
required. The report only records a boolean and aggregate quality counts;
it does not publish operator-declared bounds, raw IPs or UIDs. Without these
flags the existing CLI and model evaluation remain unchanged. This gate is
independent of `--strict-input-gates`.

Record the experiment's approved UTC window and independent PCAP/log hashes
in a private notebook **before** running the tool. For a single coherent
experiment window covering all partitions:

```powershell
py -3.12 scripts/evaluate_zeek_lab.py `
  --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" `
  --expected-manifest-sha256 "<PREVIOUSLY_RECORDED_SHA256>" `
  --cidr "<ACTUAL_HOST_ONLY_CIDR>" `
  --strict-input-gates `
  --event-start-utc "2026-10-29T01:00:00Z" `
  --event-end-utc "2026-10-29T03:00:00Z" `
  --preflight
```

Replace the example bounds with independently documented actual UTC times;
use the **same** bounds for a subsequent private `--output` or
`--trace-output` run. If TRAIN, VALIDATION and TEST were captured on
different days, a single wide bound is weak evidence; keep per-session
windows separately in the lab notebook and do not infer time independence.
A valid Zeek timestamp inside an operator-entered window cannot authenticate
clock accuracy, Host-only isolation, ground-truth labels or detection timing.
All automated regression fixtures are synthetic, not student VMware evidence.


## Small-host disclosure guard for baseline aggregate report v5 (29/10/2026)

The separate baseline report previously exposed anonymous per-host confusion
cells and rate ranges even for groups containing one or two flows. This could
bypass the suppression in the port-feature ablation report when both reports
were generated from the same private manifest. **Baseline aggregate report v5**
now explicitly opts into the existing `suppress_small_groups=True` policy for
both VALIDATION and TEST. If **any** operator-declared host group in a split
contains fewer than 30 flows, all per-group rows and rate ranges for that
split are withheld (`groups: []`, `rate_ranges: null`,
`all_group_counts_suppressed: true`). Group count, warning flags and overall
confusion/uncertainty/probability diagnostics remain available. When every
group contains at least 30 flows, anonymous per-group summaries remain visible.

This changes the aggregate report schema version from **4 to 5**; readers must
accept the new suppression fields and nullable `rate_ranges`. The generic
host summarizer still defaults to its prior behavior for other callers; the
separate **explicitly private** test-flow trace still contains sensitive
per-flow records and must never be shared publicly. This is not differential
privacy, forensic authentication, independently verified ground truth or
scientific evidence of attack detection. Other aggregate fields, train-only
fitting, validation-only threshold selection and official UNSW-NB15 benchmark
are unchanged. CI fixtures do not replace the student's Windows/VMware lab.


### Private trace reviewer compatibility (v4/v5)

The read-only `review_private_zeek_trace` contract accepts both existing
baseline report **v4** and the new redacted baseline **v5**, while retaining
the same exact private trace v1, source/UID coverage, SHA-256, probability,
threshold and confusion checks. Other report versions are refused. The
private trace still contains sensitive per-flow evidence and must not be
uploaded to GitHub. This is a compatibility check, not independent model or
label authentication.

## Rechecking flattened research provenance before model fitting (31/10/2026)

The public `LabeledLabDataset` dataclass can be edited after the original
`build_labeled_lab_dataset` raw-log checks. The offline baseline's shared
`_validate_dataset` now also rejects repeated `(source_sha256, uid)` rows,
inconsistent per-source session/host/label-method/reference declarations, and
a session claimed by multiple sources/hosts. This guard is shared by the
data-only model export and port-feature ablation entrypoints. Multiple distinct
sessions on the **same host within one split** remain permitted. It does not
reconstruct original Zeek bytes, authenticate annotations, prove semantic flow
uniqueness across different source hashes, or validate physical Host-only
isolation. The aggregate baseline report v5 and UNSW-NB15 benchmark are
unchanged. Synthetic tests are software regressions, not student lab metrics.

Run `py -3.12 -m pytest -q tests/test_zeek_offline_baseline.py` on Windows
after this PR is merged; preserve the independently pinned original private
logs and annotations for actual experiments.


## Optional TRAIN-to-VALIDATION feature-shift preflight (31/10/2026)

Before fitting a model, run a read-only aggregate comparison of the fixed Zeek
v1 feature schema on TRAIN versus VALIDATION:

~~~powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --preflight --feature-shift
~~~

The optional `feature_shift_diagnostics` JSON reports per-feature missing
counts in both partitions, previously unseen nonmissing validation categories
for `proto` and `service`, and validation numeric observations outside the
measured TRAIN minimum/maximum (without disclosing those ranges). No raw
categories, ports, IPs, UIDs, host names or source values are exported. The
held-out TEST **features are not inspected by this diagnostic**, and no model
is fitted or threshold chosen. Existing preflight manifest validation still
reads the declared TEST labels to verify coverage and class balance; do not
interpret this option as sealing the entire manifest reader.

This is an **indicator of possible schema/distribution mismatch**, not a
statistical hypothesis test, a measure of attack detection or evidence of
ground-truth independence. A validation value outside the observed training
range can be legitimate; tiny training samples often exaggerate this effect.
Missing counts should be interpreted relative to the reported partition
sizes. Never use TEST to revise feature engineering, thresholds or the
pre-registered evaluation protocol. This flag is deliberately rejected in
`--output`, `--trace-output` and `--port-ablation-output` modes, preserving
the existing model and official UNSW-NB15 benchmark behavior. The diagnostics
are intended for private research notes, not public lab evidence.

Synthetic regression only:
`py -3.12 -m pytest -q tests/test_zeek_feature_shift.py`.


## Optional TRAIN/VALIDATION host-label confounding preflight (31/10/2026)

Use the new **read-only**, opt-in label-group diagnostic after obtaining a
private, independently pinned and annotated manifest:

```powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --preflight --label-group-screen
```

`label_group_diagnostics` aggregates the number of operator-declared host
groups and sessions containing both Normal and Attack labels, only Normal,
or only Attack; it also counts how many declared host groups contain each
class. The diagnostic now also reports session-level class coverage, flags
sessions that are all single-class even when their shared host has both
classes, and warns when a class occurs in just one declared session. It
flags one-to-one host/session nesting (one session per host), where the
operator cannot distinguish host effects from session effects in this
partition. The existing host-level warnings remain unchanged. These are
**warnings**, not automatic reasons to relabel or discard a capture.

The diagnostic reads **only TRAIN and VALIDATION labels plus host/session
declarations**, not feature values or held-out TEST labels/features. The
*existing manifest preflight* still reads TEST annotations for structural
validation and class counts. No host/session names, UIDs, IPs, class-by-host
flow counts or individual evidence references are emitted. Aggregate counts
are descriptive, not differential privacy. It is deliberately refused with
`--output`, `--trace-output` or `--port-ablation-output`, so historical
model evaluation is unchanged. A warning is not proof of leakage, and an
absence of warnings does not prove generalization or ground-truth validity.
Operator declarations and network isolation still require independent review.

Run synthetic-only regressions:
`py -3.12 -m pytest -q tests/test_zeek_label_group_screen.py`.


### TRAIN/VALIDATION class-flow dominance diagnostic (31/10/2026)

The existing `--preflight --label-group-screen` also reports four
`*_max_*_flow_share` fractions (Normal/Attack by host group/session).
For each class, the fraction is the largest number of class-labeled flows
from one declared group divided by all flows of that class in the same
TRAIN or VALIDATION split. It is rounded to four decimals in JSON. When
there are at least **10 flows of that class**, at least **two declared
groups** and one group contributes **80% or more**, a fixed
`<split>:<normal|attack>_flows_dominated_by_one_<host_group|session>`
warning is emitted. The 80% rule is an exploratory screen, not a learned
threshold, hypothesis test, independent-sample-size estimate, or proof of
model shortcut learning. Small classes and one-group partitions retain
their existing warnings; no dominance warning does **not** imply safe
generalization. Do not change capture labels or held-out TEST after
reading these diagnostics. Group identifiers and per-group flow counts
are never included in the report. The diagnostic remains read-only and
uses TRAIN/VALIDATION only; the broader manifest preflight still checks
TEST structure and class counts.

## Session-level variability in offline baseline report v6 (31/10/2026)

The private, offline Zeek baseline aggregate report v6 adds
`validation_session_variability` and `test_session_variability` at the
**same validation-selected fixed threshold** as the existing host variability.
The new summaries group independently supplied labels and model predictions
by operator-declared `session_id`, not `host_group`, and reuse the
same confusion counts, undefined-rate `null` semantics and small-group
privacy suppression. If any session contains fewer than 30 flows, **all**
per-session confusion rows and rate ranges in that split are suppressed.
Only group count, suppression and single/small-group warnings remain.
The held-out TEST summary is descriptive and must never guide retuning.

This reveals potential instability across sessions even when multiple sessions
belong to one host, but sessions are not automatically independent statistical
units. It does **not** authenticate session declarations, verify attack labels,
measure operational SOC latency or estimate cluster-adjusted uncertainty.
Existing host summaries and official UNSW-NB15 metrics are unchanged.
The read-only private trace reviewer accepts report v4/v5/v6; private trace
schema remains v1. Synthetic CI is not VMware evidence.


## Read-only all-original capture verification before SOC research review

The single-log Streamlit held-out reviewer verifies one supplied TEST `conn.log`
against a private trace; other TEST sources and TRAIN/VALIDATION source bytes
remain unverified in that view. For an offline, **stronger consistency check**
with all original capture files available, run from the repository root:

~~~powershell
py -3.12 scripts/verify_zeek_original_capture_chain.py --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --trace "$HOME/DA005-private/zeek-experiment/private-heldout-trace.json" --require-label-sha256
~~~

The optional `--require-label-sha256` switch requires each manifest capture
to include its separately recorded `labels_sha256`; omit it for older
manifests, but then annotation-file bytes are not independently pinned.
The trace must be a regular file **inside the private manifest directory**.
The verifier re-reads the bounded original TRAIN/VALIDATION/TEST Zeek logs
and annotation files using the existing manifest loader, checks their SHA-256
and split/UID contracts, checks the report's manifest digest and exact
per-split aggregate provenance, and compares every TEST UID/label to its
original annotation. It also runs the existing read-only per-source trace
review for **every TEST capture**, not just the one selected in the UI.

On success the CLI prints only fixed aggregate counts and explicit
`false` flags for unverified claims; it does **not** print IP addresses,
UIDs, host names, local paths, annotation references or per-flow labels.
On failure it returns a nonzero exit status. It never writes a report,
trains a model, opens a SOC case, connects to a network or generates traffic.
This additional verification is **not** independent proof of capture
authenticity, annotation correctness, model training history, host-only
isolation, or real attack detection. A malicious actor with control of all
originals and the manifest could still create a self-consistent false record.
Keep the original private data and independent lab notes outside GitHub.

## Optional deterministic replay of held-out Zeek model scores

After generating a **private** v6 trace with `--trace-output`, the
read-only `scripts/verify_zeek_original_capture_chain.py` can verify every
original TRAIN/VALIDATION/TEST Zeek capture and operator UID annotation. For
an additional, slower scientific consistency check, enable model replay:

~~~powershell
py -3.12 scripts/verify_zeek_original_capture_chain.py `
  --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" `
  --trace "$HOME/DA005-private/zeek-experiment/trace.json" `
  --require-label-sha256 `
  --recompute-model-predictions
~~~

The opt-in flag refits the existing Zeek-only Logistic Regression baseline
from original TRAIN data, selects its threshold on VALIDATION and compares
the reported validation/test metrics and per-UID held-out TEST probabilities
to a fresh inference pass (absolute probability tolerance `1e-8`). It
requires the current v6 research trace, original files and the same
research implementation/dependency environment. Older trace formats remain
supported by the default source-consistency verifier, but not by this
recomputation mode. A mismatch refuses verification; the tool does not
overwrite source files, reports, models or SQLite.

The aggregate JSON output sets `model_predictions_recomputed=true` only
when the fresh fit and score comparison succeeded. It intentionally excludes
UIDs, IPs, labels and source paths. Reproduction is not independent proof of
ground-truth correctness, data acquisition, model authorship, physical
VMware Host-only isolation or live attack detection. Preserve the exact
dependency versions and independent lab evidence privately.


## Strict split-annotation byte pins for NEW-log labeled evaluation (01/11/2026)

The read-only `scripts/evaluate_zeek_new_log_labels.py` now **requires**
`labels_sha256` for every original TRAIN/VALIDATION/TEST capture in the
private manifest. It rechecks the independently supplied manifest digest
inside the original-capture loader and refuses changed annotation bytes
even when the NEW-log annotation and its own SHA-256 remain valid.

For each declared capture, calculate the raw `labels.json` SHA-256 with
`Get-FileHash -Algorithm SHA256` on Windows and record it independently.
Place the lowercase digest in that capture's `labels_sha256` manifest field,
then record the new manifest SHA-256 and bind the trusted Zeek research model
to that manifest **before** evaluating a genuinely NEW capture. An old
manifest lacking any split annotation pin now fails closed in this evaluation
CLI; the general research-training CLI's separate opt-in flag is unchanged.

This protects declared annotation-byte consistency, **not** annotation
authenticity, independently adjudicated labels, complete capture history,
host/session independence, VMware isolation or real attack detection.
Do not change a historical manifest/model merely to make a failed evaluation
pass; preserve originals and create a separately documented experiment.
Regression: `py -3.12 -m pytest -q tests/test_zeek_new_log_evaluation.py`.
