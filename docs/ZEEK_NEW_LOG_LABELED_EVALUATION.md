# DA005 — Private NEW-log operator-labeled evaluation (offline only)

This optional Blue Team research step evaluates fixed, recomputed predictions
on a NEW operator-owned Zeek conn.log against a separate per-UID binary
annotation file. It is not a live detector, verified attack label, automated
SOC alert or independent scientific benchmark. No model is fitted and the
validation-selected threshold is never changed.

## Required private evidence on Windows

Keep outside Git (for example $HOME/DA005-private): the original Zeek model JSON,
pre-registered experiment manifest and ALL original TRAIN/VALIDATION/TEST
captures/annotations, an authorized NEW conn.log, its saved research prediction
report, and a completed annotation JSON for the NEW log. Preserve separately
recorded SHA-256 values for model, manifest, NEW log and NEW annotations.
The report is verified by complete re-scoring, not trusted as supplied.

First generate a template with null labels, then independently annotate
every UID using documented, authorized scenario/analyst evidence:

~~~powershell
py -3.12 scripts/prepare_zeek_annotations.py --log "$HOME/DA005-private/new-capture/conn.log" --output "$HOME/DA005-private/new-capture/new-labels.json"
~~~

Do not invent labels. Record the annotator, capture session, scenario timing,
VMware Host-only network settings and Zeek version separately. Verify all
annotations are 0/1 and that the source digest matches the original bytes:

~~~powershell
py -3.12 scripts/prepare_zeek_annotations.py --log "$HOME/DA005-private/new-capture/conn.log" --verify-labels "$HOME/DA005-private/new-capture/new-labels.json"
Get-FileHash "$HOME/DA005-private/new-capture/new-labels.json" -Algorithm SHA256
~~~

Then run the read-only evaluation with independently recorded hashes and the
actual owned Host-only CIDR (the subnet below is illustrative):

~~~powershell
py -3.12 scripts/evaluate_zeek_new_log_labels.py --model "$HOME/DA005-private/zeek-experiment/model.json" --expected-model-sha256 "<MODEL_SHA256>" --manifest "$HOME/DA005-private/zeek-experiment/manifest.json" --expected-manifest-sha256 "<MANIFEST_SHA256>" --log "$HOME/DA005-private/new-capture/conn.log" --expected-log-sha256 "<NEW_LOG_SHA256>" --report "$HOME/DA005-private/new-capture/new-predictions.json" --annotations "$HOME/DA005-private/new-capture/new-labels.json" --expected-annotations-sha256 "<NEW_ANNOTATIONS_SHA256>" --cidr "192.168.56.0/24"
~~~

The command prints only aggregate counts and metrics to stdout: TP/FP/TN/FN,
attack precision, recall, F1, false-positive rate, and descriptive flow-level
Wilson intervals. Undefined denominators yield JSON null, not fabricated zero.
No source IP, UID, individual label, private path or case is printed. Redirect
stdout to a private evidence file only if required.

It refuses altered or malformed report/annotations, duplicate keys, missing
or extra UIDs, bool/nonbinary labels, mismatched independent hashes, invalid
scope, exact-byte TRAIN/VALIDATION/TEST reuse, and conservative normalized
UID/time/five-tuple overlap with the original declared captures. The original
manifest and all its captures/annotations must be available.

## Class-imbalance diagnostics (offline, additive)

The read-only evaluation now includes `class_balance_diagnostics` for the
fixed Zeek research predictions and both predeclared always-Normal / always-Attack
references. It reports attack recall, Normal-class recall (specificity),
**balanced accuracy** (mean of the two recalls), and **Matthews correlation
coefficient (MCC)**, together with four explicit class/prediction denominators.
When either observed class is absent, balanced accuracy is JSON null. MCC is
JSON null if any of its four denominator factors is zero (including constant
predictions); it is **not** silently replaced by zero. Both fixed constant
references have balanced accuracy 0.5 only when both observed classes exist.

These are descriptive **network-flow-level** quantities computed from the same
operator-supplied labels and fixed predictions. They do not establish authentic
attack truth, independent host/session holdout, operational alert quality, or
statistical significance. They must not be used to choose a threshold or model
on the NEW capture. The original UNSW-NB15 Dataset Mode benchmark is unchanged.
Regression: `py -3.12 -m pytest -q tests/test_zeek_new_log_evaluation.py`.

## Scientific limits

The labels are operator supplied, not authenticated by the software. The
manifest is operator supplied and may not reflect the actual experiment history.
A successful normalized identity screen does not establish semantic independence
when UIDs/times/endpoints have changed. Flow-level Wilson intervals assume
independence and are not adjusted for correlated flows within hosts/sessions.
A tiny or single-class NEW capture may yield undefined metrics; this is
reported explicitly. Never use these NEW-log evaluation results to select
a model, features or threshold and then call the same data held-out.

The command does not measure detection latency; event timestamps are not
inference wall-clock measurements. It does not prove physical Host-only
isolation, attack truth, model authorship, generalization or deployment
readiness. Preserve the existing UNSW-NB15 Dataset Mode benchmark unchanged.

Software regression tests:

~~~powershell
py -3.12 -m pytest -q tests/test_zeek_new_log_evaluation.py
~~~

GitHub CI synthetic fixtures are not Windows laptop/VMware experimental results.

## Fixed always-Normal reference (additive report field)

The private aggregate JSON includes `fixed_always_normal_reference`, a
predeclared, non-learning comparator that always predicts Normal. It reports
the same capture support, its own confusion counts, undefined precision as
JSON null (no predicted Attack flows), zero recall if Attack labels exist,
and zero false-positive rate if Normal labels exist. Single-class captures
retain nulls for undefined denominators. Flow-level Wilson intervals remain
descriptive and are not host/session-cluster adjusted.

This reference is **not** chosen from the NEW capture labels, is not a
trained AI baseline, and must not be presented as a useful detector simply
because it generates zero false positives. Comparing it with the fixed
Zeek-schema research predictions does not authenticate operator labels,
establish independent holdout, or justify threshold/model tuning.

## Fixed always-Attack reference (additive report field)

The aggregate JSON also includes `fixed_always_attack_reference`, a
predeclared, non-learning policy that flags **every** observed flow as Attack.
It has TP equal to the number of externally labeled Attack flows, FP equal
to the number of externally labeled Normal flows, and zero TN/FN. On a
capture containing both classes it necessarily achieves 100% Attack Recall
**and 100% False Positive Rate**; Attack Precision equals the operator-labeled
Attack prevalence. A high recall score alone therefore cannot demonstrate
useful detection. This is a diagnostic reference, not a deployment policy.

When the capture has no Attack labels, recall is undefined (JSON null),
precision and F1 are zero; when it has no Normal labels, FPR is undefined
(JSON null). The fixed validation threshold, AI predictions and original
report schema/version remain unchanged; both references are additive JSON
fields. Wilson intervals remain descriptive flow-level summaries, not
host/session-cluster-adjusted inference. No new-label-driven selection,
threshold tuning, ground-truth authentication, or real lab performance is
claimed. Keep private raw logs and labels outside Git.

## Fixed protocol-stratified FP/FN audit ([PR #327](https://github.com/tbao4151/DA_CNTT/pull/327); CI pending)

The same pinned, recomputed NEW-log predictions and operator-supplied UID
annotations now produce an additive `protocol_error_analysis` field.
It partitions flows into exactly four predefined buckets:
`tcp`, `udp`, `icmp`, and `other`. Each bucket reports its own
TP/FP/TN/FN, support, attack precision, attack recall and false-positive rate.
The four confusion matrices must sum to the global confusion matrix.
Zero-denominator metrics are JSON null, not zero.

The bucket membership is taken from the original parsed, SHA-256-pinned Zeek
log, not from a mutable prediction report or an inferred UNSW field. Original
UIDs must align in order with recomputed predictions; unexpected protocol
strings are aggregated under `other` rather than emitted verbatim.
No IPs, UIDs, ports, paths, individual labels or free-text protocol names
appear in the aggregate field. Every bucket with fewer than 30 flows is
marked `insufficient_flow_support=true` (a caution threshold, not a
statistical guarantee). A bucket can also be single-class and have undefined
recall or FPR despite exceeding 30 flows.

This is a descriptive **error analysis**, not a new classifier, threshold
selection, host/session-clustered confidence interval or operational alert.
Protocol can itself be a learned Zeek feature, so group-level differences
may reflect capture/session confounding rather than a generalizable attack
signature. Do not tune on the NEW capture and then report it as untouched.
The existing UNSW-NB15 Dataset Mode metrics remain separate.

Regression: `py -3.12 -m pytest -q tests/test_zeek_new_log_evaluation.py`.
CI fixtures are synthetic; only independently labeled, authorized Host-only
captures can support a real lab research claim.


## Protocol-specific descriptive Wilson intervals (feature PR; CI pending)

The existing fixed `tcp/udp/icmp/other` buckets now additionally expose
`flow_level_wilson_intervals` for attack precision, attack recall and
false-positive rate. The denominators are, respectively, TP+FP (predicted
Attack), TP+FN (operator-labeled Attack) and FP+TN (operator-labeled Normal).
Each interval includes `successes`, `trials`, `estimate`, `lower`,
`upper` and `method=wilson_score_95_percent`. Zero trials produce JSON
null estimates/bounds, not false zeroes. Empty protocol buckets are retained.

The pre-existing `insufficient_flow_support` warning (bucket flow count <30)
is preserved. A separate `small_denominator_warning` now checks the smallest
of the **three actual rate denominators** against 30; a bucket with 100 normal
flows and no attacks/positive predictions is still flagged. These cutoffs are
cautions, not inferential guarantees.

These intervals assume independent flow observations. Flows from the same
host, scenario or capture session can be correlated, and the intervals are
**not host/session-cluster adjusted**. They cannot validate operator labels,
network isolation, a live attack or generalization. The analysis is read-only;
no model refit, threshold tuning, alert, SOC write, or Dataset Mode change.

Synthetic regression (also included in Windows offline CI):
`py -3.12 -m pytest -q tests/test_zeek_new_log_evaluation.py`.


## Fixed-protocol probability error (feature PR; CI pending)

The read-only NEW-log evaluation additionally reports
`protocol_probability_quality` for four **predeclared** protocol groups
(`tcp/udp/icmp/other`). Each group reports support, mean model
Attack probability, operator-labeled Attack prevalence and **Brier score**
(mean squared error between the pinned probability and supplied binary label).
The global Brier score is the support-weighted mean of the four groups.
An empty group reports JSON null for its three rates/scores, not zero.
Groups below 30 flows carry a descriptive low-support warning.

These diagnostics use recomputed, SHA-256-pinned Zeek research probabilities
and the same supplied annotations as the confusion matrices. They do not
refit a model, calibrate its probabilities, change its validation threshold,
or reveal UID, IP, port, raw protocol strings or individual labels.
A lower Brier score indicates better agreement with the **supplied labels**
on this capture; it is not proof of calibration or external generalization.
The groups may differ in attack prevalence, host composition or session
conditions. Brier score combines reliability and discrimination, so comparing
it across groups with different prevalence requires caution.

No physical VMware Host-only isolation, independent ground truth, live
detection or host/session-adjusted uncertainty is established. Do not use
the held-out NEW-log results to tune probabilities or select a model.
Synthetic regression (included in Ubuntu and Windows offline workflows):
`py -3.12 -m pytest -q tests/test_zeek_new_log_evaluation.py`.

## Research candidate review burden (offline descriptive, additive)

The read-only NEW-log evaluation now includes `research_candidate_burden`,
computed exclusively from its already verified TP/FP/TN/FN and operator-supplied
UID labels. It reports research candidate count and rate, candidate count per
1,000 observed flows, false candidates per 1,000 observed flows, false
candidates per 1,000 **operator-labeled Normal** flows, missed attacks per
1,000 **operator-labeled Attack** flows, and the fraction of candidates that
disagree with the supplied labels. The denominator for each rate is named
explicitly; a zero denominator yields JSON `null` rather than an invented
zero. The `small_class_support_warning` flag is true when either supplied
class has fewer than 30 flows.

For example, TP=8, FP=2, TN=18, FN=12 gives 10 research candidates from
40 flows (250 candidates per 1,000 observed flows), 2 false candidates
(50 per 1,000 observed flows; 100 per 1,000 supplied Normal flows) and
12 missed supplied Attacks (600 per 1,000 supplied Attack flows).
This arithmetic example is **synthetic**, not a measured VMware outcome.

These are hypothetical review *queue* counts, not analyst time, confirmed
attack truth, actual SOC case volume, operational alerts or live performance.
Flow-level denominators can conceal repeated host/session observations.
The fixed validation threshold, original model and official UNSW-NB15
benchmark are unchanged; do not use NEW-log results to select a threshold.
The report exposes no UIDs, IPs, individual labels or private file paths.

Software regression on Windows Python 3.12.9:
`py -3.12 -m pytest -q tests/test_zeek_alert_burden.py tests/test_zeek_new_log_evaluation.py`.
GitHub CI synthetic checks are not student laptop/VMware experiments.
