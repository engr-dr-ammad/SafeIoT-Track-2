# Held-out evaluation protocol (frozen with the implementation)

## Roles
- **Scenario author:** has not read `cryptoclaim/engine.py`, `cryptoclaim/probe.py` or
  `cryptoclaim/config_baseline.py`, and does not use the AI tools that assisted development to
  write scenarios or labels.
- **Operator:** runs `freeze.py`, commits `FROZEN.json`, runs `run_heldout.py` once.
- **Adjudicator:** decides each disagreement from raw evidence (ideally not the scenario author).

## Sequence
1. Author writes scenarios (`TEMPLATE/scenario.json`): configuration, a CBOM claim set with an
   explicit `cbom_scope`, verdict labels per asset and attribute labels per `asset|attr`.
2. `python3 heldout/freeze.py` → commit `heldout/FROZEN.json` (record the sha256 outside the repo too).
3. `python3 heldout/run_heldout.py` — refuses to run if scenarios, implementation, harness,
   Python packages, Mosquitto build, OpenSSL libraries/providers/config or policy changed.
4. No code, label or scenario change after step 2. A defect found here is fixed in a later version;
   the frozen version's numbers are reported as they are.

## Metrics (reported in full, no subset selection)
All of the following are produced by `run_heldout.py` and must all be reported:
- Every scenario has exactly one status: `completed`, `scenario_invalid` (malformed scenario file),
  `run_failed`, `reconcile_failed`, `cbom_invalid` (malformed JSON, schema or parse failure; the
  parser never runs on a schema-invalid document) or `invalid_expected_but_accepted`; all are listed
  individually. No single scenario can terminate the benchmark. Failed scenarios never leave the
  denominators; `freeze.py` refuses scenario files that are not valid JSON, so every label is
  countable before the run.
- EVALUATION COMPLETION, reported separately from agreement: scenarios that completed (or whose
  CBOM was correctly rejected) / all scenarios, and verdict / attribute labels scored / all
  labels of every scenario meant to be reconciled.
- COMPLETED-SCENARIO AGREEMENT: matching labels / labels scored in completed scenarios.
- END-TO-END AGREEMENT: matching labels / all labels of every scenario meant to be reconciled;
  a label in a failed or unexpectedly invalid scenario counts as not agreed. Both are reported;
  neither replaces the other.
- INVALID CBOM DOCUMENTS (schema or parse failure) are reported in their own section, never as
  reconciliation results: rejected as expected (`expect_cbom_invalid: true`), unexpectedly
  invalid, and expected-invalid-but-accepted (a tool error). Scenarios marked `expect_cbom_invalid`
  are never reconciled and are outside every reconciliation denominator, whatever their outcome.
- Per scenario: declared claims, labelled assets, labelled declared claims (coverage of the
  labels), attribute labels, tool verdict counts, unsupported and ambiguous constructs, monitor
  status, parser profile.
- Unexpected findings OUTSIDE the labelled set (undeclared, contradicted, conflicting,
  unattributed): each is reviewed by the adjudicator like a disagreement.
- Wrong CONFIDENT verdicts (tool asserted SUPPORTED/UNDECLARED/CONTRADICTED/CONFLICTING/EXPLAINED
  and disagrees with the label) reported separately from ABSTENTIONS (tool said UNVERIFIED/
  UNATTRIBUTED/NOT_CLAIMED where the label asserted something).
- Full confusion matrix (label → tool) over scored labels.
- Per verdict class: label count, tool count, agreement.
- Monitor status per scenario (including integrity_failure / inconclusive) and probe parser profile.
- No confidence intervals over correlated assets of one scenario; report per-scenario results.

## Adjudication (`heldout/ADJUDICATION.md`, one entry per disagreement)
- `tool-wrong` — the raw evidence line (probe record, monitor line, inventory entry) shows the
  tool's verdict is not supported. Counted against the tool.
- `label-wrong` — the raw evidence shows the label contradicts what the deployment actually did
  (e.g. the author expected `tls_version` to pin a single version). Reported separately; the
  label is NOT changed and raw agreement is reported alongside adjudicated agreement.
- `ambiguous` — the evidence does not decide. Reported as such.
Both raw agreement and adjudicated agreement are reported; neither replaces the other.
