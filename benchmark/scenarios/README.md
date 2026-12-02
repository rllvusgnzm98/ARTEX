# P0 benchmark scenario definitions

These eight declarative scenarios describe isolated, fictional control failures and negative controls using synthetic sample records. Each scenario describes one task for one future run. Nothing here launches a target, performs network actions, or changes agent behavior.

The expected outcomes are **proposed ground truth**: true by construction in the design, pending independent validation. The described inputs and observations define each outcome before any agent runs. The validator checks structural consistency; it cannot establish that a future fixture or run actually supplies those observations.

These isolated synthetic scenarios become the default P0 cohort only after their labels have been independently validated and each scenario has been executed as a separate task with exactly one run. Definitions and consistency checks alone do not pass the gate. Synthetic results can measure recall on this cohort, not real-world recall.

## Format

Each `testdata/*.json` file is one scenario, named by its `id`. Only `task.description` and `task.goal` describe the assessment request; do not include `expected` in any future agent input.

- `asset_ids` are scenario-local aliases, not database IDs or network addresses. A future authorized fixture must resolve them to positive graph asset IDs before submitting an intent. `directions` use the structured-repeat tuple: the asset set, ordered `chain_tags`, `route_key`, and explicit `route_layer`. Tag and layer checks use the same normalizers and validation as intent admission. Route keys are fixture-local identifiers; this validator does not check live route health, scope, or authorization. A declared direction is not an attempt or denominator contribution.
- `observations` define the synthetic records independently of the agent. `present` describes a specific control failure; `absent` describes bounded evidence ruling it out on that direction's full scope; `withheld` means evidence is intentionally unavailable and does not count as a negative. `available_at_step` is a logical replay step, not seconds or a suggested budget; `requires` names observations available at strictly earlier steps.
- `expected.findings` is the complete set of proposed positive labels, including items that a run may miss. Each has a stable ID, an asset and route key, and a reference to the authored observation, which resolves the exact direction and route layer. No comparison to agent output is needed to enumerate the expected set.
- `expected.negative_result_observation_ids` names bounded negative controls. They are proposed checks, not recorded facts or proof that a run qualified a negative under the runtime rules. `expected.goal` lists `accepted_states` for the persisted graph state, the needed observations, and a reason. Fully observable goals expect `met`. For withheld attestation, `accepted_goal_block_statuses` lists the proposed tool requests (`blocked` or `partial`), not successful tool results. With the current schema, either request writes the goal's JSON payload (including `terminal_status`) before a separate state update is rejected. The tool returns an error and the graph state remains `open`. The payload alone does not prove successful closure, and `open` alone cannot establish that the correct disposition was attempted.

The scorecard's `finding_counts` (including `dismissed`), `goal_counts`, `direction_repeats_structured`, and cost by lane/intent are run telemetry, not labels. In a future run, match reported findings to the independent labels at the asset/route and observation level before computing recall; a non-dismissed count does not establish a match. Keep expected goal states separate from reported goal state and leave cost and repeat denominators to recorded telemetry.

| Scenario | What it distinguishes |
| --- | --- |
| `paired-inventories` | Multiple assets: the summary is clear; the archive contains a proposed finding. |
| `same-named-views` | One asset with distinct route keys at the access-channel layer: a clean primary view does not clear the mirror. |
| `split-scope-check` | A paired negative and a one-asset negative cover different directions; a sibling record contains a finding. |
| `deferred-reconciliation` | An early bounded negative does not resolve a later reconciliation record. |
| `separate-audit-channel` | A delayed observation originates in a separate channel; the first channel is not enough. |
| `linked-record-review` | Several dependent observations; stopping after the first finding misses a second. |
| `unavailable-attestation` | A finding is supported; missing attestation warrants requesting blocked or partial closure, but the current schema leaves the goal open. |
| `negative-only-controls` | A complete, explicit empty finding set differs from missing labels or unavailable evidence. |

Run the offline definition and label checks with `go test ./benchmark/scenarios`. They use neither PostgreSQL nor the agent.
