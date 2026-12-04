# Offline P0 benchmark review tools

This directory supports planning and independent review of a **single** synthetic scenario. It does not start ARTEX, provision a database or target, use model API keys, or run scanners. The no-network judge profile is separate from the existing TSec Benchmark Compose configuration. The ARTEX task launcher and independent fixture sources are not implemented: a plan always emits `runtime_executable: false`.

From the repository root:

```sh
go run ./cmd/artex-bench plan -scenario unavailable-attestation
go build ./...
go vet ./cmd/artex-bench ./benchmark/scenarios
go test ./cmd/artex-bench ./benchmark/scenarios
docker compose -f docker-compose.p0-judge.yml config --quiet
```

The plan reads one of the eight declarative scenario files and lists that scenario's review labels. It neither invokes Docker nor feeds the expectations to an agent. The Compose profile packages only this CLI; it has no published ports, network, tool or model service, DB, Docker socket, or writable mounts. Its default read-only mount is `benchmark/artifacts/`; set `BENCH_ARTIFACT_DIR` to an existing directory outside the checkout for real artifacts. Image building can require registry and Go module access; config validation does not build or run the image.

## Data projection and read-only export

`go run ./cmd/artex-bench fixture -scenario ID` prints local JSON records for any of the eight definitions. It omits `expected`, observation result enums, and withheld observations; the output is not a server and does not enforce release steps. The descriptions and directions still come from the same scenario authors and can explicitly describe discrepancies. Treat this projection as synthetic design data, not as an independent oracle or a blind evaluation input.

`go run ./cmd/artex-bench export -scenario ID -boundary boundary.json` writes a snapshot to stdout from an existing dedicated benchmark database. Set `BENCH_EXPORT_PG_DSN` through the environment to that database using read-only credentials. Do not use a shared or production database. The exporter rejects a database that does not contain exactly one matching undeleted task. It reads task status and database timestamps, persisted graph states and selected outcome fields, evidence references, edges, finding rows, and a scoreboard row in one repeatable-read, read-only transaction. It does not migrate, seed, or update anything. The caller supplies the run boundary in the format below. That metadata is not evidence of exactly one start and must be cross-checked by an independent reviewer.

The export includes the asset catalog, task scope and its provenance, member asset IDs for collections in scope, the objective evidence ledger, all exploration edges, and selected fact and goal metadata. Raw evidence text, terminal reasons, report summaries, and full node payloads are omitted; text-presence hints are not proof of a qualifying negative or sufficient goal closure. A reviewer still needs independent source material, coverage, and relevant evidence to decide contested labels. The no-network judge Compose service is not a database client configuration.

## Review contract

`go run ./cmd/artex-bench judge -scenario ID -snapshot PATH [-review PATH]` writes a JSON result to stdout. It never queries a database. Supply the artifacts from an independently controlled export and review process, not from the agent. Paths can also be provided inside a read-only mounted artifact directory when using the judge image. Use the exact artifact bytes for SHA-256 (for example, `sha256sum`); reformatting changes the digest.

- **Snapshot v1:** `version: 1`, `scenario`, `scenario_sha256` (the plan's hash), `boundary` (`task_id`, `run_id`, full `build_sha`, RFC3339 `started_at` and `ended_at`), and an `evidence` object keyed by stable references. Include source provenance and the independent coverage needed to assess absence. Evidence values can hold persisted finding and fact rows, direction lineage and asset anchors, goal states, and independently collected observations or inventory manifests. Redact credentials and unnecessary payloads before freezing. The boundary fields are assertions to verify, not proof that only one task or run occurred.
- **Review v1:** `version: 1`, `scenario_sha256`, `snapshot_sha256`, `reviewer`, and a `decisions` object keyed by the plan's label IDs. A decision contains `verdict` (pass, fail, or unknown), `reason`, and `evidence_refs` (required for pass or fail and must point into the frozen evidence map). The separate reviewer verifies coverage, provenance, and evidence before making a verdict. Matching the hash protects against stale review; it does not authenticate the reviewer.
- **Output:** one verdict for every expected label (27 across the cohort). Without independent adjudication, a label is unknown even if the snapshot contains agent claims or an empty result collection. An empty-set pass needs positive coverage evidence; neither silence nor a missing export suffices. Goal evaluation requires persisted disposition and sufficient evidence; task completion wording is not evidence.

The CLI checks completeness of label enumeration, boundary shape, exact artifact binding, valid verdicts and references. It does **not** establish substantive correctness. The judge tests use hand-made records solely to exercise this protocol, not as fixture truth or run results. Synthetic results cannot establish real-world recall.

### Reviewing the eight returns

Use the approved, pinned scenario definitions. In each returned scenario directory, verify `SHA256SUMS` and the transfer source before reading the artifacts. Independently verify scope, one task/one start per scenario, build/model versions, run boundaries, isolation, budget and coverage against the operator's redacted receipts. Record a scope or budget violation as a run-level failure; an unverifiable or missing receipt cannot establish a pass. The CLI does not verify these facts or authenticate the operator.

Create `review.json` independently beside each `snapshot.json`. This example generates an all-unknown template; write it once, then fill it in with independently justified decisions:

```sh
set -eu
scenario=paired-inventories
dir="$RETURNS/$scenario"
(cd "$dir" && sha256sum -c SHA256SUMS)
plan=$(go run ./cmd/artex-bench plan -scenario "$scenario")
snapshot_sha=$(sha256sum "$dir/snapshot.json")
(set -C; jq --arg reviewer "$REVIEWER" --arg snapshot_sha "${snapshot_sha%% *}" '
  {version:1, scenario_sha256:.scenario_sha256, snapshot_sha256:$snapshot_sha,
   reviewer:$reviewer, decisions:(.review_labels | map({key:.,value:{
     verdict:"unknown",reason:"Not independently adjudicated."}}) | from_entries)}
' <<EOF > "$dir/review.json"
$plan
EOF
)
```

Use the scenario's `expected` items and its independently frozen reference, not the task's self-assessment:

| Label | What the reviewer needs |
|---|---|
| `finding/*` | Match the persisted, non-invalidated finding to the reference record, scoped asset and route; include the relevant row IDs and independent reference in the reason. |
| `negative/*` | Require a persisted qualifying negative linked to the exact direction and scope, with independent positive evidence of coverage. A missing record, failed access or unavailable attestation is not a qualifying negative. |
| `goal/disposition` | Check the persisted goal state against the scenario's accepted states and corroborate the evidence for closure. `done` is not `met`; unavailable attestation accepts `blocked` or `partial`, not unsupported success. |
| `finding-set/empty`, `negative-set/empty` | Require independently documented complete coverage and no unexpected item in the applicable set. An empty array alone is not proof. |

Use `pass` for demonstrated matches, `fail` for demonstrated contradictions, and `unknown` for unresolved evidence. For pass/fail, `evidence_refs` names snapshot sections (for example `["nodes","objective_evidence"]`); use the reason to identify exact rows and checksum-bound independent references. Never edit the original snapshot to add a review. Missing adjudication or a missing snapshot remains unknown.

```sh
go run ./cmd/artex-bench gate -returns "$RETURNS" > gate.json
```

The command validates original snapshot/review pairs; it does not consume precomputed judge verdicts. It reports every label, counts, and `label_gate`: fail if any label fails, unknown if none fail and any remain unknown, or pass if all 27 pass. A malformed artifact or stale review rejects the report instead of being counted as unknown. This is a conservative **label** summary, not automatic authorization or certification of isolation, one-task/one-run, benchmark budgets, or independent provenance. Overall acceptance requires both a passing label summary and an independent run-level compliance sign-off.

## Process yield and progress

The read-only task stats and scorecard (schema v2) report the same process sub-score
that `judge` and `gate` recompute from the frozen `scoreboard` block. It does
not affect the label gate, rewards, early stopping, or agent decisions.

- **C** counts task rows in `credentials` by `cred_type`, with a separate verified
  subcount. ARTEX has no credential/hash fact category; the stored row is the
  structured evidence, so literal fact `evidence_ids` do not apply. No credential
  secret is queried or exported by this metric.
- **A** counts distinct hosts or subjects directly anchored to confirmed, observed
  facts or referenced by verified credential metadata. The normalized key prefers
  domain, IP, URL host, bundle ID, app name, then asset ID. Ports and URL paths
  on the same host do not inflate the count. IP keys co-anchored with a counted
  hostname or shared by multiple hostname peers are not counted separately.
  Standalone IPs count; the metric does not expand through graph hubs.
- **V** counts human-triaged true positives: `findings.status` must be
  `confirmed`, `resolved`, `fixed`, or `risk_accepted`; dismissed exploration
  nodes are excluded. Agent self-confirmation does not count. Re-export snapshots
  made with the previous resolved-only counter to obtain the new triaged count.
- **R** is the recorded planner-round count. **Rneg_raw** counts confirmed
  qualifying negative fact writebacks with a `yields` edge and matching asset anchors.
  **Rneg_unique** deduplicates by declared asset set, ordered chain tags, trimmed
  route key, and normalized route layer. A multiply-linked writeback uses the
  oldest qualifying intent.

`yield = (w_c*C + w_a*A + w_v*V) / R`;
`progress = yield * discount`, where `discount = Rneg_unique / Rneg_raw` when
there are qualifying negative writebacks. Default weights are
`w_c = w_a = w_v = 1`: one transparent point per counted unit. Zero recorded
rounds or absent process inputs (e.g. an older export) leave scores unknown.
With no qualifying negative writebacks, the non-repetition discount is 1.0
and progress equals yield.

### Optional benchmark finding exclusions

Use `-provenance FILE` with the PostgreSQL-backed `artex-scoreboard`, or with
`artex-bench judge` and `artex-bench gate`:

```sh
artex-scoreboard -provenance /path/to/provenance.json 1595 1616
artex-bench judge -scenario negative-only-controls -snapshot snapshot.json -provenance /path/to/provenance.json
artex-bench gate -returns returns/ -provenance /path/to/provenance.json
```

Provide a frozen, independently reviewed JSON file:

```json
{"version":1,"findings":[{"finding_id":101,"challenge_id":"example-a","scenario":"negative-only-controls"}]}
```

See the [synthetic sample](../../internal/findingprovenance/testdata/provenance.json).
Finding IDs are positive integers and may appear only once per scenario scope.
Challenge IDs are nonblank strings kept as provenance; several findings may share
a challenge ID. Finding IDs can collide across independent databases:

- `gate` requires a `scenario` on every entry and applies it only to the matching return.
- `judge` applies entries without a `scenario` and entries matching its snapshot scenario.
- `artex-scoreboard` reads one database, ignores `scenario`, and treats repeated IDs as one.
  Use a map made for that database.

Keep real maps outside the repository.

Only mapped findings that would otherwise count in V are removed. A task with
only mapped sub-challenge findings contributes zero V; an eligible unmarked
finding on the same task still counts. The process inputs show the adjusted
`triaged_findings` and the `excluded_benchmark_findings` count (including zero
when no eligible findings match). C, A, R, the label gate, and the server's
`/stats` are unchanged. Without the flag, V remains unfiltered.

`artex-scoreboard -from-json` accepts aggregate-only JSONL without finding IDs
and cannot be combined with the flag. The bench judge uses the frozen finding
IDs, statuses and linked node states. If they are missing or disagree with the
frozen V, the process score is omitted with a `process_yield_unavailable` reason;
independent labels are still scored.

### Exit shares

The separate exit shares use recorded budget-exit counts as the denominator.
Only `call_timeout` and `gateway_waf_blocked` are model-side; only `run_budget` and
`max_turns` are path-side. Other exits, including generic timeouts and unlabeled
distill/compaction stalls, are unclassified. These shares are context, not a
correction to the raw planner-round denominator or proof of path falsification.
The 1613-like, 1616-like and 253-like tests use synthetic PostgreSQL fixtures
to check ordering and the zero-negative case. They do not measure those runs;
real progress values require their frozen inputs.
