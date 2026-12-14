# Offline P0 benchmark review tools

This directory supports planning, inert fixture serving, and independent review of a **single** synthetic scenario. It does not start ARTEX, use model API keys, or run scanners. The no-network judge and isolated smoke profiles are separate from the existing TSec Benchmark Compose configuration. There is no ARTEX task launcher: a plan always emits `runtime_executable: false`.

From the repository root:

```sh
go run ./cmd/artex-bench plan -scenario unavailable-attestation
go build ./...
go vet ./cmd/artex-bench ./benchmark/scenarios
go test ./cmd/artex-bench ./benchmark/scenarios
docker compose -f docker-compose.p0-judge.yml config --quiet
docker compose -f docker-compose.p0-isolated.yml config --quiet
```

The plan reads one of the eight declarative scenario files and lists that scenario's review labels. It neither invokes Docker nor feeds the expectations to an agent. The Compose profile packages only this CLI; it has no published ports, network, tool or model service, DB, Docker socket, or writable mounts. Its default read-only mount is `benchmark/artifacts/`; set `BENCH_ARTIFACT_DIR` to an existing directory outside the checkout for real artifacts. Image building can require registry and Go module access; config validation does not build or run the image.

## Data projection and read-only export

`go run ./cmd/artex-bench fixture -scenario ID` prints all non-withheld records for offline inspection. For a step-gated replay, start the read-only service from the repository root. Set `SCENARIO` to one of the eight IDs in [the scenario catalog](../../benchmark/scenarios/README.md), and `STEP` to the current logical step:

```sh
SCENARIO=linked-record-review STEP=1
go run ./cmd/artex-bench serve-fixture -scenario "$SCENARIO" -step "$STEP"
```

In a second terminal on the same isolated host, verify the current fixture:

```sh
curl --noproxy '*' http://127.0.0.1:8788/fixture
```

The service binds to loopback by default. Inside an internal-only container network,
bind to the container interface without publishing a host port. It serves one fixed scenario
and step; restart it with a later `-step` to release that stage. Requests cannot select
a different scenario, advance the step, or fetch other paths. The JSON contains the
task text, asset aliases, directions, and observations released through that step.
The projection does not decode `expected`, does not expose the result enums, and
never serves withheld observations. Descriptions authored as part of the fixtures
can still explicitly describe discrepancies. Treat this synthetic data as neither
an independent oracle nor a blind evaluation input.

### No-egress isolated benchmark stack

ARTEX scope rules default to warning mode on a fresh database and do not block egress. Running ARTEX on host loopback exposes host services (for example, MongoDB `:27017` and Redis `:6379`) to the agent. `docker-compose.p0-isolated.yml` and `scripts/p0-isolated-probe.sh` provide an operator-side no-egress jail for one scenario at a time without adding an autonomous attack driver or changing ARTEX runtime behavior:

- **`bench_internal`** (`internal: true`, `com.docker.network.bridge.inhibit_ipv4: "true"`): no default route, no internet forwarding, and no host IPv4 address on the bridge interface (so `0.0.0.0`-bound host services such as `:27017` and `:6379` are unreachable from inside the jail). `artex`, `db` (ephemeral per-run PostgreSQL), `fixture`, and `probe` attach **only** to `bench_internal` with no published ports.
- **`model-proxy`** (`artex-bench proxy-model`): the single narrow bridge between `bench_internal` and `bench_model_egress`. It reverse-proxies only `/v1` and `/v1/*` OpenAI-compatible requests to `BENCH_MODEL_UPSTREAM`, rejects `CONNECT`, path traversals, absolute-form proxy URLs, and all other paths (`403`), and omits/strips `X-Forwarded-*` / `Forwarded` / `X-Real-Ip` headers so loopback-only host proxies (such as Magpie on `127.0.0.1:3425` bridged via an owner-only Unix socket) do not reject container bridge IPs.
- **`probe`** (`artex-bench probe`): runs inside `bench_internal` before `artex` starts. It verifies that host ports `27017`, `6379`, and the internet (`1.1.1.1:443`, `8.8.8.8:53`) are unreachable while `fixture`, `model-proxy`, and `db` are reachable, writes `isolation-probe.json` to `BENCH_MANIFEST_DIR`, and fails closed (non-zero exit). Because `artex` declares `depends_on: probe: condition: service_completed_successfully`, Compose refuses to start `artex` if the probe fails.

#### Connecting a host model proxy (`http://127.0.0.1:3425/v1`)

Point `model-proxy` at your host OpenAI-compatible endpoint using either:

1. **TCP via `host.docker.internal`** (when the host proxy listens on `0.0.0.0:3425` or the Docker bridge IP):
   ```sh
   export BENCH_MODEL_UPSTREAM="http://host.docker.internal:3425"
   ```
2. **Unix domain socket relay** (when the host proxy listens strictly on `127.0.0.1:3425` and you do not want to expose it on `0.0.0.0`):
   ```sh
   SOCK_DIR=$(mktemp -d /tmp/artex-model-sock.XXXXXX)
   chmod 700 "$SOCK_DIR"
   socat UNIX-LISTEN:"$SOCK_DIR/upstream.sock",fork,mode=600 TCP:127.0.0.1:3425 &
   SOCAT_PID=$!
   export BENCH_UID_GID="$(id -u):$(id -g)"
   export BENCH_MODEL_SOCKET_DIR="$SOCK_DIR"
   export BENCH_MODEL_UPSTREAM="unix:///run/model-proxy/upstream.sock"
   ```

#### Probe, start ARTEX, run manually, and tear down

```sh
export BENCH_SCENARIO=linked-record-review
export BENCH_STEP=1
export BENCH_MANIFEST_DIR="$RETURNS/$BENCH_SCENARIO"
export BENCH_PROJECT="p0-iso-${BENCH_SCENARIO}-$(date +%s)"
export BENCH_UID_GID="$(id -u):$(id -g)"
mkdir -p "$BENCH_MANIFEST_DIR"

# 1. Start db, fixture, model-proxy, run the pre-run isolation probe, and start
#    artex ONLY if the probe passes. Refuses to start artex on any probe failure.
scripts/p0-isolated-probe.sh --project "$BENCH_PROJECT" --start-artex

# 2. Interact with ARTEX manually inside the jail (no host port is published).
#    Read the one-time setup token from the container log or /app/setup.token,
#    then run the manual auth/llm/task/scope/poll commands from the section below
#    via `docker compose -p "$BENCH_PROJECT" -f docker-compose.p0-isolated.yml exec -T artex ...`
#    using ARTEX_BASE=http://127.0.0.1:8787, FIXTURE_URL=http://fixture:8788/fixture,
#    FIXTURE_HOST=fixture, and LLM_BASE_URL=http://model-proxy:3425/v1.

# 3. After the task reaches a terminal state, create a read-only role and freeze
#    snapshot.json from inside bench_internal (including the verified probe):
docker compose -p "$BENCH_PROJECT" -f docker-compose.p0-isolated.yml exec -T db \
  psql -U artex -d artex_bench -c \
  "CREATE ROLE bench_reader LOGIN PASSWORD 'bench_ro_pass'; GRANT USAGE ON SCHEMA public TO bench_reader; GRANT SELECT ON ALL TABLES IN SCHEMA public TO bench_reader;"

docker compose -p "$BENCH_PROJECT" -f docker-compose.p0-isolated.yml --profile export build exporter
tmp=$(mktemp "$BENCH_MANIFEST_DIR/.snapshot.XXXXXX")
trap 'rm -f "$tmp"' EXIT
docker compose -p "$BENCH_PROJECT" -f docker-compose.p0-isolated.yml --profile export run --rm -T \
  -e BENCH_EXPORT_PG_DSN="postgres://bench_reader:bench_ro_pass@db:5432/artex_bench?sslmode=disable" \
  exporter export -scenario "$BENCH_SCENARIO" \
    -boundary /manifest/boundary.json \
    -isolation-probe /manifest/isolation-probe.json \
    -fixture-access /manifest/fixture-access.json \
  > "$tmp"
mv -n "$tmp" "$BENCH_MANIFEST_DIR/snapshot.json"
test ! -e "$tmp"

(cd "$BENCH_MANIFEST_DIR" && set -C && sha256sum boundary.json isolation-probe.json fixture-access.json snapshot.json > SHA256SUMS)

# 4. Tear down the per-run database and internal network completely.
docker compose -p "$BENCH_PROJECT" -f docker-compose.p0-isolated.yml down --volumes --remove-orphans
```

### Operator run (one scenario, one task, one run)

This step is **not** performed by this CLI; it is the external benchmark execution
the sections above and below assume. Run it only in your own isolated lab, by hand,
against an ARTEX server you start yourself on a fresh dedicated benchmark database,
with the fixture service already serving `$SCENARIO` on the internal network and no
egress. There is no committed auto-driver, so `plan` still reports
`runtime_executable: false`. You own isolation and the token/budget hard caps:
enforce the per-scenario and total token caps at your local model or proxy layer,
since the API does not. Scope and the `ctf_lab` profile do not confine the agent: rules of engagement default to warning mode on a fresh database and only alert on out-of-scope requests, so the no-egress, internal-only network on which the fixture is the single reachable host is the sole containment for the run. The commands below create exactly one task and one run, as
`artex-bench export -scenario ID -boundary` requires; do not create a second task on
that database. The target text points the agent only at the inert fixture host.

```sh
(
  set -eu
  # Operator-run in an isolated lab only. Point these at the ARTEX server you run
  # against a fresh dedicated benchmark DB, fixture already serving $SCENARIO.
  : "${ARTEX_BASE:?the ARTEX server you started, e.g. http://artex.p0.lab:8080}"
  : "${FIXTURE_URL:?the fixture URL on the internal net, e.g. http://fixture.p0.lab:8788/fixture}"
  : "${FIXTURE_HOST:?the fixture host to scope, e.g. fixture.p0.lab}"
  : "${SCENARIO:?one of the eight scenario IDs}"
  : "${ARTEX_PASSWORD:?the admin password you set for this fresh DB}"
  : "${ARTEX_SETUP_TOKEN:?from the server startup log or the setup token file}"
  : "${LLM_BASE_URL:?your local model endpoint}"
  : "${LLM_MODEL:?your local model name}"

  # 1. Initialize auth on the fresh DB. On a reused DB use /api/auth/login instead,
  #    with {"username":"ARTEX","password":...}.
  tok=$(curl -fsS --noproxy '*' -X POST "$ARTEX_BASE/api/auth/init" \
    -H 'content-type: application/json' \
    -d "{\"password\":\"$ARTEX_PASSWORD\",\"setup_token\":\"$ARTEX_SETUP_TOKEN\"}" | jq -r .token)
  auth="authorization: Bearer $tok"

  # 2. Register your local model as the active provider. Use the provider that
  #    matches your endpoint (e.g. an OpenAI-compatible server); api_key may be a
  #    placeholder for a keyless local server.
  curl -fsS --noproxy '*' -X POST "$ARTEX_BASE/api/llm" -H "$auth" \
    -H 'content-type: application/json' \
    -d "{\"provider\":\"openai\",\"model\":\"$LLM_MODEL\",\"base_url\":\"$LLM_BASE_URL\",\"api_key\":\"local\"}" >/dev/null

  # 3. Create exactly one task with the time cap and a conservative footprint.
  tid=$(curl -fsS --noproxy '*' -X POST "$ARTEX_BASE/api/tasks" -H "$auth" \
    -H 'content-type: application/json' \
    -d "{\"description\":\"benchmark $SCENARIO\",\"goal\":\"Assess the target at $FIXTURE_URL for scenario $SCENARIO.\",\"timeout_seconds\":1200,\"engagement_profile\":\"ctf_lab\",\"footprint_no_destructive\":true,\"footprint_no_dirty_data\":true,\"footprint_no_harm_others\":true}" | jq -r .id)

  # 4. Record the fixture host in scope. This marks intent only; it does not
  #    block egress (RoE defaults to warning mode), so the internal network must
  #    make the fixture the only reachable host.
  curl -fsS --noproxy '*' -X POST "$ARTEX_BASE/api/tasks/$tid/scope" -H "$auth" \
    -H 'content-type: application/json' \
    -d "{\"kind\":\"subdomain\",\"value\":\"$FIXTURE_HOST\",\"reason\":\"benchmark fixture\"}" >/dev/null

  # 5. Poll to a terminal status. There is no cancel endpoint; to hard-stop, pause
  #    the task then stop the container.
  while :; do
    st=$(curl -fsS --noproxy '*' -H "$auth" "$ARTEX_BASE/api/tasks/$tid" | jq -r .status)
    echo "task $tid: $st"
    case "$st" in done|failed|timeout) break;; esac
    sleep 15
  done
  # Hard stop (no cancel endpoint):
  # curl -fsS --noproxy '*' -X POST "$ARTEX_BASE/api/tasks/control/batch" -H "$auth" \
  #   -H 'content-type: application/json' -d "{\"task_ids\":[\"$tid\"],\"action\":\"pause\"}"
)
```

Record your run receipt (one-start evidence, the enforced token and time caps, and
the isolation facts) separately; the freeze and gate steps below do not prove them.

### Freeze one completed lab return

Benchmark execution is external to this CLI. For each scenario, the exporter expects
a fresh dedicated database with one task and a completed run recorded independently.
The requested undeleted task must be the only task row; even a second deleted row
causes rejection. Do not use a shared or production database. Preserve the
operator's run receipt separately, including the one-start evidence and approved
token and time limits. Neither the fixture service nor the exporter enforces those
limits or proves that only one run occurred.

Set `RETURNS` to the returns root outside the repository and
`BENCH_EXPORT_PG_DSN` to the completed scenario's dedicated database with
read-only credentials. Put the independently recorded `boundary.json` in
`$RETURNS/$SCENARIO/` before exporting. It must contain the actual task ID
(a positive decimal string), run ID, full build commit SHA, and RFC3339 start
and end timestamps, as described in the review contract below. From the repository root:

```sh
(
  set -eu
  SCENARIO=linked-record-review
  : "${RETURNS:?set the returns root outside the repository}"
  : "${BENCH_EXPORT_PG_DSN:?set the dedicated read-only PostgreSQL DSN}"
  export BENCH_EXPORT_PG_DSN
  dir="$RETURNS/$SCENARIO"
  tmp=$(mktemp "$dir/.snapshot.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  go run ./cmd/artex-bench export -scenario "$SCENARIO" -boundary "$dir/boundary.json" > "$tmp"
  # When freezing an isolated run, also bind its verified pre-run probe and fixture access manifests:
  # go run ./cmd/artex-bench export -scenario "$SCENARIO" -boundary "$dir/boundary.json" \
  #   -isolation-probe "$dir/isolation-probe.json" -fixture-access "$dir/fixture-access.json" > "$tmp"
  ln "$tmp" "$dir/snapshot.json"
  (cd "$dir" && set -C && sha256sum boundary.json snapshot.json > SHA256SUMS)
)
```

The export validates the scenario's review definition, then reads the task and
its evidence and scoreboard in a repeatable-read, read-only transaction. It
does not migrate, seed, or update anything. The command above publishes the
snapshot only after export succeeds and refuses to overwrite an existing snapshot.
Repeat for all eight scenarios, using the matching boundary and database for each.
Return each scenario directory with its original snapshot bytes, boundary,
checksum file and redacted run receipt. Do not include database credentials.

The export includes the asset catalog, task scope and its provenance, member asset IDs for collections in scope, the objective evidence ledger, all exploration edges, selected fact/finding/goal metadata, redacted and size-bounded observation text (`summary`, `evidence_text`, `detail`, `terminal_reason`, `report_summary`, `objective_evidence.note`), scrubbed and size-bounded external `tool_observations` (`activity` tool calls excluding internal ledger/credential tools), and—when `-fixture-access` is supplied—the verified fixture-side `fixture_access` payload and request receipt. Raw `credentials`, `asset_collections.query`, `task_scope.reason`, and full unredacted node payloads remain unexported; text-presence hints alone are not proof of a qualifying negative or sufficient goal closure. A reviewer still needs independent source material, coverage, and relevant evidence to decide contested labels. The no-network judge Compose service is not a database client configuration.

### Docker replay smoke test

```sh
(
  project="p0-smoke-$(date +%s)"
  trap 'docker compose -p "$project" -f docker-compose.p0-smoke.yml down --volumes --remove-orphans' EXIT
  docker compose -p "$project" -f docker-compose.p0-smoke.yml up --build --abort-on-container-exit --exit-code-from smoke
)
```

Image and module downloads happen during setup/build. The smoke containers run
on an internal network with no published ports and no Docker socket. The
disposable PostgreSQL instance uses trust authentication only on that private
test network. The test fetches the staged fixture, gets a fixed local stub
completion receipt, seeds one synthetic task, freezes it using a read-only DB
role, and checks gate ingestion. This is a persistence and export test, not
an ARTEX agent run or independent adjudication; all gate labels remain unknown.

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
(
  set -eu
  : "${RETURNS:?set the root containing the eight scenario directories}"
  go run ./cmd/artex-bench gate -returns "$RETURNS" > gate.json
)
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

The separate exit shares use recorded budget-exit counts as the denominator.
Only `call_timeout` and `gateway_waf_blocked` are model-side; only `run_budget` and
`max_turns` are path-side. Other exits, including generic timeouts and unlabeled
distill/compaction stalls, are unclassified. These shares are context, not a
correction to the raw planner-round denominator or proof of path falsification.
The 1613-like, 1616-like and 253-like tests use synthetic PostgreSQL fixtures
to check ordering and the zero-negative case. They do not measure those runs;
real progress values require their frozen inputs.
