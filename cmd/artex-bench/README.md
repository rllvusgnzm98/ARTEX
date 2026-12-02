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
