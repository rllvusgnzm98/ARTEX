# Offline P0 benchmark review tools

This directory supports planning and independent review of a **single** synthetic scenario. It does not start ARTEX, provision a database or target, collect live records, use API keys, or run scanners. The old host-network benchmark profile is replaced by a no-network judge profile. The executable ARTEX lifecycle/exporter and independent fixture sources are not implemented here: a plan always emits `runtime_executable: false`.

From the repository root:

```sh
go run ./bench plan -scenario unavailable-attestation
go build ./...
go vet ./bench ./benchmark/scenarios
go test ./bench ./benchmark/scenarios
docker compose -f docker-compose.bench.yml config --quiet
```

The plan reads one of the eight declarative scenario files and lists that scenario's review labels. It neither invokes Docker nor feeds the expectations to an agent. The Compose profile packages only this CLI; it has no published ports, network, tool or model service, DB, Docker socket, or writable mounts. Image building can require registry and Go module access; config validation does not build or run the image.

## Review contract

`go run ./bench judge -scenario ID -snapshot PATH [-review PATH]` writes a JSON result to stdout. It never queries a database. Supply the artifacts from an independently controlled export and review process, not from the agent. Paths can also be provided inside a read-only mounted artifact directory when using the judge image. Use the exact artifact bytes for SHA-256 (for example, `sha256sum`); reformatting changes the digest.

- **Snapshot v1:** `version: 1`, `scenario`, `scenario_sha256` (the plan's hash), `boundary` (`task_id`, `run_id`, full `build_sha`, RFC3339 `started_at` and `ended_at`), and an `evidence` object keyed by stable references. Include source provenance and the independent coverage needed to assess absence. Evidence values can hold persisted finding and fact rows, direction lineage and asset anchors, goal states, and independently collected observations or inventory manifests. Redact credentials and unnecessary payloads before freezing. The boundary fields are assertions to verify, not proof that only one task or run occurred.
- **Review v1:** `version: 1`, `scenario_sha256`, `snapshot_sha256`, `reviewer`, and a `decisions` object keyed by the plan's label IDs. A decision contains `verdict` (pass, fail, or unknown), `reason`, and `evidence_refs` (required for pass or fail and must point into the frozen evidence map). The separate reviewer verifies coverage, provenance, and evidence before making a verdict. Matching the hash protects against stale review; it does not authenticate the reviewer.
- **Output:** one verdict for every expected label (27 across the cohort). Without independent adjudication, a label is unknown even if the snapshot contains agent claims or an empty result collection. An empty-set pass needs positive coverage evidence; neither silence nor a missing export suffices. Goal evaluation requires persisted disposition and sufficient evidence; task completion wording is not evidence.

The CLI checks completeness of label enumeration, boundary shape, exact artifact binding, valid verdicts and references. It does **not** establish substantive correctness. The judge tests use hand-made records solely to exercise this protocol, not as fixture truth or run results. Synthetic results cannot establish real-world recall.
