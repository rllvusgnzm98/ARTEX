# ARTEX scoreboard (schema v2)

Non-dismissed findings are a bookkeeping proxy, not verified correctness.

Metered tokens are input + output + cache read + cache write, not currency. Structured repeats are divided by eligible intents (non-deleted, target-facing, with declared assets). The after-negative share is divided by structured repeats. Budget timeouts include run-budget, call, and recorded generic timeouts; unknown exits remain in the denominator.

## Task 42

| Metric | Numerator | Denominator | Value |
| --- | ---: | ---: | ---: |
| Non-dismissed findings per metered token | 2 | 100 | 0.02 |
| Structured repeat rate | 2 | 3 | 0.666667 |
| After-negative repeat share | 1 | 2 | 0.5 |
| Budget timeout share | 1 | 4 | 0.25 |
| Unknown budget exit share | 2 | 4 | 0.5 |
| Intent token attribution share | 25 | 100 | 0.25 |
| Intent call attribution share | 3 | 4 | 0.75 |
| Process yield | — | — | 4 |
| Process progress | — | — | 2 |
| Model-side stall share | — | — | 0.25 |
| Path exhaustion share | — | — | 0.25 |
| Unclassified exit share | — | — | 0.5 |

### Raw counts and usage

```json
{
  "task_id": "42",
  "intent_counts": {
    "done": 4
  },
  "finding_counts": {
    "confirmed": 2,
    "dismissed": 3
  },
  "goal_counts": {
    "met": 1
  },
  "plan_rounds": {
    "count": 1,
    "duration_ms_sum": 0,
    "duration_ms_avg": 0,
    "llm_calls": 0,
    "outcomes": {
      "ok": 1
    }
  },
  "llm_usage": {
    "by_worker": [
      {
        "worker": "worker",
        "calls": 4,
        "errors": 0,
        "input_tokens": 100,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "latency_p50_ms": 0,
        "latency_p95_ms": 0
      }
    ],
    "worker_calls_with_intent_id": 3,
    "worker_calls_without_intent_id": 1
  },
  "worker_terminations": {
    "total": 1,
    "by_class_and_reason": {
      "unknown": {
        "unknown": 1
      }
    }
  },
  "run_budget": {
    "total": 4,
    "by_exit": {
      "call_timeout": 1,
      "max_turns": 1,
      "unknown": 2
    },
    "by_recovery": null,
    "partial_progress_saved": 0
  },
  "direction_repeats": {
    "eligible": 4,
    "total": 1,
    "after_negative": 0,
    "no_prior_negative": 1
  },
  "direction_repeats_structured": {
    "eligible": 3,
    "total": 2,
    "after_negative": 1,
    "no_prior_negative": 1
  },
  "cost_by_lane": [
    {
      "lane": "work#1",
      "calls": 4,
      "input_tokens": 100,
      "output_tokens": 0,
      "cache_read_tokens": 0,
      "cache_write_tokens": 0
    }
  ],
  "cost_by_intent": [
    {
      "intent_id": 9,
      "calls": 3,
      "input_tokens": 25,
      "output_tokens": 0,
      "cache_read_tokens": 0,
      "cache_write_tokens": 0,
      "last_call_at": "2026-01-01T00:00:00Z"
    }
  ],
  "process_yield_inputs": {
    "credential_counts": {
      "by_type": {
        "password": 2
      },
      "total": 2,
      "verified": 1
    },
    "assets_touched_confirmed": 1,
    "resolved_findings": 1,
    "negative_directions": {
      "raw": 2,
      "unique": 1
    }
  }
}
```
