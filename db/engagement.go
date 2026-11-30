package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Engagement profiles describe the legal/operating posture of a task. CTF is one
// profile, not a special-case execution model: all profiles share the same
// policy fields and differ only in defaults.
const (
	ProfileGeneric         = "generic"
	ProfileCTFLab          = "ctf_lab"
	ProfileInternalRedTeam = "internal_redteam"
	ProfileHackerOne       = "hackerone"
	ProfileProdSensitive   = "prod_sensitive"
)

// EngagementPolicy is the effective per-task operating boundary. Fields are
// deliberately explicit: worker/model text cannot widen them after creation.
type EngagementPolicy struct {
	Profile             string `json:"profile"`
	ScopeExpansion      string `json:"scope_expansion"`     // auto | require_approval | forbid
	LateralMovement     string `json:"lateral_movement"`    // allow | discover_only | forbid
	ActiveExploitation  string `json:"active_exploitation"` // allow | verify_only | forbid
	CredentialAccess    string `json:"credential_access"`   // allow | minimal | forbid
	DataAccess          string `json:"data_access"`         // full | sample | metadata_only
	Persistence         string `json:"persistence"`         // allow | temporary | forbid
	CleanupRequired     bool   `json:"cleanup_required"`
	RouteCircuitBreaker bool   `json:"route_circuit_breaker"`
	CostBudgetTokens    int    `json:"cost_budget_tokens"`
	MaxTargetIntents    int    `json:"max_target_intents"`
}

func NormalizeEngagementProfile(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ProfileCTFLab, ProfileInternalRedTeam, ProfileHackerOne, ProfileProdSensitive:
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ProfileGeneric
	}
}

func validPolicyValue(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func defaultEngagementPolicy(profile string) EngagementPolicy {
	switch NormalizeEngagementProfile(profile) {
	case ProfileCTFLab:
		return EngagementPolicy{Profile: ProfileCTFLab, ScopeExpansion: "auto", LateralMovement: "allow", ActiveExploitation: "allow", CredentialAccess: "allow", DataAccess: "full", Persistence: "temporary", CleanupRequired: true, RouteCircuitBreaker: true, MaxTargetIntents: 24}
	case ProfileInternalRedTeam:
		return EngagementPolicy{Profile: ProfileInternalRedTeam, ScopeExpansion: "require_approval", LateralMovement: "allow", ActiveExploitation: "allow", CredentialAccess: "allow", DataAccess: "sample", Persistence: "temporary", CleanupRequired: true, RouteCircuitBreaker: true, MaxTargetIntents: 32}
	case ProfileHackerOne:
		return EngagementPolicy{Profile: ProfileHackerOne, ScopeExpansion: "require_approval", LateralMovement: "forbid", ActiveExploitation: "verify_only", CredentialAccess: "minimal", DataAccess: "metadata_only", Persistence: "forbid", CleanupRequired: true, RouteCircuitBreaker: true, MaxTargetIntents: 12}
	case ProfileProdSensitive:
		return EngagementPolicy{Profile: ProfileProdSensitive, ScopeExpansion: "forbid", LateralMovement: "discover_only", ActiveExploitation: "verify_only", CredentialAccess: "minimal", DataAccess: "metadata_only", Persistence: "forbid", CleanupRequired: true, RouteCircuitBreaker: true, MaxTargetIntents: 4}
	default:
		return EngagementPolicy{Profile: ProfileGeneric, ScopeExpansion: "require_approval", LateralMovement: "discover_only", ActiveExploitation: "verify_only", CredentialAccess: "minimal", DataAccess: "metadata_only", Persistence: "forbid", CleanupRequired: true, RouteCircuitBreaker: true, MaxTargetIntents: 16}
	}
}

// ResolveEngagementPolicy applies validated policy_overrides to a profile's
// defaults. Unknown keys fail closed so a typo cannot silently weaken policy.
func ResolveEngagementPolicy(profile string, overrides json.RawMessage) (EngagementPolicy, error) {
	p := defaultEngagementPolicy(profile)
	if len(overrides) == 0 || string(overrides) == "null" {
		return p, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(overrides, &raw); err != nil {
		return p, fmt.Errorf("policy_overrides 必须是 JSON object: %w", err)
	}
	str := func(key string, dst *string, allowed ...string) error {
		v, ok := raw[key]
		if !ok {
			return nil
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return fmt.Errorf("policy_overrides.%s 必须是 string", key)
		}
		s = strings.ToLower(strings.TrimSpace(s))
		if !validPolicyValue(s, allowed...) {
			return fmt.Errorf("policy_overrides.%s 非法值 %q", key, s)
		}
		*dst = s
		delete(raw, key)
		return nil
	}
	boolv := func(key string, dst *bool) error {
		v, ok := raw[key]
		if !ok {
			return nil
		}
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			return fmt.Errorf("policy_overrides.%s 必须是 bool", key)
		}
		*dst = b
		delete(raw, key)
		return nil
	}
	intv := func(key string, dst *int) error {
		v, ok := raw[key]
		if !ok {
			return nil
		}
		var n int
		if err := json.Unmarshal(v, &n); err != nil || n < 0 {
			return fmt.Errorf("policy_overrides.%s 必须是非负整数", key)
		}
		*dst = n
		delete(raw, key)
		return nil
	}
	if err := str("scope_expansion", &p.ScopeExpansion, "auto", "require_approval", "forbid"); err != nil {
		return p, err
	}
	if err := str("lateral_movement", &p.LateralMovement, "allow", "discover_only", "forbid"); err != nil {
		return p, err
	}
	if err := str("active_exploitation", &p.ActiveExploitation, "allow", "verify_only", "forbid"); err != nil {
		return p, err
	}
	if err := str("credential_access", &p.CredentialAccess, "allow", "minimal", "forbid"); err != nil {
		return p, err
	}
	if err := str("data_access", &p.DataAccess, "full", "sample", "metadata_only"); err != nil {
		return p, err
	}
	if err := str("persistence", &p.Persistence, "allow", "temporary", "forbid"); err != nil {
		return p, err
	}
	if err := boolv("cleanup_required", &p.CleanupRequired); err != nil {
		return p, err
	}
	if err := boolv("route_circuit_breaker", &p.RouteCircuitBreaker); err != nil {
		return p, err
	}
	if err := intv("cost_budget_tokens", &p.CostBudgetTokens); err != nil {
		return p, err
	}
	if err := intv("max_target_intents", &p.MaxTargetIntents); err != nil {
		return p, err
	}
	if len(raw) > 0 {
		for k := range raw {
			return p, fmt.Errorf("policy_overrides 含未知字段 %q", k)
		}
	}
	return p, nil
}

// MergePolicyOverrides merges patch keys into the stored overrides object so a
// caller can change one field (e.g. max_target_intents) without resending the
// whole JSON. Patch must be a JSON object (empty/null = no-op).
func MergePolicyOverrides(existing, patch json.RawMessage) (json.RawMessage, error) {
	if len(patch) == 0 || string(patch) == "null" {
		if len(existing) == 0 {
			return json.RawMessage(`{}`), nil
		}
		// 即使 no-op 也要拒掉损坏的存量，免得坏数据静默沉淀
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(existing, &probe); err != nil {
			return nil, fmt.Errorf("已存 policy_overrides 不是 JSON object: %w", err)
		}
		return existing, nil
	}
	var cur, add map[string]json.RawMessage
	if len(existing) > 0 {
		if err := json.Unmarshal(existing, &cur); err != nil {
			return nil, fmt.Errorf("已存 policy_overrides 不是 JSON object: %w", err)
		}
	}
	if err := json.Unmarshal(patch, &add); err != nil {
		return nil, fmt.Errorf("policy_overrides patch 必须是 JSON object: %w", err)
	}
	if cur == nil {
		cur = map[string]json.RawMessage{}
	}
	for k, v := range add {
		cur[k] = v
	}
	out, err := json.Marshal(cur)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// UpdateTaskEngagement persists a new profile/overrides after validating the
// pair resolves cleanly. profile "" keeps the stored profile; overrides nil
// keeps stored overrides. Returns the resolved effective policy.
func (d *DB) UpdateTaskEngagement(taskID int64, profile string, overrides json.RawMessage) (EngagementPolicy, error) {
	curProfile, curOverrides, err := d.TaskEngagement(taskID)
	if err != nil {
		return EngagementPolicy{}, err
	}
	if strings.TrimSpace(profile) == "" {
		profile = curProfile
	}
	profile = NormalizeEngagementProfile(profile)
	if len(overrides) == 0 {
		overrides = curOverrides
	}
	resolved, err := ResolveEngagementPolicy(profile, overrides)
	if err != nil {
		return EngagementPolicy{}, err
	}
	res, err := d.Exec(`UPDATE tasks SET engagement_profile=$2, policy_overrides=$3 WHERE id=$1 AND deleted_at IS NULL`,
		taskID, profile, overrides)
	if err != nil {
		return EngagementPolicy{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return EngagementPolicy{}, fmt.Errorf("task %d 不存在或已删除", taskID)
	}
	return resolved, nil
}

// TaskEngagement returns the stored profile/overrides for a task. Legacy rows
// resolve to generic with empty overrides.
func (d *DB) TaskEngagement(taskID int64) (string, json.RawMessage, error) {
	if taskID <= 0 {
		return ProfileGeneric, nil, nil
	}
	var profile string
	var overrides []byte
	if err := d.QueryRow(`SELECT COALESCE(engagement_profile,'generic'), COALESCE(policy_overrides,'{}'::jsonb) FROM tasks WHERE id=$1`, taskID).Scan(&profile, &overrides); err != nil {
		return "", nil, err
	}
	return NormalizeEngagementProfile(profile), json.RawMessage(overrides), nil
}

// TaskPolicy resolves the effective task policy; missing task rows fail closed
// to generic policy rather than weakening execution.
func (d *DB) TaskPolicy(taskID int64) (EngagementPolicy, error) {
	profile, overrides, err := d.TaskEngagement(taskID)
	if err != nil {
		return defaultEngagementPolicy(ProfileGeneric), err
	}
	return ResolveEngagementPolicy(profile, overrides)
}
