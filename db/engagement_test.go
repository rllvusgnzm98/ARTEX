package db

import (
	"encoding/json"
	"testing"
)

func TestResolveEngagementPolicyProfiles(t *testing.T) {
	cases := []struct {
		profile         string
		wantProfile     string
		wantExpansion   string
		wantLateral     string
		wantExploit     string
		wantPersistence string
	}{
		{"", ProfileGeneric, "require_approval", "discover_only", "verify_only", "forbid"},
		{ProfileCTFLab, ProfileCTFLab, "auto", "allow", "allow", "temporary"},
		{ProfileInternalRedTeam, ProfileInternalRedTeam, "require_approval", "allow", "allow", "temporary"},
		{ProfileHackerOne, ProfileHackerOne, "require_approval", "forbid", "verify_only", "forbid"},
		{ProfileProdSensitive, ProfileProdSensitive, "forbid", "discover_only", "verify_only", "forbid"},
	}
	for _, tc := range cases {
		p, err := ResolveEngagementPolicy(tc.profile, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.profile, err)
		}
		if p.Profile != tc.wantProfile || p.ScopeExpansion != tc.wantExpansion || p.LateralMovement != tc.wantLateral || p.ActiveExploitation != tc.wantExploit || p.Persistence != tc.wantPersistence {
			t.Fatalf("%s got %+v", tc.profile, p)
		}
	}
}

func TestResolveEngagementPolicyOverrides(t *testing.T) {
	p, err := ResolveEngagementPolicy(ProfileHackerOne, json.RawMessage(`{"scope_expansion":"forbid","cleanup_required":true,"max_target_intents":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.ScopeExpansion != "forbid" || !p.CleanupRequired || p.MaxTargetIntents != 1 || p.LateralMovement != "forbid" {
		t.Fatalf("override merge got %+v", p)
	}
	for _, raw := range []string{
		`{"scope_expansion":"maybe"}`,
		`{"unknown_field":true}`,
		`{"cleanup_required":"yes"}`,
		`not-json`,
	} {
		if _, err := ResolveEngagementPolicy(ProfileGeneric, json.RawMessage(raw)); err == nil {
			t.Fatalf("invalid override %s accepted", raw)
		}
	}
}

func TestMergePolicyOverrides(t *testing.T) {
	merged, err := MergePolicyOverrides(
		json.RawMessage(`{"max_target_intents":8,"scope_expansion":"forbid"}`),
		json.RawMessage(`{"max_target_intents":24}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ResolveEngagementPolicy(ProfileGeneric, merged)
	if err != nil {
		t.Fatal(err)
	}
	if p.MaxTargetIntents != 24 || p.ScopeExpansion != "forbid" {
		t.Fatalf("merged %+v", p)
	}
	// patch 非 object / 已存损坏都要报错
	if _, err := MergePolicyOverrides(nil, json.RawMessage(`[1]`)); err == nil {
		t.Fatal("array patch accepted")
	}
	if _, err := MergePolicyOverrides(json.RawMessage(`not-json`), nil); err == nil {
		t.Fatal("corrupt existing accepted")
	}
}

func TestDefaultMaxTargetIntents(t *testing.T) {
	want := map[string]int{
		ProfileGeneric: 16, ProfileCTFLab: 24, ProfileInternalRedTeam: 32,
		ProfileHackerOne: 12, ProfileProdSensitive: 4,
	}
	for profile, n := range want {
		p, err := ResolveEngagementPolicy(profile, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p.MaxTargetIntents != n {
			t.Fatalf("%s MaxTargetIntents=%d want %d", profile, p.MaxTargetIntents, n)
		}
	}
}
