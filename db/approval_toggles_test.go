package db

import (
	"testing"
)

func TestTaskApprovalSettingsRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	boolPtr := func(v bool) *bool { return &v }
	cases := []struct {
		name               string
		scopeIn, policyIn  *bool
		wantScope, wantPol bool
	}{
		{"defaults", nil, nil, true, true},
		{"scope_off", boolPtr(false), boolPtr(true), false, true},
		{"policy_off", boolPtr(true), boolPtr(false), true, false},
		{"both_off", boolPtr(false), boolPtr(false), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTaskWithOptions("approval toggles "+tc.name, "round trip", TaskCreateOptions{
				ScopeApprovalEnabled:  tc.scopeIn,
				PolicyApprovalEnabled: tc.policyIn,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)

			if task.ScopeApprovalEnabled != tc.wantScope || task.PolicyApprovalEnabled != tc.wantPol {
				t.Fatalf("created task flags = (%v,%v), want (%v,%v)", task.ScopeApprovalEnabled, task.PolicyApprovalEnabled, tc.wantScope, tc.wantPol)
			}
			gotScope, gotPol, err := d.TaskApprovalSettings(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if gotScope != tc.wantScope || gotPol != tc.wantPol {
				t.Fatalf("TaskApprovalSettings = (%v,%v), want (%v,%v)", gotScope, gotPol, tc.wantScope, tc.wantPol)
			}
			fetched, err := d.GetTask(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if fetched.ScopeApprovalEnabled != tc.wantScope || fetched.PolicyApprovalEnabled != tc.wantPol {
				t.Fatalf("GetTask flags = (%v,%v), want (%v,%v)", fetched.ScopeApprovalEnabled, fetched.PolicyApprovalEnabled, tc.wantScope, tc.wantPol)
			}
		})
	}
}

func TestScopeApprovalDisabledAutoExpands(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	off := false
	task, err := d.CreateTaskWithOptions("scope approval off", "auto expand", TaskCreateOptions{
		EngagementProfile:    ProfileGeneric,
		ScopeApprovalEnabled: &off,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "ip", "10.10.1.1", "seed", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(task.ID, "ip", "", "", "10.10.2.5"); err != nil {
		t.Fatal(err)
	}
	pending, err := as.ListPendingScope(task.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending_scope rows when scope_approval_enabled=false, got %d", len(pending))
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.Kind == "ip" && r.Net == "10.10.2.5/32" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected 10.10.2.5/32 to be auto-expanded into task_scope, got %+v", rows)
	}
}
