package db

import "testing"

func TestDomainSuffixAndCanonicalIPIntercept(t *testing.T) {
	rules := []AssetInterceptRule{
		{ID: 1, Enabled: true, Kind: "domain_suffix", Pattern: "*.Example.COM."},
		{ID: 2, Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"},
		{ID: 3, Enabled: true, Kind: "exact_ip", Pattern: "::1"},
	}

	// Subdomain and apex match domain_suffix; lookalike badexample.com does NOT!
	if _, _, ok := MatchAssetInterceptRules(rules, []string{"api.example.com"}, nil, nil); !ok {
		t.Fatal("subdomain should match domain_suffix")
	}
	if _, _, ok := MatchAssetInterceptRules(rules, []string{"EXAMPLE.COM"}, nil, nil); !ok {
		t.Fatal("apex should match domain_suffix")
	}
	if _, _, ok := MatchAssetInterceptRules(rules, []string{"badexample.com"}, nil, nil); ok {
		t.Fatal("badexample.com must NOT match domain_suffix example.com")
	}

	// IPv4-mapped IPv6 and expanded IPv6 must match canonicalized exact_ip!
	if _, _, ok := MatchAssetInterceptRules(rules, nil, []string{"::ffff:127.0.0.1"}, nil); !ok {
		t.Fatal("::ffff:127.0.0.1 must match exact_ip 127.0.0.1")
	}
	if _, _, ok := MatchAssetInterceptRules(rules, nil, []string{"0:0:0:0:0:0:0:1%lo"}, nil); !ok {
		t.Fatal("expanded IPv6 with zone must match exact_ip ::1")
	}
}

func TestCompanyAndCollectionScopedTaskBlocksPublicDrift(t *testing.T) {
	cid := int64(7)
	colID := int64(9)

	// Task scoped ONLY to a company or collection must NOT fail open on arbitrary public hosts!
	for _, scopeRow := range []TaskScope{
		{Kind: "company", CompanyID: &cid, Source: "manual", ApprovedByOperator: true},
		{Kind: "collection", CollectionID: &colID, Source: "manual", ApprovedByOperator: true},
	} {
		dec, pKind, pVal := evaluateAutoScope([]TaskScope{scopeRow}, TaskScope{Kind: "subdomain", Domain: "drift.unrelated-public.org"})
		if dec != autoScopePending || pKind != "subdomain" || pVal != "drift.unrelated-public.org" {
			t.Fatalf("scope %s: expected autoScopePending for unrelated host, got dec=%v kind=%q val=%q", scopeRow.Kind, dec, pKind, pVal)
		}
	}

	// Runtime agent-added scope (approved_by_operator=false) must NOT widen authorized containment!
	existing := []TaskScope{
		{Kind: "root_domain", Domain: "corp.test", Source: "manual", ApprovedByOperator: true},
		{Kind: "root_domain", Domain: "evil-widened.org", Source: "agent", ApprovedByOperator: false},
	}
	dec, _, _ := evaluateAutoScope(existing, TaskScope{Kind: "subdomain", Domain: "api.evil-widened.org"})
	if dec != autoScopePending {
		t.Fatalf("unapproved agent scope widened authorized containment: dec=%v", dec)
	}

	// PG round-trip: manual/seed stamp approved_by_operator=true, agent keeps false, company expansion allows owned domain and blocks external drift.
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	compID, added, _, _, _, err := d.Companies().CreateCompanyWithScope("P0ScopeCorp", "", []ScopeInput{{Kind: "domain", Value: "p0scopecorp.com"}}, "test")
	if err != nil || added != 1 {
		t.Fatalf("CreateCompanyWithScope: err=%v added=%d", err, added)
	}
	defer func() { _ = d.Companies().DeleteCompany(compID) }()

	task, err := d.CreateTask("scope drift pg", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "company", "P0ScopeCorp", "operator", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(task.ID, "root_domain", "agent-unapproved.com", "runtime", "agent"); err != nil {
		t.Fatal(err)
	}

	// Company-owned asset -> allowed into auto scope!
	if err := as.AddAutoScope(task.ID, "subdomain", "sub.p0scopecorp.com", "", ""); err != nil {
		t.Fatal(err)
	}
	// Unrelated public asset -> routed to pending_scope, NOT added to task_scope!
	if err := as.AddAutoScope(task.ID, "subdomain", "drift.external-cdn.org", "", ""); err != nil {
		t.Fatal(err)
	}

	scopes, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	seenSub, seenDrift := false, false
	for _, r := range scopes {
		if r.Kind == "company" && !r.ApprovedByOperator {
			t.Fatal("manual company scope must have ApprovedByOperator=true")
		}
		if r.Domain == "agent-unapproved.com" && r.ApprovedByOperator {
			t.Fatal("agent scope must have ApprovedByOperator=false")
		}
		if r.Domain == "sub.p0scopecorp.com" {
			seenSub = true
		}
		if r.Domain == "drift.external-cdn.org" {
			seenDrift = true
		}
	}
	if !seenSub || seenDrift {
		t.Fatalf("expected company asset in task_scope (%v) and external drift blocked (%v)", seenSub, seenDrift)
	}
}
