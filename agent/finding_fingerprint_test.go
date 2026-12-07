package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingFingerprintSynonymsAndCrossTaskDedup(t *testing.T) {
	// English "SQL Injection" and Chinese "SQL注入" on the same endpoint & params must match!
	en := db.RecordFindingInput{
		VulnClass: "SQL Injection",
		Name:      "Search SQLi",
		Summary:   "GET https://shop.corp.test/api/v1/items?id=1&sort=asc is injectable",
		AssetIDs:  []int64{42, 10},
	}
	zh := db.RecordFindingInput{
		VulnClass: "SQL注入",
		Name:      "商品搜索接口布尔盲注",
		Summary:   "复核确认 https://SHOP.CORP.TEST/api/v1/items/?sort=desc&id=2 存在注入",
		AssetIDs:  []int64{10, 42, 10},
	}
	fp1 := FindingFingerprint(en)
	fp2 := FindingFingerprint(zh)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("synonym findings must match: fp1=%q fp2=%q", fp1, fp2)
	}

	// Different parameter or path must NOT collide.
	diffParam := en
	diffParam.Summary = "GET https://shop.corp.test/api/v1/items?category=1 is injectable"
	if fp3 := FindingFingerprint(diffParam); fp3 == "" || fp3 == fp1 {
		t.Fatalf("different param collided: fp1=%q fp3=%q", fp1, fp3)
	}

	// Real PG test: cross-task shared-asset dedup + soft-deleted task exclusion + force_register override.
	d := testDB(t)
	defer d.Close()

	t1, err := d.CreateTask("task 1", "dedup src", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(t1.ID) }()
	t2, err := d.CreateTask("task 2", "dedup dst", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(t2.ID) }()

	aid, err := d.Assets().UpsertIP(db.UpsertIPReq{TaskID: t1.ID, IP: "198.51.100.88"})
	if err != nil {
		t.Fatal(err)
	}

	ts1 := NewToolSet(d.Exploration(t1.ExplorationID), "worker-1")
	ts1.SetTaskID(t1.ID)
	r1, err := ts1.addFinding().Call(context.Background(), []byte(`{"vulnclass":"SQL Injection","severity":"high","name":"Login SQLi","summary":"POST https://portal.corp.test/api/login?user=admin","asset_ids":[`+itoa64(aid)+`]}`), nil)
	if err != nil || r1.IsError {
		t.Fatalf("t1 report_finding: err=%v out=%s", err, r1.Flatten())
	}

	// Unrelated task t2 sharing asset aid hits cross-task fingerprint dedup!
	ts2 := NewToolSet(d.Exploration(t2.ExplorationID), "worker-2")
	ts2.SetTaskID(t2.ID)
	r2, err := ts2.addFinding().Call(context.Background(), []byte(`{"vulnclass":"SQL注入","severity":"high","name":"登录接口注入","summary":"复测 https://PORTAL.CORP.TEST/api/login/?user=guest","asset_ids":[`+itoa64(aid)+`]}`), nil)
	if err != nil || r2.IsError {
		t.Fatalf("t2 report_finding: err=%v out=%s", err, r2.Flatten())
	}
	if !strings.Contains(r2.Flatten(), `"duplicate_not_registered"`) || !strings.Contains(r2.Flatten(), `"cross_task":true`) {
		t.Fatalf("expected cross-task fingerprint suppression, got: %s", r2.Flatten())
	}

	// Soft-deleting t1 must exclude its findings from blocking t2!
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, t1.ID); err != nil {
		t.Fatal(err)
	}
	r3, err := ts2.addFinding().Call(context.Background(), []byte(`{"vulnclass":"SQL注入","severity":"high","name":"登录接口注入","summary":"复测 https://PORTAL.CORP.TEST/api/login/?user=guest","asset_ids":[`+itoa64(aid)+`]}`), nil)
	if err != nil || r3.IsError || strings.Contains(r3.Flatten(), "duplicate_not_registered") {
		t.Fatalf("soft-deleted task finding must not block t2 registration, got: %s", r3.Flatten())
	}

	// force_register=true overrides same-task fingerprint dedup.
	r4, err := ts2.addFinding().Call(context.Background(), []byte(`{"force_register":true,"vulnclass":"SQLi","severity":"high","name":"Second SQLi on login","summary":"POST https://portal.corp.test/api/login?user=admin distinct sink","asset_ids":[`+itoa64(aid)+`]}`), nil)
	if err != nil || r4.IsError || strings.Contains(r4.Flatten(), "duplicate_not_registered") {
		t.Fatalf("force_register=true must bypass fingerprint suppression, got: %s", r4.Flatten())
	}
}

func itoa64(n int64) string {
	const digits = "0123456789"
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n%10]
		n /= 10
	}
	return string(buf[i:])
}
