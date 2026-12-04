package findingprovenance

import (
	"strings"
	"testing"
)

func TestReadProvenance(t *testing.T) {
	m, err := Read("testdata/provenance.json")
	if err != nil || len(m) != 3 || m[101] != "example-a" {
		t.Fatalf("sample map = %v, %v", m, err)
	}
	for input, want := range map[string]string{
		`{"version":2,"findings":[]}`:                                                                        "expected version 1",
		`{"version":1,"findings":null}`:                                                                      "expected version 1",
		`{"version":1,"findings":[{"finding_id":-1,"challenge_id":"x"}]}`:                                    "positive integer",
		`{"version":1,"findings":[{"finding_id":"1","challenge_id":"x"}]}`:                                   "cannot unmarshal",
		`{"version":1,"findings":[{"finding_id":1,"challenge_id":" "}]}`:                                     "nonblank",
		`{"version":1,"findings":[{"finding_id":1,"challenge_id":"x"},{"finding_id":1,"challenge_id":"y"}]}`: "duplicate finding_id 1",
		`{"version":1,"findings":[]}` + " {}":                                                                "expected a single JSON object",
		`{"version":1,"findings":[],"other":false}`:                                                          "unknown field",
	} {
		if _, err := decode(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("decode(%s) error = %v, want %q", input, err, want)
		}
	}
	m, err = decode(strings.NewReader(`{"version":1,"findings":[]}`))
	if err != nil || m.IDs() == nil || len(m.IDs()) != 0 {
		t.Fatalf("explicitly empty map = %v, %v", m, err)
	}
}
