package agent

import (
	"encoding/json"
	"log"
	"sort"

	"github.com/Autumn-27/artex/db"
)

type findingFingerprintMatch struct {
	FindingID   int64
	NodeID      int64
	Fingerprint string
	CrossTask   bool
	SourceTask  int64
}

// FindingFingerprint 生成确定性漏洞指纹（委托 db.FindingFingerprint）。
func FindingFingerprint(in db.RecordFindingInput) string {
	return db.FindingFingerprint(in)
}

// fingerprintDuplicate 在本任务、关联源任务以及共享相同资产的其他未删除任务中检索确定性指纹命中。
func (t *ToolSet) fingerprintDuplicate(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	if t.ts == nil {
		return findingFingerprintMatch{}, false
	}
	candFP := FindingFingerprint(in)
	if candFP == "" {
		return findingFingerprintMatch{}, false
	}
	nodes, err := t.ts.ListByKindWithSources(db.KindFinding, 500)
	if err != nil {
		log.Printf("[dedup] fingerprint lookup skipped: list findings failed: %v", err)
		return findingFingerprintMatch{}, false
	}
	if len(in.AssetIDs) > 0 {
		if cross, err := t.ts.FindingsSharingAssets(in.AssetIDs, t.taskID, 100); err == nil {
			seen := make(map[int64]bool, len(nodes))
			for _, n := range nodes {
				if n != nil {
					seen[n.ID] = true
				}
			}
			for _, n := range cross {
				if n != nil && !seen[n.ID] {
					nodes = append(nodes, n)
				}
			}
		}
	}
	if len(nodes) == 0 {
		return findingFingerprintMatch{}, false
	}
	if err := t.ts.PopulateFindingTrafficIDs(nodes); err != nil {
		log.Printf("[dedup] fingerprint lookup skipped: populate finding ids failed: %v", err)
		return findingFingerprintMatch{}, false
	}
	findingIDs := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		if n != nil && n.FindingID > 0 {
			findingIDs = append(findingIDs, n.FindingID)
		}
	}
	if len(findingIDs) == 0 {
		return findingFingerprintMatch{}, false
	}
	meta, err := t.ts.FindingDedupMetadata(findingIDs)
	if err != nil {
		log.Printf("[dedup] fingerprint lookup skipped: load finding metadata failed: %v", err)
		return findingFingerprintMatch{}, false
	}
	// 同任务活跃漏洞优先命中（便于合并 yields 边与流量绑定），其次按最新 ID。
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].Inherited != nodes[j].Inherited {
			return !nodes[i].Inherited
		}
		return nodes[i].ID > nodes[j].ID
	})
	for _, n := range nodes {
		if n == nil || n.FindingID <= 0 || n.State == "dismissed" {
			continue
		}
		m := meta[n.FindingID]
		if db.IsDismissedFindingStatus(m.Status) {
			continue
		}
		var payload struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Status    string `json:"status"`
			RouteKey  string `json:"route_key"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		if db.IsDismissedFindingStatus(payload.Status) {
			continue
		}
		routeKey := m.RouteKey
		if routeKey == "" {
			routeKey = payload.RouteKey
		}
		existingFP := FindingFingerprint(db.RecordFindingInput{
			VulnClass: payload.VulnClass,
			Name:      payload.Name,
			Summary:   payload.Summary,
			Evidence:  payload.Evidence.PoC,
			AssetIDs:  m.AssetIDs,
			RouteKey:  routeKey,
		})
		if existingFP != "" && existingFP == candFP {
			log.Printf("[dedup] deterministic fingerprint matched finding_id=%d node_id=%d fp=%s cross_task=%t",
				n.FindingID, n.ID, candFP, n.Inherited)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: candFP,
				CrossTask:   n.Inherited,
				SourceTask:  n.SourceTaskID,
			}, true
		}
	}
	return findingFingerprintMatch{}, false
}
