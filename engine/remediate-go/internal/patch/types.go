package patch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

type RiskFinding struct {
	BOMRef            string   `json:"bom_ref"`
	Name              string   `json:"name"`
	AssetType         string   `json:"asset_type"`
	Tier              string   `json:"tier"`
	QuantumStatus     string   `json:"quantum_status"`
	RiskScore         int      `json:"risk_score"`
	Severity          string   `json:"severity"`
	HNDLExposed       bool     `json:"hndl_exposed"`
	MoscaUrgencyYears int      `json:"mosca_urgency_years"`
	Locations         []string `json:"locations,omitempty"`
	Recommendation    string   `json:"recommendation"`
}

type RiskReport struct {
	ServiceName           string        `json:"service_name"`
	QuantumReadinessScore float64       `json:"quantum_readiness_score"`
	Findings              []RiskFinding `json:"findings"`
}

type FilePatch struct {
	RuleID         string   `json:"rule_id"`
	FilePath       string   `json:"file_path"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	RelatedBOMRefs []string `json:"related_bom_refs,omitempty"`
	UpdatedContent string   `json:"updated_content"`
	UnifiedDiff    string   `json:"unified_diff"`
}

type RemediationPlan struct {
	ServiceName   string      `json:"service_name"`
	TargetPQC     string      `json:"target_pqc"`
	Patches       []FilePatch `json:"patches"`
	PRTitle       string      `json:"pr_title"`
	PRDescription string      `json:"pr_description"`
}

func LoadRiskReport(path string) (RiskReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return RiskReport{}, fmt.Errorf("read risk report %s: %w", path, err)
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var rep RiskReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return RiskReport{}, fmt.Errorf("parse risk report %s: %w", path, err)
	}
	return rep, nil
}
