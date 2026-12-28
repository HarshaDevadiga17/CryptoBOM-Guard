package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

type Rule struct {
	Pattern            string `json:"pattern"`
	Tier               string `json:"tier"`
	DataClassification string `json:"data_classification"`
	RetentionYears     int    `json:"retention_years"`
	MigrationYears     int    `json:"migration_years,omitempty"`
	compiled           *regexp.Regexp
}

type RetentionPolicy struct {
	CRQCHorizonYears      int    `json:"crqc_horizon_years"`
	DefaultMigrationYears int    `json:"default_migration_years"`
	DefaultTier           string `json:"default_tier"`
	DefaultRetentionYears int    `json:"default_retention_years"`
	Rules                 []Rule `json:"rules"`
}

type ResolvedSensitivity struct {
	Tier               string
	DataClassification string
	RetentionYears     int
	MigrationYears     int
}

func DefaultPolicy() RetentionPolicy {
	p := RetentionPolicy{
		CRQCHorizonYears:      10,
		DefaultMigrationYears: 2,
		DefaultTier:           "tier-1",
		DefaultRetentionYears: 5,
		Rules: []Rule{
			{
				Pattern:            `(?i)payment|card|vault|pci|billing|checkout`,
				Tier:               "tier-0",
				DataClassification: "payment-card-pci",
				RetentionYears:     10,
				MigrationYears:     3,
			},
			{
				Pattern:            `(?i)health|patient|phi|hipaa|medical`,
				Tier:               "tier-0",
				DataClassification: "healthcare-phi",
				RetentionYears:     25,
				MigrationYears:     3,
			},
			{
				Pattern:            `(?i)session|cookie|ephemeral|cache`,
				Tier:               "tier-2",
				DataClassification: "ephemeral-session",
				RetentionYears:     1,
				MigrationYears:     1,
			},
		},
	}
	_ = p.Compile()
	return p
}

func LoadFile(path string) (RetentionPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return RetentionPolicy{}, fmt.Errorf("read policy %s: %w", path, err)
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var p RetentionPolicy
	if err := json.Unmarshal(data, &p); err != nil {
		return RetentionPolicy{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if p.CRQCHorizonYears <= 0 {
		p.CRQCHorizonYears = 10
	}
	if p.DefaultMigrationYears <= 0 {
		p.DefaultMigrationYears = 2
	}
	if p.DefaultTier == "" {
		p.DefaultTier = "tier-1"
	}
	if p.DefaultRetentionYears <= 0 {
		p.DefaultRetentionYears = 5
	}
	if err := p.Compile(); err != nil {
		return RetentionPolicy{}, err
	}
	return p, nil
}

func (p *RetentionPolicy) Compile() error {
	for i := range p.Rules {
		re, err := regexp.Compile("(?i)" + strings.TrimPrefix(p.Rules[i].Pattern, "(?i)"))
		if err != nil {
			return fmt.Errorf("invalid policy pattern %q: %w", p.Rules[i].Pattern, err)
		}
		p.Rules[i].compiled = re
	}
	return nil
}

func (p *RetentionPolicy) Resolve(serviceName string, locations []string) ResolvedSensitivity {
	candidates := append([]string{serviceName}, locations...)
	for _, r := range p.Rules {
		if r.compiled == nil {
			continue
		}
		for _, cand := range candidates {
			if cand != "" && r.compiled.MatchString(cand) {
				mig := r.MigrationYears
				if mig <= 0 {
					mig = p.DefaultMigrationYears
				}
				cls := r.DataClassification
				if cls == "" {
					cls = "classified-asset"
				}
				tier := r.Tier
				if tier == "" {
					tier = p.DefaultTier
				}
				return ResolvedSensitivity{
					Tier:               tier,
					DataClassification: cls,
					RetentionYears:     r.RetentionYears,
					MigrationYears:     mig,
				}
			}
		}
	}

	return ResolvedSensitivity{
		Tier:               p.DefaultTier,
		DataClassification: "standard-internal",
		RetentionYears:     p.DefaultRetentionYears,
		MigrationYears:     p.DefaultMigrationYears,
	}
}
