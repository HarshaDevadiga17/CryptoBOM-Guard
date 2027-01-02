package scoring

type CBOM struct {
	BOMFormat    string           `json:"bomFormat"`
	SpecVersion  string           `json:"specVersion"`
	SerialNumber string           `json:"serialNumber"`
	Metadata     CBOMMetadata     `json:"metadata"`
	Components   []CBOMComponent  `json:"components"`
	Dependencies []CBOMDependency `json:"dependencies,omitempty"`
}

type CBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type CBOMMetadata struct {
	Timestamp string `json:"timestamp"`
}

type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CBOMComponent struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Properties       []CBOMProperty    `json:"properties,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *CBOMEvidence     `json:"evidence,omitempty"`
}

type CBOMEvidence struct {
	Occurrences []CBOMOccurrence `json:"occurrences,omitempty"`
}

type CBOMOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type CryptoProperties struct {
	AssetType                       string                           `json:"assetType"`
	OID                             string                           `json:"oid,omitempty"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
}

type AlgorithmProperties struct {
	Primitive                string `json:"primitive,omitempty"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	Mode                     string `json:"mode,omitempty"`
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
}

type ProtocolProperties struct {
	Type         string            `json:"type"`
	Version      string            `json:"version,omitempty"`
	CipherSuites []CBOMCipherSuite `json:"cipherSuites,omitempty"`
}

type CBOMCipherSuite struct {
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms,omitempty"`
}

type RelatedCryptoMaterialProperties struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	Size         int    `json:"size,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
}

type MoscaParams struct {
	CRQCHorizonYears      int `json:"crqc_horizon_years"`
	DefaultMigrationYears int `json:"default_migration_years"`
}

type ReportSummary struct {
	TotalCryptoAssets      int `json:"total_crypto_assets"`
	HNDLExposedCount       int `json:"hndl_exposed_count"`
	QuantumVulnerableCount int `json:"quantum_vulnerable_count"`
	BrokenClassicalCount   int `json:"broken_classical_count"`
	PQCReadyCount          int `json:"pqc_ready_count"`
	CriticalCount          int `json:"critical_count"`
	HighCount              int `json:"high_count"`
	MediumCount            int `json:"medium_count"`
	LowCount               int `json:"low_count"`
}

type RiskFinding struct {
	BOMRef             string   `json:"bom_ref"`
	Name               string   `json:"name"`
	AssetType          string   `json:"asset_type"`
	Tier               string   `json:"tier"`
	DataClassification string   `json:"data_classification"`
	RetentionYears     int      `json:"retention_years"`
	MigrationYears     int      `json:"migration_years"`
	MoscaUrgencyYears  int      `json:"mosca_urgency_years"`
	QuantumStatus      string   `json:"quantum_status"`
	RiskScore          int      `json:"risk_score"`
	Severity           string   `json:"severity"`
	HNDLExposed        bool     `json:"hndl_exposed"`
	Locations          []string `json:"locations,omitempty"`
	Recommendation     string   `json:"recommendation"`
}

type RiskReport struct {
	SchemaVersion         string        `json:"schema_version"`
	GeneratedAt           string        `json:"generated_at"`
	ServiceName           string        `json:"service_name"`
	CBOMSerialNumber      string        `json:"cbom_serial_number,omitempty"`
	QuantumReadinessScore float64       `json:"quantum_readiness_score"`
	MoscaParams           MoscaParams   `json:"mosca_params"`
	Summary               ReportSummary `json:"summary"`
	Findings              []RiskFinding `json:"findings"`
}
