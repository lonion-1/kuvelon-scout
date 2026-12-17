package events

type Fingerprint struct {
	Status      int               `json:"status"`
	TLSIssuer   string            `json:"tls_issuer"`
	TLSSAN      []string          `json:"tls_san"`
	TLSExpiry   string            `json:"tls_expiry"`
	FinalURL    string            `json:"final_url_canonical"`
	FaviconMMH3 int32             `json:"favicon_mmh3"`
	FaviconSHA  string            `json:"favicon_sha256"`
	Headers     map[string]string `json:"headers"`
	Title       string            `json:"title_normalized"`
}
type Event struct {
	SchemaVersion int         `json:"schema_version"`
	EventID       string      `json:"event_id"`
	RunID         string      `json:"run_id"`
	TS            string      `json:"ts"`
	Tool          string      `json:"tool"`
	ToolVersion   string      `json:"tool_version"`
	WatchID       string      `json:"watch_id"`
	Host          string      `json:"host"`
	ScopeStatus   string      `json:"scope_status"`
	HTTPStatus    int         `json:"http_status"`
	RetryAfter    *int        `json:"retry_after_sec"`
	Findings      int         `json:"findings_count"`
	PipelineDone  bool        `json:"pipeline_done"`
	IsArchived    bool        `json:"is_archived"`
	AssetHash     string      `json:"asset_hash"`
	FindingClass  *string     `json:"finding_class"`
	EvidenceHash  string      `json:"evidence_hash"`
	WAF           bool        `json:"waf_challenge"`
	Blocked       bool        `json:"blocked"`
	Fingerprint   Fingerprint `json:"fingerprint"`
}

func Validate(e Event) bool {
	return e.SchemaVersion == 2 && !e.IsArchived && e.EventID != "" && e.AssetHash != ""
}
