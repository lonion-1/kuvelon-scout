package health

type Manifest struct {
	RunID        string `json:"run_id"`
	WAFCount     int    `json:"waf_challenge_count"`
	BlockedCount int    `json:"blocked_count"`
	ExitCode     int    `json:"exit_code"`
}
