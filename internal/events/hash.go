package events

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

const (
	domainAssetV2    = "kuvelon-scout:asset:v2\x00"
	domainEvidenceV2 = "kuvelon-scout:evidence:v2\x00"
	domainEventV2    = "kuvelon-scout:event:v2\x00"
)

func normalizeHashHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func domainSHA256(domain string, v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		// Fallback defensif bila struct gagal diserialisasi (seharusnya tidak terjadi).
		sum := sha256.Sum256([]byte(domain))
		return hex.EncodeToString(sum[:])
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// AssetHash menghasilkan identitas stabil aset dari watch_id, host, dan final URL kanonis.
func AssetHash(watchID, host, finalURLCanonical string) string {
	payload := struct {
		FinalURLCanonical string `json:"final_url_canonical"`
		Host              string `json:"host"`
		WatchID           string `json:"watch_id"`
	}{
		FinalURLCanonical: strings.TrimSpace(finalURLCanonical),
		Host:              normalizeHashHost(host),
		WatchID:           strings.TrimSpace(watchID),
	}
	return domainSHA256(domainAssetV2, payload)
}

// EvidenceHash menghitung digest deterministik HANYA dari field stabil:
// mengecualikan ts, run_id, event_id, is_archived, pipeline_done, retry_after_sec,
// tls_expiry (renewal rutin bukan pemicu diff), dan seluruh header volatil.
func EvidenceHash(fp Fingerprint, scopeStatus string, httpStatus int, wafChallenge, blocked bool, findingClass *string) string {
	fc := ""
	if findingClass != nil {
		fc = *findingClass
	}
	payload := struct {
		Blocked           bool              `json:"blocked"`
		FaviconMMH3       int32             `json:"favicon_mmh3"`
		FaviconSHA256     string            `json:"favicon_sha256"`
		FinalURLCanonical string            `json:"final_url_canonical"`
		FindingClass      string            `json:"finding_class"`
		Headers           map[string]string `json:"headers"`
		HTTPStatus        int               `json:"http_status"`
		ScopeStatus       string            `json:"scope_status"`
		Status            int               `json:"status"`
		TitleNormalized   string            `json:"title_normalized"`
		TLSIssuer         string            `json:"tls_issuer"`
		TLSSAN            []string          `json:"tls_san"`
		WAFChallenge      bool              `json:"waf_challenge"`
	}{
		Blocked:           blocked,
		FaviconMMH3:       fp.FaviconMMH3,
		FaviconSHA256:     fp.FaviconSHA256,
		FinalURLCanonical: fp.FinalURLCanonical,
		FindingClass:      fc,
		Headers:           FilterStableHeaders(fp.Headers),
		HTTPStatus:        httpStatus,
		ScopeStatus:       strings.TrimSpace(scopeStatus),
		Status:            fp.Status,
		TitleNormalized:   fp.TitleNormalized,
		TLSIssuer:         fp.TLSIssuer,
		TLSSAN:            SortAndDedupStrings(fp.TLSSAN),
		WAFChallenge:      wafChallenge,
	}
	return domainSHA256(domainEvidenceV2, payload)
}

// EventID membentuk ID idempoten per run untuk pasangan (run_id, watch_id, asset_hash, evidence_hash).
func EventID(runID, watchID, assetHash, evidenceHash string) string {
	payload := struct {
		AssetHash    string `json:"asset_hash"`
		EvidenceHash string `json:"evidence_hash"`
		RunID        string `json:"run_id"`
		WatchID      string `json:"watch_id"`
	}{
		AssetHash:    strings.TrimSpace(assetHash),
		EvidenceHash: strings.TrimSpace(evidenceHash),
		RunID:        strings.TrimSpace(runID),
		WatchID:      strings.TrimSpace(watchID),
	}
	return domainSHA256(domainEventV2, payload)
}

// PopulateEvent melengkapi version, hash stabil, is_archived=false, dan finding_class aman.
func PopulateEvent(e *Event) {
	e.SchemaVersion = SchemaVersionV2
	e.IsArchived = false
	e.Host = normalizeHashHost(e.Host)
	e.Fingerprint.TLSSAN = SortAndDedupStrings(e.Fingerprint.TLSSAN)
	e.Fingerprint.Headers = FilterStableHeaders(e.Fingerprint.Headers)

	if e.Blocked || e.WAFChallenge || e.HTTPStatus == 0 || e.HTTPStatus >= 400 {
		e.FindingClass = nil
	} else {
		e.FindingClass = ProbeCandidatePtr()
	}

	e.AssetHash = AssetHash(e.WatchID, e.Host, e.Fingerprint.FinalURLCanonical)
	e.EvidenceHash = EvidenceHash(e.Fingerprint, e.ScopeStatus, e.HTTPStatus, e.WAFChallenge, e.Blocked, e.FindingClass)
	e.EventID = EventID(e.RunID, e.WatchID, e.AssetHash, e.EvidenceHash)
}
