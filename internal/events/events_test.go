package events

import (
	"encoding/json"
	"testing"
	"time"
)

func TestEvidenceHash_StabilityAndSensitivity(t *testing.T) {
	fp1 := Fingerprint{
		Status:            200,
		TLSIssuer:         "Let's Encrypt",
		TLSSAN:            []string{"b.example.com", "a.example.com"},
		TLSExpiry:         "2027-03-01T00:00:00Z",
		FinalURLCanonical: "https://example.com/",
		FaviconMMH3:       123456,
		FaviconSHA256:     "abc",
		Headers: map[string]string{
			"server":       "nginx",
			"date":         "Thu, 17 Dec 2026 13:00:00 GMT",
			"cf-ray":       "111-CGK",
			"x-request-id": "req-1",
			"set-cookie":   "sid=aaa",
			"x-nonce":      "n1",
		},
		TitleNormalized: "Portal",
	}

	fp2 := Fingerprint{
		Status:            200,
		TLSIssuer:         "Let's Encrypt",
		TLSSAN:            []string{"a.example.com", "b.example.com"},
		TLSExpiry:         "2027-06-01T00:00:00Z", // renewal rutin tidak boleh mengubah hash
		FinalURLCanonical: "https://example.com/",
		FaviconMMH3:       123456,
		FaviconSHA256:     "abc",
		Headers: map[string]string{
			"server":       "nginx",
			"date":         "Fri, 18 Dec 2026 13:00:00 GMT",
			"cf-ray":       "222-SIN",
			"x-request-id": "req-2",
			"set-cookie":   "sid=bbb",
			"x-nonce":      "n2",
		},
		TitleNormalized: "Portal",
	}

	fc := ProbeCandidatePtr()
	h1 := EvidenceHash(fp1, "SCOPED_OK", 200, false, false, fc)
	h2 := EvidenceHash(fp2, "SCOPED_OK", 200, false, false, fc)
	if h1 != h2 {
		t.Fatalf("evidence_hash seharusnya stabil lintas run/renewal: %s vs %s", h1, h2)
	}

	// Perubahan field stabil wajib mengubah hash.
	fp3 := fp2
	fp3.TitleNormalized = "Portal Admin"
	h3 := EvidenceHash(fp3, "SCOPED_OK", 200, false, false, fc)
	if h3 == h1 {
		t.Fatal("perubahan title seharusnya mengubah evidence_hash")
	}

	// Perubahan waf_challenge wajib mengubah hash.
	h4 := EvidenceHash(fp2, "SCOPED_OK", 200, true, false, nil)
	if h4 == h1 {
		t.Fatal("perubahan waf_challenge seharusnya mengubah evidence_hash")
	}
}

func TestPopulateEvent_AndValidate(t *testing.T) {
	e1 := Event{
		RunID:       "run-1",
		TS:          time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC),
		Tool:        "kuvelon-scout",
		ToolVersion: "0.1.0",
		WatchID:     "w-01",
		Host:        "API.Example.COM.",
		ScopeStatus: "SCOPED_OK",
		HTTPStatus:  200,
		Fingerprint: Fingerprint{
			Status:            200,
			FinalURLCanonical: "https://api.example.com/",
			Headers:           map[string]string{"server": "nginx", "cf-ray": "drop-me"},
		},
	}
	PopulateEvent(&e1)
	if err := e1.Validate(); err != nil {
		t.Fatalf("event valid gagal Validate(): %v", err)
	}
	if e1.IsArchived {
		t.Fatal("is_archived wajib mulai false")
	}
	if e1.FindingClass == nil || *e1.FindingClass != FindingClassProbeCandidate {
		t.Fatalf("finding_class seharusnya probe_candidate, dapat %v", e1.FindingClass)
	}
	if _, exists := e1.Fingerprint.Headers["cf-ray"]; exists {
		t.Fatal("cf-ray seharusnya terbuang oleh PopulateEvent")
	}

	// ts berbeda pada run_id sama -> event_id tetap idempoten.
	e2 := e1
	e2.TS = e1.TS.Add(5 * time.Minute)
	PopulateEvent(&e2)
	if e1.EventID != e2.EventID {
		t.Fatalf("event_id seharusnya idempoten walau ts berubah: %s vs %s", e1.EventID, e2.EventID)
	}

	// run_id berbeda -> event_id berubah, evidence_hash tetap sama.
	e3 := e1
	e3.RunID = "run-2"
	PopulateEvent(&e3)
	if e3.EventID == e1.EventID {
		t.Fatal("event_id seharusnya berbeda saat run_id berubah")
	}
	if e3.EvidenceHash != e1.EvidenceHash {
		t.Fatal("evidence_hash seharusnya sama lintas run_id")
	}

	// Validasi penolakan invariant.
	badArchived := e1
	badArchived.IsArchived = true
	if err := badArchived.Validate(); err == nil {
		t.Fatal("is_archived=true seharusnya ditolak")
	}

	badBlockedFC := e1
	badBlockedFC.Blocked = true
	badBlockedFC.FindingClass = ProbeCandidatePtr()
	if err := badBlockedFC.Validate(); err == nil {
		t.Fatal("finding_class saat blocked=true seharusnya ditolak")
	}

	badNegRetry := e1
	neg := -1
	badNegRetry.RetryAfterSec = &neg
	if err := badNegRetry.Validate(); err == nil {
		t.Fatal("retry_after_sec negatif seharusnya ditolak")
	}

	badVolHeader := e1
	badVolHeader.Fingerprint.Headers = map[string]string{"date": "Thu, 17 Dec 2026 13:00:00 GMT"}
	if err := badVolHeader.Validate(); err == nil {
		t.Fatal("header volatil di fingerprint.headers seharusnya ditolak")
	}

	// Cek nama field JSON sesuai scout-event.v2.
	raw, err := json.Marshal(e1)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema_version", "event_id", "run_id", "is_archived", "asset_hash", "finding_class", "evidence_hash", "waf_challenge", "blocked", "fingerprint"} {
		if _, ok := m[key]; !ok {
			t.Errorf("field JSON %q tidak ada di output scout-event.v2", key)
		}
	}
}
