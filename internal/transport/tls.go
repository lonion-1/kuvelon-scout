package transport

import (
	"crypto/tls"
	"time"
)

const maxTLSSANs = 50

// TLSSummary adalah ringkasan metadata sertifikat dan negosiasi TLS untuk event JSONL.
type TLSSummary struct {
	Version     string    `json:"version,omitempty"`
	CipherSuite string    `json:"cipher_suite,omitempty"`
	ServerName  string    `json:"server_name,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	SubjectCN   string    `json:"subject_cn,omitempty"`
	SANs        []string  `json:"sans,omitempty"`
	NotBefore   time.Time `json:"not_before,omitempty"`
	NotAfter    time.Time `json:"not_after,omitempty"`
	Expired     bool      `json:"expired"`
	SelfSigned  bool      `json:"self_signed"`
	Verified    bool      `json:"verified"`
}

// BuildTLSConfig menetapkan minimum TLS 1.2 dan menghormati opt-in InsecureSkipVerify (default false).
func BuildTLSConfig(insecureSkipVerify bool) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}

// SummarizeTLS mengekstrak metadata ringkas sertifikat leaf dengan SAN dibatasi dan didedup.
func SummarizeTLS(state *tls.ConnectionState, now time.Time) *TLSSummary {
	if state == nil {
		return nil
	}
	sum := &TLSSummary{
		Version:     tlsVersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		ServerName:  state.ServerName,
		Verified:    len(state.VerifiedChains) > 0,
	}
	if len(state.PeerCertificates) == 0 {
		return sum
	}

	leaf := state.PeerCertificates[0]
	sum.Issuer = leaf.Issuer.CommonName
	if sum.Issuer == "" {
		sum.Issuer = leaf.Issuer.String()
	}
	sum.SubjectCN = leaf.Subject.CommonName
	sum.NotBefore = leaf.NotBefore.UTC()
	sum.NotAfter = leaf.NotAfter.UTC()
	sum.Expired = now.UTC().After(leaf.NotAfter) || now.UTC().Before(leaf.NotBefore)
	if leaf.Issuer.String() == leaf.Subject.String() && leaf.CheckSignatureFrom(leaf) == nil {
		sum.SelfSigned = true
	}

	seen := make(map[string]bool)
	addSAN := func(s string) {
		if s == "" || seen[s] || len(sum.SANs) >= maxTLSSANs {
			return
		}
		seen[s] = true
		sum.SANs = append(sum.SANs, s)
	}
	for _, dns := range leaf.DNSNames {
		addSAN(dns)
	}
	for _, ip := range leaf.IPAddresses {
		addSAN(ip.String())
	}
	return sum
}
