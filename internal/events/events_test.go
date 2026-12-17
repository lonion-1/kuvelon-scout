package events

import "testing"

func TestHashStable(t *testing.T) {
	a := Fingerprint{Status: 200, Title: "x", TLSExpiry: "2027-01-01"}
	b := a
	b.TLSExpiry = "2028-01-01"
	if EvidenceHash(a) != EvidenceHash(b) {
		t.Fatal("expiry must not trigger")
	}
	if !Validate(Event{SchemaVersion: 2, EventID: "e", AssetHash: "a"}) {
		t.Fatal("validate")
	}
}
