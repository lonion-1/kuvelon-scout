package config

import (
	"math"
	"testing"
)

func TestPolicy_ValidateAndEffective(t *testing.T) {
	invalid := []Policy{
		{HostRPS: 1.1},
		{HostRPS: -0.1},
		{HostRPS: math.NaN()},
		{HostRPS: math.Inf(1)},
		{ProgramRPS: 10.1},
		{ProgramRPS: math.Inf(-1)},
		{GlobalRPS: 10.1},
		{GlobalRPS: math.NaN()},
		{GlobalRPS: -1},
	}
	for _, p := range invalid {
		if err := p.Validate(); err == nil {
			t.Errorf("Policy %+v seharusnya gagal Validate()", p)
		}
	}

	eff, err := (Policy{HostRPS: 0.5, ProgramRPS: 0, GlobalRPS: 5}).Effective()
	if err != nil {
		t.Fatalf("Effective() gagal: %v", err)
	}
	if eff.HostRPS != 0.5 || eff.ProgramRPS != 1.0 || eff.GlobalRPS != 5.0 {
		t.Fatalf("hasil Effective() tidak sesuai: %+v", eff)
	}
}
