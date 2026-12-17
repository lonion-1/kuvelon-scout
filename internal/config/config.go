package config

import (
	"fmt"
	"math"
)

const (
	// DefaultRPS dipakai hanya bila field TOML bernilai 0 (belum diisi).
	DefaultRPS = 1.0
	// MaxHostRPS adalah hard cap per-host.
	MaxHostRPS = 1.0
	// MaxProgramRPS adalah plafon maksimum per-program.
	MaxProgramRPS = 10.0
	// MaxGlobalRPS adalah plafon maksimum global.
	MaxGlobalRPS = 10.0
)

// Policy menyimpan batas rate 3 lapis yang diisi dari file TOML eksternal.
type Policy struct {
	ProgramRPS float64
	GlobalRPS  float64
	HostRPS    float64
}

func validateRPSField(name string, v, maxVal float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("%s tidak valid (NaN/Inf)", name)
	}
	if v < 0 {
		return fmt.Errorf("%s tidak boleh negatif", name)
	}
	if v > maxVal {
		return fmt.Errorf("%s melebihi batas %.0f rps", name, maxVal)
	}
	return nil
}

// Validate menolak nilai NaN, Inf, negatif, serta nilai di atas hard cap.
func (p Policy) Validate() error {
	if err := validateRPSField("host_rps", p.HostRPS, MaxHostRPS); err != nil {
		return err
	}
	if err := validateRPSField("program_rps", p.ProgramRPS, MaxProgramRPS); err != nil {
		return err
	}
	if err := validateRPSField("global_rps", p.GlobalRPS, MaxGlobalRPS); err != nil {
		return err
	}
	return nil
}

// Effective memvalidasi Policy lalu mengganti field 0 (belum diisi) dengan DefaultRPS (1 rps).
func (p Policy) Effective() (Policy, error) {
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	if p.HostRPS == 0 {
		p.HostRPS = DefaultRPS
	}
	if p.ProgramRPS == 0 {
		p.ProgramRPS = DefaultRPS
	}
	if p.GlobalRPS == 0 {
		p.GlobalRPS = DefaultRPS
	}
	return p, nil
}
