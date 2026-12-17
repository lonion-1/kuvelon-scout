package config

import "errors"

type Policy struct {
	ProgramRPS float64
	GlobalRPS  float64
	HostRPS    float64
}

func (p Policy) Validate() error {
	if p.HostRPS > 1 {
		return errors.New("per-host hard cap 1 rps")
	}
	if p.ProgramRPS > 10 || p.GlobalRPS > 10 {
		return errors.New("program/global plafon 10")
	}
	return nil
}
