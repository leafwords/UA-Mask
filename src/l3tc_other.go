//go:build !linux

package main

import "fmt"

type L3TCManager struct {
	status string
}

func (cfg *Config) hasAnyL3Enabled() bool {
	return cfg.L3TTL || cfg.L3IPID || cfg.L3TCPTS || cfg.L3TCPWin || cfg.L3BlockQUIC
}

func StartL3TCManager(cfg *Config) (*L3TCManager, error) {
	if !cfg.hasAnyL3Enabled() {
		return &L3TCManager{status: "disabled"}, nil
	}
	return &L3TCManager{status: "unsupported (non-linux)"}, fmt.Errorf("L3 TCX eBPF is only supported on Linux")
}

func (m *L3TCManager) Status() string {
	if m == nil || m.status == "" {
		return "disabled"
	}
	return m.status
}

func (m *L3TCManager) Reload() error {
	return nil
}

func (m *L3TCManager) Close() error {
	return nil
}
