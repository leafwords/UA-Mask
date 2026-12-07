//go:build !linux

package main

type DesyncManager struct{}

func StartDesyncManager(cfg *Config) (*DesyncManager, error) {
	return nil, nil
}

func (m *DesyncManager) Status() string {
	return "disabled"
}

func (m *DesyncManager) Close() error {
	return nil
}
