package main

import (
	"fmt"
	"time"

	"github.com/movray/meles/internal/ignore"
)

// loadIgnoreFile reads --ignorefile; an invalid rule is a configuration
// error.
func loadIgnoreFile(path string) (*ignore.Rules, error) {
	rules, err := ignore.Load(path, time.Now())
	if err != nil {
		return nil, fmt.Errorf("--ignorefile: %w", err)
	}
	return rules, nil
}
