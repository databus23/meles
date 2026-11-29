package main

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/movray/meles/internal/ignore"
)

// loadIgnoreFile reads --ignorefile and logs a warning for every weak rule
// (no sha256 and no evidence), so that the owner sees it in the CI log.
func loadIgnoreFile(path string, log *slog.Logger) (*ignore.Rules, error) {
	rules, err := ignore.Load(path, time.Now())
	if err != nil {
		return nil, fmt.Errorf("--ignorefile: %w", err)
	}
	for _, w := range rules.Warnings() {
		log.Warn("weak ignore rule", "file", path, "warning", w)
	}
	return rules, nil
}
