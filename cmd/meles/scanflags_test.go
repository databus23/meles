package main

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestScanFlagsMaxUnpackDepth(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    int
		wantErr string
	}{
		{"default", nil, 2, ""},
		{"lowest", []string{"--max-unpack-depth=1"}, 1, ""},
		{"highest", []string{"--max-unpack-depth=16"}, 16, ""},
		{"zero", []string{"--max-unpack-depth=0"}, 0, "--max-unpack-depth must be from 1 to 16"},
		{"above the limit", []string{"--max-unpack-depth=17"}, 0, "--max-unpack-depth must be from 1 to 16"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var f scanFlags
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			f.register(fs)
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			s, err := f.scanner(nil)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.MaxUnpackDepth != tt.want {
				t.Errorf("MaxUnpackDepth = %d, want %d", s.MaxUnpackDepth, tt.want)
			}
		})
	}
}
