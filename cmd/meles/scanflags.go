package main

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/movray/meles/internal/engine/clamd"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/scan"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
)

// scanFlags are shared by all commands that scan.
type scanFlags struct {
	clamd        string
	clamdToken   string
	clamdCA      string
	clamdTimeout time.Duration
	concurrency  int
	maxFileSize  sizeValue
	maxLayerSize sizeValue
	maxFiles     int
	spoolDir     string
	maxSpoolSize sizeValue
	maxDepth     int
	insecure     bool
	mirrors      []string
	// restrict and allowPrivate are only set by commands that scan
	// references from others (operator, server, Harbor adapter).
	restrict     bool
	allowPrivate []string
	anyAddress   bool
}

func (f *scanFlags) register(fs *pflag.FlagSet) {
	f.maxFileSize = 768 << 20
	f.maxLayerSize = 4 << 30
	f.maxSpoolSize = 4 << 30
	fs.StringVar(&f.clamd, "clamd", "unix:///run/clamav/clamd.ctl", "clamd address: unix:///path, tcp://host:3310 or tls://host:3310 (meles clamd-proxy)")
	fs.StringVar(&f.clamdToken, "clamd-token", "", "token for meles clamd-proxy; prefer MELES_CLAMD_TOKEN, a flag is visible in the process list")
	fs.StringVar(&f.clamdCA, "clamd-ca", "", "CA certificate (PEM) of meles clamd-proxy; default: system roots")
	fs.DurationVar(&f.clamdTimeout, "clamd-timeout", 5*time.Minute, "wait this long for clamd's verdict on a file (and for each chunk sent); keep it above clamd's MaxScanTime")
	fs.IntVar(&f.concurrency, "concurrency", 4, "parallel clamd sessions per scan")
	fs.Var(&f.maxFileSize, "max-file-size", "skip and report files larger than this, at most 2047M (ClamAV's limit); keep it at or below clamd's StreamMaxLength and MaxFileSize")
	fs.Var(&f.maxLayerSize, "max-layer-size", "fail on layers larger than this (uncompressed)")
	fs.IntVar(&f.maxFiles, "max-files", 500000, "fail on layers with more entries than this")
	fs.StringVar(&f.spoolDir, "spool-dir", "", "directory for temporary copies of images and packages that are unpacked: squashfs, EROFS, ext4, FAT, partitioned disks, initramfs, AppImage, deb, rpm, PHAR, static libraries (default: $TMPDIR)")
	fs.Var(&f.maxSpoolSize, "max-spool-size", "disk space for those copies, shared by all scans of the process; an image that does not fit is reported as skipped (0 = unpack nothing, also no compressed files)")
	fs.IntVar(&f.maxDepth, "max-unpack-depth", scan.DefaultMaxUnpackDepth, fmt.Sprintf("how deep images and archives in images are unpacked, at most %d; deeper ones are scanned as a whole and reported as skipped", scan.MaxUnpackDepthLimit))
	fs.BoolVar(&f.insecure, "insecure-registry", false, "allow plain HTTP registries")
	fs.StringSliceVar(&f.mirrors, "registry-mirror", nil, "pull a registry's images from a mirror first, e.g. docker.io=harbor.example.com/dockerhub (a Harbor proxy cache project); repeatable or comma-separated; the registry itself is the fallback")
}

// registerNetwork restricts the addresses the command connects to for
// registries, see source.Network.
func (f *scanFlags) registerNetwork(fs *pflag.FlagSet) {
	f.restrict = true
	fs.StringSliceVar(&f.allowPrivate, "allow-private-registry", nil, "registries that may use private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7): host, host:port, *.domain or a network such as 10.0.0.0/8; repeatable or comma-separated. Mirror hosts are allowed; loopback and link-local addresses never")
	fs.BoolVar(&f.anyAddress, "allow-any-registry-address", false, "for local development only: connect to any address for registries, loopback included, as the CLI does")
}

func (f *scanFlags) scanner(cache *scan.Cache) (*scan.Scanner, error) {
	c, err := clamd.New(f.clamd)
	if err != nil {
		return nil, err
	}
	c.Token = f.clamdToken
	if f.clamdTimeout <= 0 {
		return nil, fmt.Errorf("--clamd-timeout must be greater than 0")
	}
	c.Timeout = f.clamdTimeout
	if f.clamdCA != "" {
		if c.TLSConfig, err = clamd.LoadCA(f.clamdCA); err != nil {
			return nil, fmt.Errorf("--clamd-ca: %w", err)
		}
	}
	var mirrors []source.Mirror
	for _, m := range f.mirrors {
		mm, err := source.ParseMirror(m)
		if err != nil {
			return nil, fmt.Errorf("--registry-mirror: %w", err)
		}
		mirrors = append(mirrors, mm)
	}
	allow, err := source.ParseAllowPrivate(f.allowPrivate)
	if err != nil {
		return nil, fmt.Errorf("--allow-private-registry: %w", err)
	}
	if f.concurrency < 1 {
		return nil, fmt.Errorf("--concurrency must be at least 1")
	}
	if f.maxFileSize <= 0 {
		return nil, fmt.Errorf("--max-file-size must be greater than 0")
	}
	if f.maxFileSize > clamd.MaxFileSize {
		return nil, fmt.Errorf("--max-file-size %s: ClamAV cannot scan files larger than 2G minus 1 byte, use at most 2047M", f.maxFileSize.String())
	}
	if f.maxDepth < 1 || f.maxDepth > scan.MaxUnpackDepthLimit {
		return nil, fmt.Errorf("--max-unpack-depth must be from 1 to %d", scan.MaxUnpackDepthLimit)
	}
	var sp *spool.Spool
	if f.maxSpoolSize > 0 {
		sp = spool.New(f.spoolDir, int64(f.maxSpoolSize))
	}
	return &scan.Scanner{
		Engine:         c,
		Spool:          sp,
		Limits:         extract.Limits{MaxFileSize: int64(f.maxFileSize), MaxLayerSize: int64(f.maxLayerSize), MaxFiles: f.maxFiles},
		Concurrency:    f.concurrency,
		Cache:          cache,
		MaxUnpackDepth: f.maxDepth,
		Source: source.Options{
			Insecure: f.insecure, Mirrors: mirrors, Logger: slog.Default(),
			Network: source.Network{Restrict: f.restrict && !f.anyAddress, AllowPrivate: allow},
		},
		Logger: slog.Default(),
	}, nil
}

// sizeValue is a byte size flag that accepts suffixes: 512K, 25M, 4G.
type sizeValue int64

func (s *sizeValue) String() string { return formatSize(int64(*s)) }
func (s *sizeValue) Type() string   { return "size" }

func (s *sizeValue) Set(v string) error {
	n, err := parseSize(v)
	if err != nil {
		return err
	}
	*s = sizeValue(n)
	return nil
}

func parseSize(v string) (int64, error) {
	v = strings.TrimSpace(strings.ToUpper(v))
	v = strings.TrimSuffix(strings.TrimSuffix(v, "B"), "I")
	mult := int64(1)
	if v != "" {
		switch v[len(v)-1] {
		case 'K':
			mult = 1 << 10
		case 'M':
			mult = 1 << 20
		case 'G':
			mult = 1 << 30
		}
		if mult > 1 {
			v = v[:len(v)-1]
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q (examples: 512K, 25M, 4G)", v)
	}
	return n * mult, nil
}

func formatSize(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%dG", n>>30)
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%dM", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%dK", n>>10)
	}
	return strconv.FormatInt(n, 10)
}
