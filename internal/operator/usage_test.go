package operator

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/movray/meles/api/v1alpha1"
	"github.com/movray/meles/internal/ignore"
)

func TestRuleUsage(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) metav1.Time { return metav1.NewTime(now.Add(-d)) }
	shaA, shaB, shaC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	broad := ignore.Rule{Name: "known#1", Path: "/usr/src/php.tar.xz", Reason: "r", Expires: "2027-06-30"}
	pinned := ignore.Rule{Name: "known#2", SHA256: shaA, Reason: "r", Expires: "2027-06-30"}
	match := func(rule string) *v1alpha1.IgnoreMatch {
		return &v1alpha1.IgnoreMatch{Rule: rule, Source: "known", Reason: "r", Expires: "2027-06-30"}
	}
	report := func(name, rule, sha string) v1alpha1.MalwareReport {
		return v1alpha1.MalwareReport{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name},
			Status:     v1alpha1.ReportData{Skipped: []v1alpha1.Skipped{{Path: "/usr/src/php.tar.xz", SHA256: sha, Ignored: match(rule)}}},
		}
	}
	reviewed := []v1alpha1.RuleUsage{{Name: "known#1", Since: ago(48 * time.Hour), Contents: []v1alpha1.IgnoredContent{{SHA256: shaA}}}}

	tests := []struct {
		name     string
		rules    []ignore.Rule
		reports  []v1alpha1.MalwareReport
		prev     []v1alpha1.RuleUsage
		matches  int
		contents int
		fresh    []string // sha256 of new contents
		unused   bool
	}{
		{"new rule learns its contents", []ignore.Rule{broad}, []v1alpha1.MalwareReport{report("a", "known#1", shaA), report("b", "known#1", shaB)}, nil, 2, 2, nil, false},
		{"within the first hour still learning", []ignore.Rule{broad}, []v1alpha1.MalwareReport{report("b", "known#1", shaB)},
			[]v1alpha1.RuleUsage{{Name: "known#1", Since: ago(10 * time.Minute), Contents: []v1alpha1.IgnoredContent{{SHA256: shaA}}}}, 1, 2, nil, false},
		{"known content is quiet", []ignore.Rule{broad}, []v1alpha1.MalwareReport{report("a", "known#1", shaA)}, reviewed, 1, 1, nil, false},
		{"new content under a reviewed rule", []ignore.Rule{broad}, []v1alpha1.MalwareReport{report("a", "known#1", shaA), report("c", "known#1", shaC), report("d", "known#1", shaC)}, reviewed, 3, 2, []string{shaC}, false},
		{"first content after the learning period is not new", []ignore.Rule{broad}, []v1alpha1.MalwareReport{report("a", "known#1", shaA)},
			[]v1alpha1.RuleUsage{{Name: "known#1", Since: ago(48 * time.Hour)}}, 1, 1, nil, false},
		{"a pinned rule keeps no contents", []ignore.Rule{pinned}, []v1alpha1.MalwareReport{report("a", "known#2", shaA)}, nil, 1, 0, nil, false},
		{"other sources and expired matches do not count", []ignore.Rule{broad}, []v1alpha1.MalwareReport{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "x"}, Status: v1alpha1.ReportData{Findings: []v1alpha1.Finding{
				{Path: "/a", SHA256: shaB, Ignored: &v1alpha1.IgnoreMatch{Rule: "known#1", Source: "other"}},
				{Path: "/b", SHA256: shaB, Ignored: &v1alpha1.IgnoreMatch{Rule: "known#1", Source: "known", Expired: true}},
			}}},
		}, reviewed, 0, 1, nil, false},
		{"unused for a week warns", []ignore.Rule{broad}, nil, []v1alpha1.RuleUsage{{Name: "known#1", Since: ago(8 * 24 * time.Hour)}}, 0, 0, nil, true},
		{"unused for less than a week", []ignore.Rule{broad}, nil, []v1alpha1.RuleUsage{{Name: "known#1", Since: ago(30 * 24 * time.Hour), LastMatched: &metav1.Time{Time: now.Add(-24 * time.Hour)}}}, 0, 0, nil, false},
		{"a new rule is not unused", []ignore.Rule{broad}, nil, nil, 0, 0, nil, false},
	}
	for _, tt := range tests {
		usage, fresh, unused := ruleUsage(tt.rules, "known", tt.reports, tt.prev, now)
		if len(usage) != len(tt.rules) {
			t.Fatalf("%s: usage %+v", tt.name, usage)
		}
		u := usage[0]
		if u.Matches != tt.matches || len(u.Contents) != tt.contents {
			t.Errorf("%s: matches %d, contents %d; want %d, %d", tt.name, u.Matches, len(u.Contents), tt.matches, tt.contents)
		}
		var got []string
		for _, c := range fresh {
			got = append(got, c.SHA256)
		}
		if strings.Join(got, ",") != strings.Join(tt.fresh, ",") {
			t.Errorf("%s: new contents %v, want %v", tt.name, got, tt.fresh)
		}
		if (len(unused) > 0) != tt.unused {
			t.Errorf("%s: unused warnings %q, want %v", tt.name, unused, tt.unused)
		}
	}
}

func TestRuleUsageKeepsHistory(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rule := ignore.Rule{Name: "known#1", Path: "/x/*", Reason: "r", Expires: "2027-06-30"}
	since := metav1.NewTime(now.Add(-48 * time.Hour))
	last := metav1.NewTime(now.Add(-10 * time.Minute))
	var prev []v1alpha1.RuleUsage
	prev = append(prev, v1alpha1.RuleUsage{Name: "known#1", Since: since, LastMatched: &last})
	for i := range v1alpha1.MaxContents + 5 {
		prev[0].Contents = append(prev[0].Contents, v1alpha1.IgnoredContent{SHA256: strings.Repeat(string(rune('a'+i%26)), 63) + string(rune('a'+i/26))})
	}
	rep := v1alpha1.MalwareReport{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "r"},
		Status: v1alpha1.ReportData{Findings: []v1alpha1.Finding{{Path: "/x/y", Ignored: &v1alpha1.IgnoreMatch{Rule: "known#1", Source: "known"}}}}}
	usage, _, _ := ruleUsage([]ignore.Rule{rule}, "known", []v1alpha1.MalwareReport{rep}, prev, now)
	u := usage[0]
	if !u.Since.Equal(&since) {
		t.Errorf("Since changed: %v", u.Since)
	}
	if !u.LastMatched.Equal(&last) {
		t.Errorf("LastMatched rewritten within the hour: %v", u.LastMatched)
	}
	if len(u.Contents) != v1alpha1.MaxContents || u.Contents[0].SHA256 != prev[0].Contents[5].SHA256 {
		t.Errorf("contents not cut to the newest %d: %d", v1alpha1.MaxContents, len(u.Contents))
	}
	if u.Matches != 1 || u.Reports != 1 {
		t.Errorf("matches %d, reports %d", u.Matches, u.Reports)
	}
}
