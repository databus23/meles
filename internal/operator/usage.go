package operator

import (
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/movray/meles/api/v1alpha1"
	"github.com/movray/meles/internal/ignore"
)

const (
	// unusedAfter is how long a rule may match nothing before its object
	// warns: a rule may be created for an image that is not deployed yet.
	unusedAfter = 7 * 24 * time.Hour
	// learnFor is how long after a rule first appears the contents it
	// matches are taken as the reviewed ones: after a change, the reports
	// are evaluated again one after the other, with low priority.
	learnFor = time.Hour
	// lastMatchedEvery bounds how often LastMatched changes, so that the
	// status is not written for every report update.
	lastMatchedEvery = time.Hour
)

// newContent is a file content a rule without sha256 ignores for the first
// time, after it was reviewed for others.
type newContent struct {
	Rule string
	v1alpha1.IgnoredContent
}

// ruleUsage works out what the rules of one ignore object ignore in reports,
// from the matches the reports carry (ignored.source). prev is the usage in
// the object's status: it keeps when a rule appeared, when it last matched,
// and the contents a broad rule has ignored so far. It returns the new usage,
// the contents that are new for rules that already had others, and warnings
// for rules that have matched nothing for unusedAfter.
func ruleUsage(rules []ignore.Rule, source string, reports []v1alpha1.MalwareReport, prev []v1alpha1.RuleUsage, now time.Time) ([]v1alpha1.RuleUsage, []newContent, []string) {
	type seen struct {
		matches  int
		reports  map[string]bool
		contents []v1alpha1.IgnoredContent // in report order, first per sha256
	}
	byRule := map[string]*seen{}
	add := func(rep *v1alpha1.MalwareReport, m *v1alpha1.IgnoreMatch, path, sha string) {
		if m == nil || m.Expired || m.Source != source {
			return
		}
		s := byRule[m.Rule]
		if s == nil {
			s = &seen{reports: map[string]bool{}}
			byRule[m.Rule] = s
		}
		key := rep.Namespace + "/" + rep.Name
		s.matches++
		s.reports[key] = true
		if sha == "" {
			return
		}
		for _, c := range s.contents {
			if c.SHA256 == sha {
				return
			}
		}
		s.contents = append(s.contents, v1alpha1.IgnoredContent{SHA256: sha, Path: path, Report: key, FirstSeen: metav1.NewTime(now)})
	}
	for i := range reports {
		rep := &reports[i]
		for _, f := range rep.Status.Findings {
			add(rep, f.Ignored, f.Path, f.SHA256)
		}
		for _, sk := range rep.Status.Skipped {
			add(rep, sk.Ignored, sk.Path, sk.SHA256)
		}
	}

	old := map[string]v1alpha1.RuleUsage{}
	for _, u := range prev {
		old[u.Name] = u
	}
	var out []v1alpha1.RuleUsage
	var fresh []newContent
	var warnings []string
	for _, r := range rules {
		u, known := old[r.Name]
		u.Name = r.Name
		if !known {
			u.Since = metav1.NewTime(now)
		}
		s := byRule[r.Name]
		u.Matches, u.Reports = 0, 0
		if s != nil {
			u.Matches, u.Reports = s.matches, len(s.reports)
			if u.LastMatched == nil || now.Sub(u.LastMatched.Time) >= lastMatchedEvery {
				t := metav1.NewTime(now)
				u.LastMatched = &t
			}
		}
		if r.SHA256 != "" {
			// The rule names one content; nothing else can come under it.
			u.Contents = nil
		} else if s != nil {
			learning := now.Sub(u.Since.Time) < learnFor
			for _, c := range s.contents {
				if hasContent(u.Contents, c.SHA256) {
					continue
				}
				if !learning && len(u.Contents) > 0 {
					fresh = append(fresh, newContent{Rule: r.Name, IgnoredContent: c})
				}
				u.Contents = append(u.Contents, c)
			}
			if n := len(u.Contents); n > v1alpha1.MaxContents {
				u.Contents = u.Contents[n-v1alpha1.MaxContents:]
			}
		}
		last := u.Since.Time
		if u.LastMatched != nil && u.LastMatched.After(last) {
			last = u.LastMatched.Time
		}
		if u.Matches == 0 && now.Sub(last) >= unusedAfter {
			since := "it appeared on " + u.Since.Format("2006-01-02")
			if u.LastMatched != nil {
				since = "its last match on " + u.LastMatched.Format("2006-01-02")
			}
			warnings = append(warnings, fmt.Sprintf("rule %s ignores nothing in the current reports, since %s; delete it if it is no longer needed, so that it cannot hide something else later", r.Name, since))
		}
		out = append(out, u)
	}
	return out, fresh, warnings
}

func hasContent(cs []v1alpha1.IgnoredContent, sha string) bool {
	for _, c := range cs {
		if c.SHA256 == sha {
			return true
		}
	}
	return false
}
