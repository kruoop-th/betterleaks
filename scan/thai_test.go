package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
)

// thaiCase is one entry of testdata/thai/cases.json, shared verbatim with the
// gitleaks fork so both forks prove the same Thai rule behaviour.
type thaiCase struct {
	Pack   string  `json:"pack"` // "secrets" (default config) or "pii" (config/thai-pii.toml)
	Rule   string  `json:"rule"`
	Name   string  `json:"name"`
	Input  string  `json:"input"`
	Secret *string `json:"secret"` // nil = rule must not fire
}

func loadThaiScanner(t *testing.T, pack string) *Scanner {
	t.Helper()
	var cfg *config.Config
	var err error
	if pack == "pii" {
		cfg, err = config.LoadFile("../config/thai-pii.toml")
	} else {
		cfg, err = config.Default()
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestThaiRulePack(t *testing.T) {
	raw, err := os.ReadFile("../testdata/thai/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []thaiCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	scanners := map[string]*Scanner{"secrets": loadThaiScanner(t, "secrets"), "pii": loadThaiScanner(t, "pii")}
	for _, tc := range cases {
		t.Run(tc.Rule+"/"+tc.Name, func(t *testing.T) {
			var got []string
			for _, f := range scanners[tc.Pack].ScanString(tc.Input) {
				if f.RuleID == tc.Rule {
					got = append(got, f.Match.Value)
				}
			}
			switch {
			case tc.Secret == nil && len(got) > 0:
				t.Errorf("false positive: %q", got)
			case tc.Secret != nil && (len(got) != 1 || got[0] != *tc.Secret):
				t.Errorf("want [%q], got %q", *tc.Secret, got)
			}
		})
	}
}

// Thai prose, i18n files and percent-encoded Thai URLs must not produce any
// finding, even with every rule (upstream + Thai + PII) enabled.
func TestThaiProseNoFindings(t *testing.T) {
	s := loadThaiScanner(t, "pii")
	files, _ := filepath.Glob("../testdata/thai/prose/*")
	if len(files) == 0 {
		t.Fatal("no prose fixtures")
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range s.ScanString(string(b)) {
			t.Errorf("%s: unexpected %s finding %q", filepath.Base(p), f.RuleID, f.Match.Value)
		}
	}
}

func TestShannonEntropyCountsRunes(t *testing.T) {
	// two distinct runes, equal frequency -> exactly 1 bit, for ASCII and Thai alike
	for _, s := range []string{"abab", "กขกข"} {
		if got := shannonEntropy(s); got != 1 {
			t.Errorf("shannonEntropy(%q) = %v, want 1", s, got)
		}
	}
}
