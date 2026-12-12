package db

import "testing"

func TestNormalizeCVEQuery_UnicodeDashesAndEmbeddedTitles(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"CVE\u20112026\u2011150705 ", "CVE-2026-150705"},
		{"  CVE\u20102026\u2013105519 (IIS Path Equivalence): ", "CVE-2026-105519"},
		{"\uFEFFCVE\u20142023\u221244487\u200B", "CVE-2023-44487"},
		{"GO\u20112023\u20112102", "GO-2023-2102"},
		{"GHSA\u20114374\u2011p667\u2011p6c8", "GHSA-4374-p667-p6c8"},
		{"fulfillment\u2011worker", "fulfillment-worker"},
	}
	for _, tc := range cases {
		if got := NormalizeCVEQuery(tc.in); got != tc.want {
			t.Fatalf("NormalizeCVEQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
