package advisory

import (
	"testing"
	"time"
)

var now = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

func TestSupport(t *testing.T) {
	cases := []struct {
		id, ver string
		want    DistroSupport
	}{
		{"debian", "13.7", Supported},
		{"debian", "12.11", Supported},
		{"debian", "10.1", EndOfLife},
		{"debian", "11.5", EndOfLife},
		{"ubuntu", "24.04", Supported},
		{"ubuntu", "20.04", EndOfLife},
		{"alpine", "3.24.2", Supported},
		{"alpine", "3.18.4", EndOfLife},
		{"alpine", "3.21.10", EndOfLife},
		{"alpine", "3.25.1", Supported},
		{"alpine", "3.26.0", SupportUnknown}, // newer than whichphp knows
		{"ubuntu", "26.10", Supported},
		{"ubuntu", "25.10", EndOfLife},
		{"debian", "14", SupportUnknown},
		{"debian", "forky/sid", SupportUnknown},
		{"rhel", "9.6", Supported},
		{"centos", "7", EndOfLife},
		{"centos", "8", EndOfLife},
		{"centos", "9", Supported},
		{"wolfi", "", Supported},
		{"gentoo", "2.17", SupportUnknown},
		{"debian", "", SupportUnknown},
	}
	for _, c := range cases {
		if got := Support(c.id, c.ver, now); got != c.want {
			t.Errorf("Support(%q, %q) = %v, want %v", c.id, c.ver, got, c.want)
		}
	}
}
