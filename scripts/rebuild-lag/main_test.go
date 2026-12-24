package main

import (
	"reflect"
	"testing"
	"time"

	"github.com/yusufyildiz34/whichphp/internal/index"
	"github.com/yusufyildiz34/whichphp/internal/verdict"
)

func TestMeasure(t *testing.T) {
	day := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	at := func(days float64) time.Time { return day.Add(time.Duration(days * 24 * float64(time.Hour))) }
	entry := func(ref, platform, version string, built float64) index.Entry {
		return index.Entry{Ref: ref, Platform: platform, Kind: "latest", Owner: "community", ImageCreated: at(built).Format(time.RFC3339),
			PHP: []index.PHP{{Version: version, Source: verdict.SourceUpstream}}}
	}
	distro := entry("distro", "amd64", "8.4.28-1", 1)
	distro.PHP[0].Source = verdict.SourceDistro
	control := entry("control", "amd64", "8.4.28", 1)
	control.Kind = "demo"
	snaps := []snapshot{
		{at(-0.5), []index.Entry{entry("early", "amd64", "8.4.28", -1)}}, // before the release: ignored
		{at(1), []index.Entry{entry("fast", "amd64", "8.4.28", 0.5), entry("split", "amd64", "8.4.28", 0.5), entry("split", "arm64", "8.4.27", -3),
			entry("epoch", "amd64", "8.4.28", -9000), entry("php:8.1-fpm", "amd64", "8.1.34", -90), entry("bitnamilegacy/x:1", "amd64", "8.4.20", -90), distro, control}},
		// A later rebuild doesn't move the first fixed one.
		{at(3), []index.Entry{entry("fast", "amd64", "8.4.29", 2.5), entry("split", "amd64", "8.4.28", 0.5), entry("split", "arm64", "8.4.28", 2)}},
	}
	got := measure(snaps, wave{day, map[[2]int][3]int{{8, 4}: {8, 4, 28}}})
	if g := got["community"]; g == nil || g.tags != 3 || !reflect.DeepEqual(g.days, []float64{0.5, 1, 2}) {
		t.Errorf("community: %+v", g)
	}
	for _, id := range []string{"frozen", "eol"} {
		if g := got[id]; g == nil || g.tags != 1 || len(g.days) != 0 {
			t.Errorf("%s: %+v", id, g)
		}
	}
	if len(got) != 3 {
		t.Errorf("groups: %v", got)
	}
	if m := medianOf([]float64{1, 2, 5, 9}); m != 3.5 {
		t.Errorf("median %v", m)
	}
}
