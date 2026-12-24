package main

import (
	"reflect"
	"testing"
	"time"

	"github.com/yusufyildiz34/whichphp/internal/index"
	"github.com/yusufyildiz34/whichphp/internal/verdict"
)

func TestMeasure(t *testing.T) {
	entry := func(ref, platform, version string) index.Entry {
		return index.Entry{Ref: ref, Platform: platform, Kind: "latest", Owner: "community",
			PHP: []index.PHP{{Version: version, Source: verdict.SourceUpstream}}}
	}
	day := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	at := func(n int) time.Time { return day.AddDate(0, 0, n).Add(5 * time.Hour) }
	snaps := []snapshot{
		{at(-1), []index.Entry{entry("early", "amd64", "8.4.28")}}, // before the release: ignored
		{at(1), []index.Entry{entry("fast", "amd64", "8.4.28"), entry("split", "amd64", "8.4.28"), entry("split", "arm64", "8.4.27"),
			entry("back", "amd64", "8.4.28"), entry("old", "amd64", "8.1.34")}},
		{at(3), []index.Entry{entry("fast", "amd64", "8.4.29"), entry("split", "amd64", "8.4.28"), entry("split", "arm64", "8.4.28"),
			entry("back", "amd64", "8.4.27"), entry("old", "amd64", "8.1.34"), {Ref: "distro", Kind: "latest", Owner: "community", PHP: []index.PHP{{Version: "8.4.28-1", Source: verdict.SourceDistro}}}}},
	}
	got := measure(snaps, wave{day, map[[2]int][3]int{{8, 4}: {8, 4, 28}}})
	if g := got["community"]; len(got) != 1 || g.tags != 4 || !reflect.DeepEqual(g.days, []int{1, 3}) {
		t.Fatalf("got %+v", got["community"])
	}
	if m := medianOf([]int{1, 2, 5, 9}); m != 3.5 {
		t.Errorf("median %v", m)
	}
}
