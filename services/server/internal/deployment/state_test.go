package deployment

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)

// at builds a report from a short text such as "cd complete b14:2 b15:8",
// "cd listing b14:2", "cd deploy b15" or "manual complete b15:10".
func at(hour int, text string) report {
	words := strings.Fields(text)
	r := report{Source: words[0], Complete: words[1] == "complete", Observed: start.Add(time.Duration(hour) * time.Hour)}
	if words[1] != "complete" && words[1] != "listing" {
		r.Action = words[1]
	}
	for _, word := range words[2:] {
		name, count, counted := strings.Cut(word, ":")
		m := member{Build: name}
		if counted {
			m.Instances = new(int)
			fmt.Sscan(count, m.Instances)
		}
		r.Members = append(r.Members, m)
	}
	return r
}

func spell(v view) string {
	words := []string{v.State}
	for _, x := range v.Versions {
		word := x.Build
		if x.Instances != nil {
			word += fmt.Sprint(":", *x.Instances)
		}
		if x.Status == removalReported {
			word += "?"
		}
		words = append(words, word)
	}
	for _, c := range v.Conflicts {
		words = append(words, c.Code+"="+strings.Join(c.Builds, ","))
	}
	return strings.Join(words, " ")
}

func TestDerive(t *testing.T) {
	cases := []struct {
		name    string
		reports []report
		want    string
	}{
		{"no evidence", nil, "partial"},
		{"two versions side by side", []report{at(0, "cd complete b14:2 b15:8")}, "confirmed b14:2 b15:8"},
		{"new version proves nothing about the old one", []report{at(0, "cd complete b14:10"), at(1, "cd deploy b15")}, "confirmed b14:10 b15"},
		{"a later listing proves the exit", []report{at(0, "cd complete b14:2 b15:8"), at(1, "cd complete b15:10")}, "confirmed b15:10"},
		{"zero instances have left", []report{at(0, "cd complete b14:0 b15:10")}, "confirmed b15:10"},
		{"removal alone is not proven", []report{at(0, "cd complete b14:2 b15:8"), at(1, "cd remove b14")}, "confirmed b14:2? b15:8"},
		{"rollback brings a version back", []report{at(0, "cd complete b15:10"), at(1, "cd rollback b14")}, "confirmed b14 b15:10"},
		{"redeployed after removal", []report{at(0, "cd complete b14:2"), at(1, "cd remove b14"), at(2, "cd deploy b14")}, "confirmed b14:2"},
		{"late old listing", []report{at(2, "cd complete b15:10"), at(1, "cd complete b14:10")}, "confirmed b15:10"},
		{"late old event", []report{at(2, "cd complete b15:10"), at(1, "cd deploy b14")}, "confirmed b15:10"},
		{"events only", []report{at(0, "cd deploy b14"), at(1, "cd deploy b15")}, "partial b14 b15"},
		{"events only with removal", []report{at(0, "cd deploy b14"), at(1, "cd remove b14")}, "partial b14?"},
		{"incomplete listing adds", []report{at(0, "cd complete b14:10"), at(1, "cd listing b15:3")}, "confirmed b14:10 b15:3"},
		{"incomplete listing alone", []report{at(0, "cd listing b15:10")}, "partial b15:10"},
		{"nothing runs", []report{at(0, "cd complete")}, "confirmed"},
		{"same time, other versions", []report{at(0, "cd complete b14:10"), at(0, "cd complete b15:10")}, "unconfirmed b14 b15 same_time=b14,b15"},
		{"same time, other counts", []report{at(0, "cd complete b14:2 b15:8"), at(0, "cd complete b14:1 b15:8")}, "unconfirmed b14 b15:8 same_time=b14"},
		{"same time, same content", []report{at(0, "cd complete b15:10"), at(0, "manual complete b15:10")}, "confirmed b15:10"},
		{"same time, event outside the listing", []report{at(0, "cd complete b15:10"), at(0, "cd deploy b14")}, "unconfirmed b14 b15:10 same_time=b14"},
		{"same time, deployed and removed", []report{at(0, "cd deploy b14"), at(0, "cd remove b14")}, "unconfirmed b14 same_time=b14"},
		{"a newer listing settles it", []report{at(0, "cd complete b14:10"), at(0, "cd complete b15:10"), at(1, "cd complete b15:10")}, "confirmed b15:10"},
		{"manual against CD", []report{at(0, "cd complete b14:2 b15:8"), at(1, "manual complete b15:10")}, "unconfirmed b14:2 b15:10 manual_cd=b14"},
		{"CD confirms the manual listing", []report{at(0, "cd complete b14:2 b15:8"), at(1, "manual complete b15:10"), at(2, "cd complete b15:10")}, "confirmed b15:10"},
		{"CD reports the removal later", []report{at(0, "cd complete b14:2 b15:8"), at(1, "manual complete b15:10"), at(2, "cd remove b14")}, "confirmed b15:10"},
		{"CD reported the removal before", []report{at(0, "cd complete b14:2 b15:8"), at(1, "cd remove b14"), at(2, "manual complete b15:10")}, "confirmed b15:10"},
		{"CD deployed the old version last", []report{at(0, "cd deploy b15"), at(1, "cd rollback b14"), at(2, "manual complete b15:10")}, "unconfirmed b14 b15:10 manual_cd=b14"},
		{"manual listing after plain CD events", []report{at(0, "cd deploy b14"), at(1, "cd deploy b15"), at(2, "manual complete b15:10")}, "confirmed b15:10"},
		{"CD events of one moment both count", []report{at(0, "cd deploy b14"), at(0, "cd deploy b15"), at(2, "manual complete b15:10")}, "unconfirmed b14 b15:10 manual_cd=b14"},
		{"newer CD listing outranks a manual one", []report{at(0, "manual complete b15:10"), at(1, "cd complete b14:2 b15:8")}, "confirmed b14:2 b15:8"},
		{"three snapshots disagree on presence and counts", []report{at(0, "cd complete a:1 b:2 c:3"), at(0, "cd complete c:3 a:0 b:2"), at(0, "cd complete b:4 c:3")}, "unconfirmed a b c:3 same_time=a,b"},
		{"manual only", []report{at(0, "manual complete b14:10"), at(1, "manual complete b15:10")}, "confirmed b15:10"},
	}
	for _, test := range cases {
		for i := range 20 {
			reports := slices.Clone(test.reports)
			if i > 0 {
				rand.Shuffle(len(reports), func(a, b int) { reports[a], reports[b] = reports[b], reports[a] })
			}
			for n := range reports {
				reports[n].ID = int64(n + 1)
			}
			if got := spell(derive(reports)); got != test.want {
				t.Errorf("%s: got %s, want %s", test.name, got, test.want)
				break
			}
		}
	}
}

func TestOneBuildWithTwoImages(t *testing.T) {
	first, second := at(0, "cd complete b14:2"), at(1, "cd deploy b14")
	first.Members[0].Image, second.Members[0].Image = "sha256:a", "sha256:b"
	if got := spell(derive([]report{first, second})); got != "unconfirmed b14:2 image_mismatch=b14" {
		t.Error(got)
	}
}

func TestArtifactEvidence(t *testing.T) {
	first := at(1, "cd complete b:2")
	first.Members[0].Image = image("a")
	e := entry{report: first, kind: "snapshot"}
	if err := e.validate(); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(e.Members)
	if string(raw) != `[{"buildId":"b","imageDigest":"`+image("a")+`","count":2}]` {
		t.Fatalf("V28 replay changed: %s", raw)
	}
	jar := at(2, "cd complete b:2")
	m := &jar.Members[0]
	m.ArtifactType, m.ArtifactDigest, m.DeployedAt = "jar", image("a"), &start
	other := at(2, "cd complete b:2")
	other.Members[0].ArtifactType, other.Members[0].ArtifactDigest = "war", image("a")
	if derive([]report{other, jar, first}).State != unconfirmed {
		t.Fatal("same digest, different types")
	}
	rollback := at(3, "cd rollback b")
	rollback.Members[0].Image = image("a")
	if got := derive([]report{rollback, first, jar}); got.State != unconfirmed || got.Versions[0].DeployedAt != nil {
		t.Fatalf("rollback inherited evidence: %+v", got)
	}
	m.Image = image("a")
	if (&entry{report: jar, kind: "snapshot"}).validate() == nil {
		t.Fatal("JAR with image digest")
	}
}

func BenchmarkHuskySnapshot(b *testing.B) {
	for _, n := range []int{100, maxMembers} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			r := at(0, "cd complete")
			count := 1
			for i := range n {
				r.Members = append(r.Members, member{Build: fmt.Sprintf("orders-%04d", i), Instances: &count, Image: "sha256:" + strings.Repeat("a", 64)})
			}
			b.ReportAllocs()
			for b.Loop() {
				if v := derive([]report{r}); v.State != confirmed || len(v.Versions) != n {
					b.Fatal(v.State)
				}
			}
		})
	}
}

func TestPartialSnapshotConflictIsPerBuild(t *testing.T) {
	first := at(0, "cd listing a:1 b:2")
	second := at(0, "cd listing b:0 a:1")
	first.ID, second.ID = 1, 2
	v := derive([]report{second, first})
	if got := spell(v); got != "unconfirmed a:1 b:0 same_time=b" {
		t.Fatal(got)
	}
}
