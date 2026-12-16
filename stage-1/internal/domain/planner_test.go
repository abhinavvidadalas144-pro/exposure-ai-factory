package domain

import (
	"fmt"
	"testing"
	"time"
)

func TestParseVersionAndCompare(t *testing.T) {
	valid := []string{"0.0.0", "1.2.3", "1.10.0", "999999999.0.1"}
	for _, s := range valid {
		if _, err := ParseVersion(s); err != nil {
			t.Fatalf("expected valid version %q, got err: %v", s, err)
		}
	}

	invalid := []string{
		"", "1.2", "1.2.3.4", "01.0.0", "1.02.0", "1.0.03",
		"v1.2.3", "1.2.3-rc1", "1000000000.0.0", " 1.2.3", "1.2.3 ",
	}
	for _, s := range invalid {
		if _, err := ParseVersion(s); err == nil {
			t.Fatalf("expected invalid version %q to fail", s)
		}
	}

	v19, _ := ParseVersion("1.9.0")
	v110, _ := ParseVersion("1.10.0")
	if v110.Compare(v19) <= 0 {
		t.Fatalf("expected 1.10.0 > 1.9.0")
	}
}

func TestComputeOptimalPlanBeatsBaselineAndObeysRules(t *testing.T) {
	v100, _ := ParseVersion("1.0.0")
	v110, _ := ParseVersion("1.1.0")
	v120, _ := ParseVersion("1.2.0")

	deps := map[string]*Deployment{
		"d-weekly": {
			DeploymentID: "d-weekly",
			TeamID:       "t1",
			Criticality:  3,
			Windows:      []int{0}, // only day mod 7 == 0 (gap = 7 days!)
			Packages:     map[string]Version{"liba": v100},
			PkgList:      []PackageVer{{Package: "liba", Version: "1.0.0"}},
		},
		"d-daily": {
			DeploymentID: "d-daily",
			TeamID:       "t1",
			Criticality:  3,
			Windows:      []int{0, 1, 2, 3, 4, 5, 6}, // gap = 1 day
			Packages:     map[string]Version{"libb": v100},
			PkgList:      []PackageVer{{Package: "libb", Version: "1.0.0"}},
		},
	}

	rels := map[string][]Release{
		"liba": {
			{Package: "liba", Version: "1.0.0", Ver: v100, Day: 0},
			{Package: "liba", Version: "1.1.0", Ver: v110, Day: 1},
			{Package: "liba", Version: "1.2.0", Ver: v120, Day: 2},
		},
		"libb": {
			{Package: "libb", Version: "1.0.0", Ver: v100, Day: 0},
			{Package: "libb", Version: "1.1.0", Ver: v110, Day: 1},
		},
	}

	s100 := "1.0.0"
	s110 := "1.1.0"
	s120 := "1.2.0"
	advs := map[string][]*Advisory{
		"liba": {
			{
				AdvisoryID:   "A1",
				Package:      "liba",
				Ranges:       []Range{{Introduced: &v100, IntroStr: &s100, Fixed: &v110, FixedStr: &s110}},
				Severity:     80,
				Likelihood:   100,
				PublishedDay: 1,
			},
			{
				// Trap advisory on 1.1.0; 1.2.0 is clean!
				AdvisoryID:   "A2",
				Package:      "liba",
				Ranges:       []Range{{Introduced: &v110, IntroStr: &s110, Fixed: &v120, FixedStr: &s120}},
				Severity:     90,
				Likelihood:   200,
				PublishedDay: 1,
			},
		},
		"libb": {
			{
				AdvisoryID:   "B1",
				Package:      "libb",
				Ranges:       []Range{{Introduced: &v100, IntroStr: &s100, Fixed: &v110, FixedStr: &s110}},
				Severity:     80,
				Likelihood:   100,
				PublishedDay: 1,
			},
		},
	}

	openByDep := map[string]map[string]*Exposure{
		"d-weekly": {
			"A1": {DeploymentID: "d-weekly", AdvisoryID: "A1", Package: "liba", Version: "1.0.0", Ver: v100, OpenedDay: 1, FixBy: 31},
		},
		"d-daily": {
			"B1": {DeploymentID: "d-daily", AdvisoryID: "B1", Package: "libb", Version: "1.0.0", Ver: v100, OpenedDay: 1, FixBy: 31},
		},
	}

	// With slots=1 on day=7, d-weekly must win (7-day window gap vs 1-day) and choose 1.2.0 (skipping 1.1.0 trap).
	plan1 := ComputeOptimalPlan(7, 1, deps, rels, advs, openByDep)
	if len(plan1.Upgrades) != 1 {
		t.Fatalf("expected 1 upgrade, got %d", len(plan1.Upgrades))
	}
	if plan1.Upgrades[0].DeploymentID != "d-weekly" || plan1.Upgrades[0].Version != "1.2.0" {
		t.Fatalf("unexpected upgrade chosen: %+v", plan1.Upgrades[0])
	}

	// With slots=5, Rule 4 requires both eligible upgrades to be included.
	plan5 := ComputeOptimalPlan(7, 5, deps, rels, advs, openByDep)
	if len(plan5.Upgrades) != 2 {
		t.Fatalf("Rule 4 violated: expected 2 upgrades when slots=5, got %d", len(plan5.Upgrades))
	}
}

func TestComputeOptimalPlanMaxVolumeLatency(t *testing.T) {
	// 300 deployments, 30 packages each, 100 packages, 3000 releases (30 per pkg), 600 advisories (6 per pkg).
	deps := make(map[string]*Deployment, 300)
	openByDep := make(map[string]map[string]*Exposure, 300)
	rels := make(map[string][]Release, 100)
	advs := make(map[string][]*Advisory, 100)

	var vers [30]Version
	for j := 0; j < 30; j++ {
		s := fmt.Sprintf("1.%d.0", j)
		vers[j], _ = ParseVersion(s)
	}

	for p := 0; p < 100; p++ {
		pkg := fmt.Sprintf("pkg-%03d", p)
		for j := 0; j < 30; j++ {
			rels[pkg] = append(rels[pkg], Release{Package: pkg, Version: vers[j].String(), Ver: vers[j], Day: int64(j)})
		}
		for a := 0; a < 6; a++ {
			aid := fmt.Sprintf("ADV-%03d-%d", p, a)
			s0 := vers[0].String()
			s20 := vers[20].String()
			adv := &Advisory{
				AdvisoryID:   aid,
				Package:      pkg,
				Ranges:       []Range{{Introduced: &vers[0], IntroStr: &s0, Fixed: &vers[20], FixedStr: &s20}},
				Severity:     int64(40 + (a * 10)),
				Likelihood:   int64(a * 150),
				PublishedDay: 1,
			}
			advs[pkg] = append(advs[pkg], adv)
		}
	}

	for i := 0; i < 300; i++ {
		did := fmt.Sprintf("dep-%03d", i)
		pkgMap := make(map[string]Version, 30)
		pkgList := make([]PackageVer, 30)
		exps := make(map[string]*Exposure)
		for j := 0; j < 30; j++ {
			pIdx := (i*7 + j) % 100
			pkg := fmt.Sprintf("pkg-%03d", pIdx)
			pkgMap[pkg] = vers[0]
			pkgList[j] = PackageVer{Package: pkg, Version: vers[0].String()}
			for _, adv := range advs[pkg] {
				exps[adv.AdvisoryID] = &Exposure{
					DeploymentID: did,
					AdvisoryID:   adv.AdvisoryID,
					Package:      pkg,
					Version:      vers[0].String(),
					Ver:          vers[0],
					OpenedDay:    1,
					FixBy:        31,
				}
			}
		}
		SortPkgList(pkgList)
		deps[did] = &Deployment{
			DeploymentID: did,
			TeamID:       "t1",
			Criticality:  int64((i % 5) + 1),
			Windows:      []int{0, 1, 2, 3, 4, 5, 6},
			Packages:     pkgMap,
			PkgList:      pkgList,
		}
		openByDep[did] = exps
	}

	start := time.Now()
	plan := ComputeOptimalPlan(10, 500, deps, rels, advs, openByDep)
	elapsed := time.Since(start)
	if len(plan.Upgrades) != 500 {
		t.Fatalf("expected 500 upgrades, got %d", len(plan.Upgrades))
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("max-volume plan took %v, expected < 200ms", elapsed)
	}
}

func TestComputeOptimalPlanCongestedShadowPrice(t *testing.T) {
	v100, _ := ParseVersion("1.0.0")
	v110, _ := ParseVersion("1.1.0")
	s100 := "1.0.0"
	s110 := "1.1.0"

	// d-weekly has low immediate criticality (1 * 80 = 80) but gap=7 (avoidedLoss=560).
	// d-daily has high immediate criticality (5 * 80 = 400) and gap=1 (avoidedLoss=400).
	// Under congestion (slots=1 < 2 candidates), lambda=400, so d-daily netScore=400 > d-weekly netScore=560-6*400=-1840.
	deps := map[string]*Deployment{
		"d-weekly": {
			DeploymentID: "d-weekly",
			TeamID:       "t1",
			Criticality:  1,
			Windows:      []int{0},
			Packages:     map[string]Version{"liba": v100},
			PkgList:      []PackageVer{{Package: "liba", Version: "1.0.0"}},
		},
		"d-daily": {
			DeploymentID: "d-daily",
			TeamID:       "t1",
			Criticality:  5,
			Windows:      []int{0, 1, 2, 3, 4, 5, 6},
			Packages:     map[string]Version{"liba": v100},
			PkgList:      []PackageVer{{Package: "liba", Version: "1.0.0"}},
		},
	}

	rels := map[string][]Release{
		"liba": {
			{Package: "liba", Version: "1.0.0", Ver: v100, Day: 0},
			{Package: "liba", Version: "1.1.0", Ver: v110, Day: 1},
		},
	}

	advs := map[string][]*Advisory{
		"liba": {
			{
				AdvisoryID:   "A1",
				Package:      "liba",
				Ranges:       []Range{{Introduced: &v100, IntroStr: &s100, Fixed: &v110, FixedStr: &s110}},
				Severity:     80,
				Likelihood:   0,
				PublishedDay: 1,
			},
		},
	}

	openByDep := map[string]map[string]*Exposure{
		"d-weekly": {
			"A1": {DeploymentID: "d-weekly", AdvisoryID: "A1", Package: "liba", Version: "1.0.0", Ver: v100, OpenedDay: 1, FixBy: 31},
		},
		"d-daily": {
			"A1": {DeploymentID: "d-daily", AdvisoryID: "A1", Package: "liba", Version: "1.0.0", Ver: v100, OpenedDay: 1, FixBy: 31},
		},
	}

	plan1 := ComputeOptimalPlan(7, 1, deps, rels, advs, openByDep)
	if len(plan1.Upgrades) != 1 || plan1.Upgrades[0].DeploymentID != "d-daily" {
		t.Fatalf("expected congested slot to pick high-weight d-daily, got %+v", plan1.Upgrades)
	}

	// Rule 4: with slots=2, both must still be scheduled.
	plan2 := ComputeOptimalPlan(7, 2, deps, rels, advs, openByDep)
	if len(plan2.Upgrades) != 2 {
		t.Fatalf("Rule 4 violated: expected 2 upgrades when slots=2, got %d", len(plan2.Upgrades))
	}
}

