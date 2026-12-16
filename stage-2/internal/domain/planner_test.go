package domain

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseVersionAndCompareAllEcosystems(t *testing.T) {
	// plain
	for _, s := range []string{"0.0.0", "1.2.3", "1.10.0", "999999999.0.1"} {
		if _, err := ParseVersion(EcoPlain, s); err != nil {
			t.Fatalf("expected valid plain version %q, got err: %v", s, err)
		}
	}
	for _, s := range []string{
		"", "1.2", "1.2.3.4", "01.0.0", "1.02.0", "1.0.03",
		"v1.2.3", "1.2.3-rc1", "1000000000.0.0", " 1.2.3", "1.2.3 ",
		strings.Repeat("1", 65),
	} {
		if _, err := ParseVersion(EcoPlain, s); err == nil {
			t.Fatalf("expected invalid plain version %q to fail", s)
		}
	}
	v19, _ := ParseVersion(EcoPlain, "1.9.0")
	v110, _ := ParseVersion(EcoPlain, "1.10.0")
	if v110.Compare(v19) <= 0 {
		t.Fatalf("expected 1.10.0 > 1.9.0")
	}

	// wren
	for _, s := range []string{
		"1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7",
		"1.0.0+a-b", "1.0.0-alpha-1.01a+001.meta-2", "0.0.0-0",
	} {
		if _, err := ParseVersion(EcoWren, s); err != nil {
			t.Fatalf("expected valid wren version %q, got err: %v", s, err)
		}
	}
	for _, s := range []string{
		"1.4", "1.4.0-", "1.4.0+", "1.4.0-a..b", "1.4.0+a..b",
		"1.4.0-01", "1.4.0-1000000000", "1.4.0-a+b+c", "1.4.0-a~1",
	} {
		if _, err := ParseVersion(EcoWren, s); err == nil {
			t.Fatalf("expected invalid wren version %q to fail", s)
		}
	}
	// wren ordering: prerelease < no-prerelease; numeric > alphanumeric; shorter < longer; build ignored
	wrenOrder := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.beta",
		"1.0.0-alpha.1", // numeric > alphanumeric in wren!
		"1.0.0-beta",
		"1.0.0-1", // numeric > alphanumeric in wren!
		"1.0.0-2",
		"1.0.0",
	}
	for i := 0; i < len(wrenOrder)-1; i++ {
		a, _ := ParseVersion(EcoWren, wrenOrder[i])
		b, _ := ParseVersion(EcoWren, wrenOrder[i+1])
		if a.Compare(b) >= 0 {
			t.Fatalf("wren order failed: expected %q < %q", wrenOrder[i], wrenOrder[i+1])
		}
	}
	wb1, _ := ParseVersion(EcoWren, "1.4.0+exp.7")
	wb2, _ := ParseVersion(EcoWren, "1.4.0+other.01")
	wb3, _ := ParseVersion(EcoWren, "1.4.0")
	if wb1.Compare(wb2) != 0 || wb1.Compare(wb3) != 0 || wb1.Canon != wb2.Canon || wb1.Canon != wb3.Canon {
		t.Fatalf("wren build metadata must be ignored for equality and canon")
	}

	// heron
	for _, s := range []string{
		"2", "2.0", "1.4.2", "1.2.3.4.5", "1!0.3", "0!2.0",
		"2.0rc1", "2.0a0", "2.0b12", "2.0.post3", "3.1.dev0",
	} {
		if _, err := ParseVersion(EcoHeron, s); err != nil {
			t.Fatalf("expected valid heron version %q, got err: %v", s, err)
		}
	}
	for _, s := range []string{
		"", "!1.0", "01!1.0", "1.2.3.4.5.6", "1.0.", ".1.0",
		"2.0RC1", "2.0.a1", "2.0post1", "2.0dev1", "2.0a01", "2.0a1.post1", "1!2!3.0",
	} {
		if _, err := ParseVersion(EcoHeron, s); err == nil {
			t.Fatalf("expected invalid heron version %q to fail", s)
		}
	}
	heronOrder := []string{
		"1.0.dev0",
		"1.0.dev2",
		"1.0a1",
		"1.0b1",
		"1.0rc1",
		"1.0rc2",
		"1.0",
		"1.0.post0",
		"1.0.post3",
		"1.0.0.0.1",
		"1!0.1",
	}
	for i := 0; i < len(heronOrder)-1; i++ {
		a, _ := ParseVersion(EcoHeron, heronOrder[i])
		b, _ := ParseVersion(EcoHeron, heronOrder[i+1])
		if a.Compare(b) >= 0 {
			t.Fatalf("heron order failed: expected %q < %q", heronOrder[i], heronOrder[i+1])
		}
	}
	hEq1, _ := ParseVersion(EcoHeron, "2.0")
	hEq2, _ := ParseVersion(EcoHeron, "0!2.0.0.0.0")
	if hEq1.Compare(hEq2) != 0 || hEq1.Canon != hEq2.Canon {
		t.Fatalf("expected heron 2.0 == 0!2.0.0.0.0")
	}

	// crane
	for _, s := range []string{
		"1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0:001.02-003", "1.0-rc1",
		"1.000000001", "0~", "0~0",
	} {
		if _, err := ParseVersion(EcoCrane, s); err != nil {
			t.Fatalf("expected valid crane version %q, got err: %v", s, err)
		}
	}
	for _, s := range []string{
		"", ":1.0", "01:1.0", "a1.0", "1.0-", "1.0-2-3", "1:2:3",
		"1.0000000000", "1.0-0000000000", "1.0_1",
	} {
		if _, err := ParseVersion(EcoCrane, s); err == nil {
			t.Fatalf("expected invalid crane version %q to fail", s)
		}
	}
	// crane non-digit rank: ~ < end-of-run < A..Z < a..z < . < +
	craneOrder := []string{
		"1.0~~",
		"1.0~",
		"1.0~rc1",
		"1.0",
		"1.0A",
		"1.0Z",
		"1.0a",
		"1.0z",
		"1.0.0",
		"1.0+1",
		"1.2-1",
		"1.2-2",
		"1:0.1",
	}
	for i := 0; i < len(craneOrder)-1; i++ {
		a, _ := ParseVersion(EcoCrane, craneOrder[i])
		b, _ := ParseVersion(EcoCrane, craneOrder[i+1])
		if a.Compare(b) >= 0 {
			t.Fatalf("crane order failed: expected %q < %q", craneOrder[i], craneOrder[i+1])
		}
	}
	cEqPairs := [][2]string{
		{"1.0", "1.0-0"},
		{"1.0", "0:1.00-00"},
		{"1.0a", "1.0a0"},
		{"1.0~", "1.0~0"},
		{"0", "00-0"},
	}
	for _, pair := range cEqPairs {
		a, _ := ParseVersion(EcoCrane, pair[0])
		b, _ := ParseVersion(EcoCrane, pair[1])
		if a.Compare(b) != 0 || a.Canon != b.Canon {
			t.Fatalf("expected crane %q == %q (canon %q vs %q)", pair[0], pair[1], a.Canon, b.Canon)
		}
	}
}

func TestComputeOptimalPlanSharedSlotsFreezesAndYanks(t *testing.T) {
	v10, _ := ParseVersion(EcoHeron, "1.0")
	v20, _ := ParseVersion(EcoHeron, "2.0")
	v21, _ := ParseVersion(EcoHeron, "2.1") // yanked!
	vp10, _ := ParseVersion(EcoPlain, "1.0.0")
	vp11, _ := ParseVersion(EcoPlain, "1.1.0")

	heronPK := PkgKey{Ecosystem: EcoHeron, Package: "libz"}
	plainPK := PkgKey{Ecosystem: EcoPlain, Package: "app"}

	deps := map[string]*Deployment{
		"d1": {
			DeploymentID: "d1", TeamID: "t1", Criticality: 2, Windows: []int{0, 1, 2, 3, 4, 5, 6},
			Packages: map[PkgKey]Version{heronPK: v10},
			PkgList:  []PackageVer{{Ecosystem: EcoHeron, Package: "libz", Version: "1.0"}},
		},
		"d2": {
			DeploymentID: "d2", TeamID: "t1", Criticality: 2, Windows: []int{0, 1, 2, 3, 4, 5, 6},
			Packages: map[PkgKey]Version{heronPK: v10},
			PkgList:  []PackageVer{{Ecosystem: EcoHeron, Package: "libz", Version: "1.0"}},
		},
		"d3": {
			DeploymentID: "d3", TeamID: "t1", Criticality: 2, Windows: []int{0, 1, 2, 3, 4, 5, 6},
			Packages: map[PkgKey]Version{heronPK: v10},
			PkgList:  []PackageVer{{Ecosystem: EcoHeron, Package: "libz", Version: "1.0"}},
		},
		"d4-frozen": {
			DeploymentID: "d4-frozen", TeamID: "t1", Criticality: 5, Windows: []int{0, 1, 2, 3, 4, 5, 6},
			Packages: map[PkgKey]Version{heronPK: v10, plainPK: vp10},
			PkgList: []PackageVer{
				{Ecosystem: EcoHeron, Package: "libz", Version: "1.0"},
				{Ecosystem: EcoPlain, Package: "app", Version: "1.0.0"},
			},
			Freezes: []Freeze{{DeploymentID: "d4-frozen", From: 5, Until: 7, Day: 4}},
		},
		"d5-plain": {
			DeploymentID: "d5-plain", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6},
			Packages: map[PkgKey]Version{plainPK: vp10},
			PkgList:  []PackageVer{{Ecosystem: EcoPlain, Package: "app", Version: "1.0.0"}},
		},
	}

	rels := map[PkgKey][]*Release{
		heronPK: {
			{Ecosystem: EcoHeron, Package: "libz", Version: "1.0", Ver: v10, Day: 0},
			{Ecosystem: EcoHeron, Package: "libz", Version: "2.0", Ver: v20, Day: 1},
			{Ecosystem: EcoHeron, Package: "libz", Version: "2.1", Ver: v21, Day: 2, Yanked: true},
		},
		plainPK: {
			{Ecosystem: EcoPlain, Package: "app", Version: "1.0.0", Ver: vp10, Day: 0},
			{Ecosystem: EcoPlain, Package: "app", Version: "1.1.0", Ver: vp11, Day: 1},
		},
	}

	s10 := "1.0"
	s20 := "2.0"
	sp10 := "1.0.0"
	sp11 := "1.1.0"
	advs := map[PkgKey][]*Advisory{
		heronPK: {
			{
				AdvisoryID: "A-heron", Ecosystem: EcoHeron, Package: "libz",
				Ranges:   []Range{{Introduced: &v10, IntroStr: &s10, Fixed: &v20, FixedStr: &s20}},
				Severity: 80, Likelihood: 200, PublishedDay: 1,
			},
		},
		plainPK: {
			{
				AdvisoryID: "A-plain", Ecosystem: EcoPlain, Package: "app",
				Ranges:   []Range{{Introduced: &vp10, IntroStr: &sp10, Fixed: &vp11, FixedStr: &sp11}},
				Severity: 90, Likelihood: 300, PublishedDay: 1,
			},
		},
	}

	openByDep := map[string]map[string]*Exposure{
		"d1":        {"A-heron": {DeploymentID: "d1", AdvisoryID: "A-heron", Ecosystem: EcoHeron, Package: "libz", Version: "1.0", Ver: v10, OpenedDay: 1, FixBy: 31}},
		"d2":        {"A-heron": {DeploymentID: "d2", AdvisoryID: "A-heron", Ecosystem: EcoHeron, Package: "libz", Version: "1.0", Ver: v10, OpenedDay: 1, FixBy: 31}},
		"d3":        {"A-heron": {DeploymentID: "d3", AdvisoryID: "A-heron", Ecosystem: EcoHeron, Package: "libz", Version: "1.0", Ver: v10, OpenedDay: 1, FixBy: 31}},
		"d4-frozen": {"A-heron": {DeploymentID: "d4-frozen", AdvisoryID: "A-heron", Ecosystem: EcoHeron, Package: "libz", Version: "1.0", Ver: v10, OpenedDay: 1, FixBy: 31}, "A-plain": {DeploymentID: "d4-frozen", AdvisoryID: "A-plain", Ecosystem: EcoPlain, Package: "app", Version: "1.0.0", Ver: vp10, OpenedDay: 1, FixBy: 8}},
		"d5-plain":  {"A-plain": {DeploymentID: "d5-plain", AdvisoryID: "A-plain", Ecosystem: EcoPlain, Package: "app", Version: "1.0.0", Ver: vp10, OpenedDay: 1, FixBy: 8}},
	}

	// Day 6: d4-frozen is frozen. With slots=1, heron libz 2.0 covers d1, d2, d3 in 1 shared slot (3*2*80=480 > 3*90=270)!
	// Also must NOT pick yanked 2.1 or frozen d4-frozen.
	plan := ComputeOptimalPlan(6, 1, deps, rels, advs, openByDep)
	if len(plan.Upgrades) != 3 {
		t.Fatalf("expected 3 shared-slot upgrades on d1,d2,d3 for slots=1, got %+v", plan.Upgrades)
	}
	for _, u := range plan.Upgrades {
		if u.DeploymentID == "d4-frozen" {
			t.Fatalf("frozen deployment d4-frozen upgraded: %+v", u)
		}
		if u.Ecosystem != EcoHeron || u.Version != "2.0" {
			t.Fatalf("expected heron 2.0 (not yanked 2.1), got %+v", u)
		}
	}

	// Day 6 with slots=10: Rule 4 must also include d5-plain (total 4 upgrades taking 2 slots).
	planAll := ComputeOptimalPlan(6, 10, deps, rels, advs, openByDep)
	if len(planAll.Upgrades) != 4 {
		t.Fatalf("expected 4 total upgrades (d4-frozen excluded), got %d: %+v", len(planAll.Upgrades), planAll.Upgrades)
	}
}

func TestComputeOptimalPlanMaxVolumeLatencyStage2(t *testing.T) {
	deps := make(map[string]*Deployment, 300)
	openByDep := make(map[string]map[string]*Exposure, 300)
	rels := make(map[PkgKey][]*Release, 100)
	advs := make(map[PkgKey][]*Advisory, 100)

	ecos := []Ecosystem{EcoPlain, EcoWren, EcoHeron, EcoCrane}
	vers := make(map[Ecosystem][]Version, 4)
	for _, eco := range ecos {
		list := make([]Version, 30)
		for j := 0; j < 30; j++ {
			s := fmt.Sprintf("1.%d.0", j)
			list[j], _ = ParseVersion(eco, s)
		}
		vers[eco] = list
	}

	for p := 0; p < 100; p++ {
		eco := ecos[p%4]
		pkg := fmt.Sprintf("pkg-%03d", p)
		pk := PkgKey{Ecosystem: eco, Package: pkg}
		for j := 0; j < 30; j++ {
			v := vers[eco][j]
			rels[pk] = append(rels[pk], &Release{Ecosystem: eco, Package: pkg, Version: v.String(), Ver: v, Day: int64(j)})
		}
		for a := 0; a < 6; a++ {
			aid := fmt.Sprintf("ADV-%03d-%d", p, a)
			v0 := vers[eco][0]
			v20 := vers[eco][20]
			s0 := v0.String()
			s20 := v20.String()
			adv := &Advisory{
				AdvisoryID: aid, Ecosystem: eco, Package: pkg,
				Ranges:   []Range{{Introduced: &v0, IntroStr: &s0, Fixed: &v20, FixedStr: &s20}},
				Severity: int64(40 + a*10), Likelihood: int64(a * 150), PublishedDay: 1,
			}
			advs[pk] = append(advs[pk], adv)
		}
	}

	for i := 0; i < 300; i++ {
		did := fmt.Sprintf("dep-%03d", i)
		pkgMap := make(map[PkgKey]Version, 30)
		pkgList := make([]PackageVer, 30)
		exps := make(map[string]*Exposure)
		for j := 0; j < 30; j++ {
			pIdx := (i*7 + j) % 100
			eco := ecos[pIdx%4]
			pkg := fmt.Sprintf("pkg-%03d", pIdx)
			pk := PkgKey{Ecosystem: eco, Package: pkg}
			v0 := vers[eco][0]
			pkgMap[pk] = v0
			pkgList[j] = PackageVer{Ecosystem: eco, Package: pkg, Version: v0.String()}
			for _, adv := range advs[pk] {
				exps[adv.AdvisoryID] = &Exposure{
					DeploymentID: did, AdvisoryID: adv.AdvisoryID, Ecosystem: eco, Package: pkg,
					Version: v0.String(), Ver: v0, OpenedDay: 1, FixBy: 31,
				}
			}
		}
		SortPkgList(pkgList)
		deps[did] = &Deployment{
			DeploymentID: did, TeamID: "t1", Criticality: int64((i % 5) + 1),
			Windows: []int{0, 1, 2, 3, 4, 5, 6}, Packages: pkgMap, PkgList: pkgList,
		}
		openByDep[did] = exps
	}

	start := time.Now()
	plan := ComputeOptimalPlan(10, 100, deps, rels, advs, openByDep)
	elapsed := time.Since(start)
	if len(plan.Upgrades) == 0 {
		t.Fatalf("expected non-empty upgrades")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("Stage 2 max-volume plan took %v, expected < 200ms", elapsed)
	}
}
