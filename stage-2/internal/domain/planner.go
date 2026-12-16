package domain

import (
	"container/heap"
	"sort"
)

func waitDaysToNextAvailableWindow(day int64, dep *Deployment) int64 {
	const maxLookahead = 28
	for k := int64(1); k <= maxLookahead; k++ {
		t := day + k
		if dep.HasWindow(t) && !dep.IsFrozen(t) {
			return k
		}
	}
	return maxLookahead
}

func expectedExpScore(criticality, severity int64, exploitedDay *int64, likelihood, fixBy, t int64) float64 {
	base := float64(criticality * severity)
	overdueMult := 1.0
	if t > fixBy {
		overdueMult = 5.0
	}
	if exploitedDay != nil && *exploitedDay <= t {
		return base * 10.0 * overdueMult
	}
	likFactor := float64(likelihood) / 1000.0
	if t > fixBy {
		return base * 5.0 * (1.0 + 0.5*likFactor)
	}
	return base * (1.0 + 2.5*likFactor)
}

type bundleMember struct {
	depIdx        int
	depID         string
	horizon       int64
	avoidedLoss   float64
	immediateGain float64
	closedCount   int
}

type slotOption struct {
	isBundle      bool
	pkgIdx        int
	pk            PkgKey
	targetVer     Version
	targetVerStr  string // exact Release.Version as released
	depIdx        int    // set for non-bundle (plain)
	depID         string // set for non-bundle (plain)
	members       []bundleMember
	avoidedLoss   float64
	immediateGain float64
	effHorizon    float64
	netScore      float64
	closedCount   int
}

func (o *slotOption) computeScore(upgraded []bool, numPkgs int, lambda float64) int {
	if !o.isBundle {
		if upgraded[o.depIdx*numPkgs+o.pkgIdx] {
			return 0
		}
		o.netScore = o.avoidedLoss - (o.effHorizon-1.0)*lambda
		return 1
	}

	var sumAvoided, sumImm, weightedH, sumH float64
	active := 0
	closed := 0
	for _, m := range o.members {
		if upgraded[m.depIdx*numPkgs+o.pkgIdx] {
			continue
		}
		active++
		sumAvoided += m.avoidedLoss
		sumImm += m.immediateGain
		closed += m.closedCount
		h := float64(m.horizon)
		sumH += h
		if m.immediateGain > 0 {
			weightedH += h * m.immediateGain
		}
	}
	if active == 0 {
		o.avoidedLoss = 0
		o.immediateGain = 0
		o.closedCount = 0
		o.effHorizon = 1
		o.netScore = 0
		return 0
	}
	effH := sumH / float64(active)
	if sumImm > 1e-9 && weightedH > 0 {
		effH = weightedH / sumImm
	}
	if effH < 1.0 {
		effH = 1.0
	}
	o.avoidedLoss = sumAvoided
	o.immediateGain = sumImm
	o.closedCount = closed
	o.effHorizon = effH
	o.netScore = sumAvoided - (effH-1.0)*lambda
	return active
}

type DepPkgKey struct {
	DeploymentID string
	Package      PkgKey
}

type optionHeap []*slotOption

func (h optionHeap) Len() int { return len(h) }

func (h optionHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	if !almostEqual(a.netScore, b.netScore) {
		return a.netScore > b.netScore
	}
	if !almostEqual(a.avoidedLoss, b.avoidedLoss) {
		return a.avoidedLoss > b.avoidedLoss
	}
	if !almostEqual(a.immediateGain, b.immediateGain) {
		return a.immediateGain > b.immediateGain
	}
	if a.closedCount != b.closedCount {
		return a.closedCount > b.closedCount
	}
	if a.pk.Ecosystem != b.pk.Ecosystem {
		return a.pk.Ecosystem < b.pk.Ecosystem
	}
	if a.pk.Package != b.pk.Package {
		return a.pk.Package < b.pk.Package
	}
	if a.depID != b.depID {
		return a.depID < b.depID
	}
	if cmp := a.targetVer.Compare(b.targetVer); cmp != 0 {
		return cmp > 0
	}
	return a.targetVerStr < b.targetVerStr
}

func (h optionHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *optionHeap) Push(x any)   { *h = append(*h, x.(*slotOption)) }
func (h *optionHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

type pkgMeta struct {
	pk          PkgKey
	rels        []*Release
	advs        []*Advisory
	relContains [][]bool // [rIdx][aIdx]
	bundles     []*slotOption
}

// ComputeOptimalPlan builds a valid Stage 2 patch plan for `day` with at most `slots` slots,
// strictly satisfying §1 Rules 3 & 4, shared-slot rules for wren/heron/crane, yanked release exclusion,
// and deployment freeze exclusion while minimizing expected fleet loss.
func ComputeOptimalPlan(
	day int64,
	slots int64,
	deployments map[string]*Deployment,
	releasesByPkg map[PkgKey][]*Release,
	advisoriesByPkg map[PkgKey][]*Advisory,
	openByDep map[string]map[string]*Exposure, // deployment_id -> advisory_id -> *Exposure
) Plan {
	if slots <= 0 {
		return Plan{Day: day, Slots: slots, Upgrades: []Upgrade{}}
	}

	depIDs := make([]string, 0, len(deployments))
	for id, d := range deployments {
		if d.HasWindow(day) && !d.IsFrozen(day) && len(openByDep[id]) > 0 {
			depIDs = append(depIDs, id)
		}
	}
	if len(depIDs) == 0 {
		return Plan{Day: day, Slots: slots, Upgrades: []Upgrade{}}
	}
	sort.Strings(depIDs)

	// Index only packages that actually have open exposures on eligible deployments.
	pkgIdxMap := make(map[PkgKey]int)
	var pkgs []*pkgMeta
	getPkgMeta := func(pk PkgKey) (int, *pkgMeta) {
		if idx, ok := pkgIdxMap[pk]; ok {
			return idx, pkgs[idx]
		}
		rels := releasesByPkg[pk]
		advs := advisoriesByPkg[pk]
		relContains := make([][]bool, len(rels))
		for rIdx, rel := range rels {
			if rel.Yanked {
				continue
			}
			row := make([]bool, len(advs))
			for aIdx, adv := range advs {
				row[aIdx] = adv.Contains(rel.Ver)
			}
			relContains[rIdx] = row
		}
		idx := len(pkgs)
		pm := &pkgMeta{
			pk:          pk,
			rels:        rels,
			advs:        advs,
			relContains: relContains,
			bundles:     make([]*slotOption, len(rels)),
		}
		pkgIdxMap[pk] = idx
		pkgs = append(pkgs, pm)
		return idx, pm
	}

	var plainOptions []*slotOption
	var allBundles []*slotOption

	for depIdx, depID := range depIDs {
		dep := deployments[depID]
		expMap := openByDep[depID]

		openByPkg := make(map[PkgKey][]*Exposure)
		for _, exp := range expMap {
			pk := PkgKey{Ecosystem: exp.Ecosystem, Package: exp.Package}
			openByPkg[pk] = append(openByPkg[pk], exp)
		}

		horizon := waitDaysToNextAvailableWindow(day, dep)

		for _, pv := range dep.PkgList {
			pk := PkgKey{Ecosystem: pv.Ecosystem, Package: pv.Package}
			pkgExps := openByPkg[pk]
			if len(pkgExps) == 0 {
				continue
			}
			currVer, ok := dep.Packages[pk]
			if !ok {
				continue
			}
			if len(releasesByPkg[pk]) == 0 {
				continue
			}

			pkgIdx, pm := getPkgMeta(pk)
			rels := pm.rels
			pkgAdvs := pm.advs
			numAdvs := len(pkgAdvs)

			// Map open exposures for this (dep, pkg) onto indices in pkgAdvs.
			openFlags := make([]bool, numAdvs)
			openFixBy := make([]int64, numAdvs)
			for _, exp := range pkgExps {
				for aIdx, a := range pkgAdvs {
					if a.AdvisoryID == exp.AdvisoryID {
						openFlags[aIdx] = true
						openFixBy[aIdx] = exp.FixBy
						break
					}
				}
			}

			// Precompute per-advisory horizon loss and day loss once for this (dep, pkg).
			var currHorizonLoss float64
			var currDayLoss float64
			advHorizonLoss := make([]float64, numAdvs)
			advDayLoss := make([]float64, numAdvs)

			for aIdx, a := range pkgAdvs {
				var fixBy int64
				if openFlags[aIdx] {
					fixBy = openFixBy[aIdx]
				} else {
					fixBy = day + FixByOffset(a.Severity)
				}
				var hSum, dSum float64
				for t := day; t < day+horizon; t++ {
					s := expectedExpScore(dep.Criticality, a.Severity, a.ExploitedDay, a.Likelihood, fixBy, t)
					hSum += s
					if t == day {
						dSum = s
					}
				}
				advHorizonLoss[aIdx] = hSum
				advDayLoss[aIdx] = dSum
				if openFlags[aIdx] {
					currHorizonLoss += hSum
					currDayLoss += dSum
				}
			}

			isPlain := pk.Ecosystem == EcoPlain
			foundPlain := false
			var bestPlainRel *Release
			var bestPlainAvoided, bestPlainImm float64
			var bestPlainClosed int

			for rIdx, rel := range rels {
				if rel.Yanked {
					continue
				}
				if rel.Ver.Compare(currVer) <= 0 {
					continue
				}
				containsRow := pm.relContains[rIdx]

				closed := 0
				var afterHorizonLoss float64
				var afterDayLoss float64
				for aIdx := 0; aIdx < numAdvs; aIdx++ {
					inRange := containsRow[aIdx]
					if openFlags[aIdx] && !inRange {
						closed++
					}
					if inRange {
						afterHorizonLoss += advHorizonLoss[aIdx]
						afterDayLoss += advDayLoss[aIdx]
					}
				}
				if closed == 0 {
					continue
				}

				avoided := currHorizonLoss - afterHorizonLoss
				imm := currDayLoss - afterDayLoss

				if isPlain {
					if !foundPlain ||
						avoided > bestPlainAvoided+1e-9 ||
						(almostEqual(avoided, bestPlainAvoided) && closed > bestPlainClosed) ||
						(almostEqual(avoided, bestPlainAvoided) && closed == bestPlainClosed && imm > bestPlainImm+1e-9) ||
						(almostEqual(avoided, bestPlainAvoided) && closed == bestPlainClosed && almostEqual(imm, bestPlainImm) && rel.Ver.Compare(bestPlainRel.Ver) > 0) {
						foundPlain = true
						bestPlainRel = rel
						bestPlainAvoided = avoided
						bestPlainImm = imm
						bestPlainClosed = closed
					}
				} else {
					b := pm.bundles[rIdx]
					if b == nil {
						b = &slotOption{
							isBundle:     true,
							pkgIdx:       pkgIdx,
							pk:           pk,
							targetVer:    rel.Ver,
							targetVerStr: rel.Version,
						}
						pm.bundles[rIdx] = b
						allBundles = append(allBundles, b)
					}
					b.members = append(b.members, bundleMember{
						depIdx:        depIdx,
						depID:         depID,
						horizon:       horizon,
						avoidedLoss:   avoided,
						immediateGain: imm,
						closedCount:   closed,
					})
				}
			}

			if isPlain && foundPlain {
				plainOptions = append(plainOptions, &slotOption{
					isBundle:      false,
					pkgIdx:        pkgIdx,
					pk:            pk,
					targetVer:     bestPlainRel.Ver,
					targetVerStr:  bestPlainRel.Version,
					depIdx:        depIdx,
					depID:         depID,
					avoidedLoss:   bestPlainAvoided,
					immediateGain: bestPlainImm,
					effHorizon:    float64(horizon),
					closedCount:   bestPlainClosed,
				})
			}
		}
	}

	numDeps := len(depIDs)
	numPkgs := len(pkgs)
	if numPkgs == 0 {
		return Plan{Day: day, Slots: slots, Upgrades: []Upgrade{}}
	}

	// Estimate marginal slot shadow price lambda under congestion.
	bestBundleImmByPkg := make([]float64, numPkgs)
	hasBundleForPkg := make([]bool, numPkgs)
	for _, b := range allBundles {
		var sumImm float64
		for _, m := range b.members {
			sumImm += m.immediateGain
		}
		if !hasBundleForPkg[b.pkgIdx] || sumImm > bestBundleImmByPkg[b.pkgIdx] {
			hasBundleForPkg[b.pkgIdx] = true
			bestBundleImmByPkg[b.pkgIdx] = sumImm
		}
	}

	slotGains := make([]float64, 0, len(plainOptions)+numPkgs)
	for _, opt := range plainOptions {
		slotGains = append(slotGains, opt.immediateGain)
	}
	for pIdx := 0; pIdx < numPkgs; pIdx++ {
		if hasBundleForPkg[pIdx] {
			slotGains = append(slotGains, bestBundleImmByPkg[pIdx])
		}
	}

	lambda := 0.0
	if len(slotGains) > int(slots) {
		sort.Slice(slotGains, func(i, j int) bool {
			return slotGains[i] > slotGains[j]
		})
		lambda = slotGains[int(slots)-1]
	}

	upgraded := make([]bool, numDeps*numPkgs)
	pkgEligibleCount := make([]int, numPkgs)
	for _, opt := range plainOptions {
		pkgEligibleCount[opt.pkgIdx]++
	}
	// Track eligible deployments per non-plain package via first-seen bitmap.
	seenBundleDep := make([]bool, numDeps*numPkgs)
	for _, b := range allBundles {
		for _, m := range b.members {
			idx := m.depIdx*numPkgs + b.pkgIdx
			if !seenBundleDep[idx] {
				seenBundleDep[idx] = true
				pkgEligibleCount[b.pkgIdx]++
			}
		}
	}

	h := make(optionHeap, 0, len(plainOptions)+len(allBundles))
	for _, opt := range plainOptions {
		opt.computeScore(upgraded, numPkgs, lambda)
		h = append(h, opt)
	}
	for _, b := range allBundles {
		if b.computeScore(upgraded, numPkgs, lambda) > 0 {
			h = append(h, b)
		}
	}
	heap.Init(&h)

	upgrades := make([]Upgrade, 0)
	slotsUsed := int64(0)

	for h.Len() > 0 && slotsUsed < slots {
		top := heap.Pop(&h).(*slotOption)
		if pkgEligibleCount[top.pkgIdx] == 0 {
			continue
		}
		if !top.isBundle {
			key := top.depIdx*numPkgs + top.pkgIdx
			if upgraded[key] {
				continue
			}
			upgraded[key] = true
			pkgEligibleCount[top.pkgIdx]--
			upgrades = append(upgrades, Upgrade{
				DeploymentID: top.depID,
				Ecosystem:    top.pk.Ecosystem,
				Package:      top.pk.Package,
				Version:      top.targetVerStr,
			})
			slotsUsed++
			continue
		}

		active := top.computeScore(upgraded, numPkgs, lambda)
		if active == 0 {
			continue
		}
		if h.Len() > 0 {
			tmp := optionHeap{h[0], top}
			if tmp.Less(0, 1) {
				heap.Push(&h, top)
				continue
			}
		}

		added := 0
		for _, m := range top.members {
			key := m.depIdx*numPkgs + top.pkgIdx
			if upgraded[key] {
				continue
			}
			upgraded[key] = true
			pkgEligibleCount[top.pkgIdx]--
			upgrades = append(upgrades, Upgrade{
				DeploymentID: m.depID,
				Ecosystem:    top.pk.Ecosystem,
				Package:      top.pk.Package,
				Version:      top.targetVerStr,
			})
			added++
		}
		if added > 0 {
			slotsUsed++
		}
	}

	return Plan{
		Day:      day,
		Slots:    slots,
		Upgrades: upgrades,
	}
}

func almostEqual(a, b float64) bool {
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return diff <= 1e-9
}
