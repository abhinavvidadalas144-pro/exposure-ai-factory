package domain

import (
	"sort"
)

type DepPkgKey struct {
	DeploymentID string
	Package      string
}

func waitDaysToNextWindow(day int64, windows []int) int64 {
	for k := int64(1); k <= 7; k++ {
		w := int((day + k) % 7)
		for _, dw := range windows {
			if dw == w {
				return k
			}
		}
	}
	return 7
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

type planCandidate struct {
	depID         string
	pkg           string
	targetVer     Version
	horizon       int64
	avoidedLoss   float64
	immediateGain float64
	netScore      float64
	closedCount   int
}

// ComputeOptimalPlan builds a valid Stage 1 patch plan for `day` with at most `slots` upgrades,
// strictly satisfying §1 Rules 3 & 4 while maximizing expected avoided loss across window gaps.
func ComputeOptimalPlan(
	day int64,
	slots int64,
	deployments map[string]*Deployment,
	releasesByPkg map[string][]Release,
	advisoriesByPkg map[string][]*Advisory,
	openByDep map[string]map[string]*Exposure, // deployment_id -> advisory_id -> *Exposure
) Plan {
	if slots <= 0 {
		return Plan{Day: day, Slots: slots, Upgrades: []Upgrade{}}
	}

	var candidates []planCandidate

	// Deterministic iteration order over deployments
	depIDs := make([]string, 0, len(deployments))
	for id, d := range deployments {
		if d.HasWindow(day) && len(openByDep[id]) > 0 {
			depIDs = append(depIDs, id)
		}
	}
	sort.Strings(depIDs)

	for _, depID := range depIDs {
		dep := deployments[depID]
		expMap := openByDep[depID]

		// Group open exposures by package for this deployment
		openByPkg := make(map[string][]*Exposure)
		for _, exp := range expMap {
			openByPkg[exp.Package] = append(openByPkg[exp.Package], exp)
		}

		// Evaluate each running package that has >=1 open exposure
		for _, pv := range dep.PkgList {
			pkgExps := openByPkg[pv.Package]
			if len(pkgExps) == 0 {
				continue
			}
			currVer, ok := dep.Packages[pv.Package]
			if !ok {
				continue
			}

			rels := releasesByPkg[pv.Package]
			if len(rels) == 0 {
				continue
			}

			pkgAdvs := advisoriesByPkg[pv.Package]
			openAdvFixBy := make(map[string]int64, len(pkgExps))
			type expAdvPair struct {
				exp *Exposure
				adv *Advisory
			}
			pairs := make([]expAdvPair, 0, len(pkgExps))
			openAdvs := make([]*Advisory, 0, len(pkgExps))
			for _, exp := range pkgExps {
				openAdvFixBy[exp.AdvisoryID] = exp.FixBy
				for _, a := range pkgAdvs {
					if a.AdvisoryID == exp.AdvisoryID {
						pairs = append(pairs, expAdvPair{exp: exp, adv: a})
						openAdvs = append(openAdvs, a)
						break
					}
				}
			}

			horizon := waitDaysToNextWindow(day, dep.Windows)

			// Precompute current expected loss across [day, day+horizon-1] and at day
			var currHorizonLoss float64
			var currDayLoss float64
			for t := day; t < day+horizon; t++ {
				var daySum float64
				for _, p := range pairs {
					daySum += expectedExpScore(dep.Criticality, p.adv.Severity, p.adv.ExploitedDay, p.adv.Likelihood, p.exp.FixBy, t)
				}
				currHorizonLoss += daySum
				if t == day {
					currDayLoss = daySum
				}
			}

			found := false
			var bestVer Version
			var bestAvoided float64
			var bestImmediate float64
			var bestClosed int

			for _, rel := range rels {
				if rel.Ver.Compare(currVer) <= 0 {
					continue
				}
				// Must close at least one currently open exposure
				closed := 0
				for _, a := range openAdvs {
					if !a.Contains(rel.Ver) {
						closed++
					}
				}
				if closed == 0 {
					continue
				}

				// Compute post-upgrade expected loss across [day, day+horizon-1]
				var afterHorizonLoss float64
				var afterDayLoss float64
				for _, a := range pkgAdvs {
					if !a.Contains(rel.Ver) {
						continue
					}
					fixBy, wasOpen := openAdvFixBy[a.AdvisoryID]
					if !wasOpen {
						fixBy = day + FixByOffset(a.Severity)
					}
					for t := day; t < day+horizon; t++ {
						s := expectedExpScore(dep.Criticality, a.Severity, a.ExploitedDay, a.Likelihood, fixBy, t)
						afterHorizonLoss += s
						if t == day {
							afterDayLoss += s
						}
					}
				}

				avoided := currHorizonLoss - afterHorizonLoss
				imm := currDayLoss - afterDayLoss

				if !found ||
					avoided > bestAvoided+1e-9 ||
					(almostEqual(avoided, bestAvoided) && closed > bestClosed) ||
					(almostEqual(avoided, bestAvoided) && closed == bestClosed && imm > bestImmediate+1e-9) ||
					(almostEqual(avoided, bestAvoided) && closed == bestClosed && almostEqual(imm, bestImmediate) && rel.Ver.Compare(bestVer) > 0) {
					found = true
					bestVer = rel.Ver
					bestAvoided = avoided
					bestImmediate = imm
					bestClosed = closed
				}
			}

			if found {
				candidates = append(candidates, planCandidate{
					depID:         depID,
					pkg:           pv.Package,
					targetVer:     bestVer,
					horizon:       horizon,
					avoidedLoss:   bestAvoided,
					immediateGain: bestImmediate,
					closedCount:   bestClosed,
				})
			}
		}
	}

	lambda := 0.0
	if len(candidates) > int(slots) {
		gains := make([]float64, len(candidates))
		for i, c := range candidates {
			gains[i] = c.immediateGain
		}
		sort.Slice(gains, func(i, j int) bool {
			return gains[i] > gains[j]
		})
		lambda = gains[int(slots)-1]
	}

	for i := range candidates {
		candidates[i].netScore = candidates[i].avoidedLoss - float64(candidates[i].horizon-1)*lambda
	}

	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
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
		if a.depID != b.depID {
			return a.depID < b.depID
		}
		return a.pkg < b.pkg
	})

	limit := int(slots)
	if len(candidates) < limit {
		limit = len(candidates)
	}
	upgrades := make([]Upgrade, limit)
	for i := 0; i < limit; i++ {
		upgrades[i] = Upgrade{
			DeploymentID: candidates[i].depID,
			Package:      candidates[i].pkg,
			Version:      candidates[i].targetVer.String(),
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
