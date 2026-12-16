package store

import (
	"encoding/json"
	"sort"

	"exposure/internal/domain"
)

func errorPayload(apiErr *domain.APIError) []byte {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]string{
			"code":    apiErr.Code,
			"message": apiErr.Message,
		},
	})
	return b
}

func callerAllowed(role domain.Role, allowed []domain.Role) bool {
	for _, r := range allowed {
		if r == role {
			return true
		}
	}
	return false
}

// Read operations (with §4 Step 1 -> 2 -> 3 -> 4 -> 7 order)

func (e *Engine) GetAdvisory(token, advisoryID string) (int, []byte) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	caller, ok := e.state.ActiveTokens[token]
	if !ok || token == "" {
		err := domain.ErrUnauthenticated("missing or invalid token")
		return err.Status, errorPayload(err)
	}
	if caller.Role != domain.RoleOps {
		err := domain.ErrForbidden("caller not allowed")
		return err.Status, errorPayload(err)
	}
	adv, ok := e.state.Advisories[advisoryID]
	if !ok {
		err := domain.ErrNotFound("advisory not found")
		return err.Status, errorPayload(err)
	}
	b, _ := json.Marshal(map[string]any{"advisory": adv})
	return 200, b
}

func (e *Engine) GetDeployment(token, deploymentID string) (int, []byte) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	caller, ok := e.state.ActiveTokens[token]
	if !ok || token == "" {
		err := domain.ErrUnauthenticated("missing or invalid token")
		return err.Status, errorPayload(err)
	}
	if caller.Role != domain.RoleOps && caller.Role != domain.RoleTeam {
		err := domain.ErrForbidden("caller not allowed")
		return err.Status, errorPayload(err)
	}
	dep, ok := e.state.Deployments[deploymentID]
	if !ok || (caller.Role == domain.RoleTeam && dep.TeamID != caller.TeamID) {
		err := domain.ErrNotFound("deployment not found")
		return err.Status, errorPayload(err)
	}
	b, _ := json.Marshal(map[string]any{"deployment": deploymentView(dep)})
	return 200, b
}

func deploymentView(dep *domain.Deployment) domain.Deployment {
	cp := *dep
	cp.Windows = append([]int(nil), dep.Windows...)
	cp.PkgList = append([]domain.PackageVer(nil), dep.PkgList...)
	if cp.PkgList == nil {
		cp.PkgList = []domain.PackageVer{}
	}
	if dep.LastScanDay != nil {
		v := *dep.LastScanDay
		cp.LastScanDay = &v
	}
	return cp
}

func (e *Engine) ListExposures(
	token string,
	validateQuery func() (depFilter *string, ecoFilter *domain.Ecosystem, limit int, afterDep, afterAdv string, hasAfter bool, apiErr *domain.APIError),
) (int, []byte) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// Step 1: Token
	caller, ok := e.state.ActiveTokens[token]
	if !ok || token == "" {
		err := domain.ErrUnauthenticated("missing or invalid token")
		return err.Status, errorPayload(err)
	}
	// Step 2: Role
	if caller.Role != domain.RoleOps && caller.Role != domain.RoleTeam {
		err := domain.ErrForbidden("caller not allowed")
		return err.Status, errorPayload(err)
	}
	// Step 3: No path IDs
	// Step 4: Query validation (limit, after, ecosystem)
	depFilter, ecoFilter, limit, afterDep, afterAdv, hasAfter, apiErr := validateQuery()
	if apiErr != nil {
		return apiErr.Status, errorPayload(apiErr)
	}

	// Step 7: State check on deployment_id filter if present
	if depFilter != nil {
		dep, ok := e.state.Deployments[*depFilter]
		if !ok || (caller.Role == domain.RoleTeam && dep.TeamID != caller.TeamID) {
			err := domain.ErrNotFound("deployment not found")
			return err.Status, errorPayload(err)
		}
	}

	var matched []domain.ExposureView
	st := e.state
	for depID, expMap := range st.OpenExposures {
		if depFilter != nil && depID != *depFilter {
			continue
		}
		dep := st.Deployments[depID]
		if caller.Role == domain.RoleTeam && dep.TeamID != caller.TeamID {
			continue
		}
		for advID, exp := range expMap {
			if ecoFilter != nil && exp.Ecosystem != *ecoFilter {
				continue
			}
			if hasAfter {
				if depID < afterDep || (depID == afterDep && advID <= afterAdv) {
					continue
				}
			}
			adv := st.Advisories[advID]
			matched = append(matched, domain.ExposureView{
				DeploymentID: exp.DeploymentID,
				AdvisoryID:   exp.AdvisoryID,
				Ecosystem:    exp.Ecosystem,
				Package:      exp.Package,
				Version:      exp.Version,
				OpenedDay:    exp.OpenedDay,
				FixBy:        exp.FixBy,
				Exploited:    adv.ExploitedDay != nil,
				Overdue:      st.HighestDay > exp.FixBy,
			})
		}
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].DeploymentID != matched[j].DeploymentID {
			return matched[i].DeploymentID < matched[j].DeploymentID
		}
		return matched[i].AdvisoryID < matched[j].AdvisoryID
	})

	hasMore := false
	if len(matched) > limit {
		hasMore = true
		matched = matched[:limit]
	}
	if matched == nil {
		matched = []domain.ExposureView{}
	}

	b, _ := json.Marshal(map[string]any{
		"exposures": matched,
		"has_more":  hasMore,
	})
	return 200, b
}

func (e *Engine) GetSummary(token string) (int, []byte) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	caller, ok := e.state.ActiveTokens[token]
	if !ok || token == "" {
		err := domain.ErrUnauthenticated("missing or invalid token")
		return err.Status, errorPayload(err)
	}
	if caller.Role != domain.RoleOps {
		err := domain.ErrForbidden("caller not allowed")
		return err.Status, errorPayload(err)
	}

	st := e.state
	d := st.HighestDay
	var openCount, overdueCount, exploitedCount, risk int64

	for depID, expMap := range st.OpenExposures {
		dep := st.Deployments[depID]
		for advID, exp := range expMap {
			adv := st.Advisories[advID]
			openCount++
			if d > exp.FixBy {
				overdueCount++
			}
			if adv.ExploitedDay != nil {
				exploitedCount++
			}
			risk += domain.ExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, exp.FixBy, d)
		}
	}

	b, _ := json.Marshal(domain.Summary{
		Day:           d,
		OpenExposures: openCount,
		Overdue:       overdueCount,
		ExploitedOpen: exploitedCount,
		Risk:          risk,
	})
	return 200, b
}

// Write pipeline implementing strict §4 precedence:
// 1. Token (401)
// 2. Role (403)
// 3. Path IDs (404)
// 4. Body + Idempotency-Key format (422)
// 5. Idempotency replay / conflict (409 idempotency_key_reuse)
// 6. stale_time (409) [recorded in WAL]
// 7. State checks & mutation [recorded atomically in WAL]
func (e *Engine) execMutation(
	token string,
	allowed []domain.Role,
	pathCheck func(*State) *domain.APIError,
	validateReq func() (idemKey string, methodPath string, reqCanon string, day int64, parsed any, apiErr *domain.APIError),
	domainFn func(*State, domain.Caller, any) (op string, mutData any, status int, respBody any, apiErr *domain.APIError),
) (int, []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Step 1: Token
	caller, ok := e.state.ActiveTokens[token]
	if !ok || token == "" {
		err := domain.ErrUnauthenticated("missing or invalid token")
		return err.Status, errorPayload(err)
	}

	// Step 2: Role
	if !callerAllowed(caller.Role, allowed) {
		err := domain.ErrForbidden("caller not allowed")
		return err.Status, errorPayload(err)
	}

	// Step 3: Path IDs
	if pathCheck != nil {
		if err := pathCheck(e.state); err != nil {
			return err.Status, errorPayload(err)
		}
	}

	// Step 4: Body & Idempotency-Key
	iKey, methodPath, reqCanon, day, parsed, apiErr := validateReq()
	if apiErr != nil {
		return apiErr.Status, errorPayload(apiErr)
	}

	// Step 5: Idempotency check
	scope := caller.ScopeKey()
	ik := idemKey{Caller: scope, Key: iKey}
	if prev, exists := e.state.Idempotency[ik]; exists {
		if prev.MethodPath != methodPath || prev.ReqJSON != reqCanon {
			err := domain.ErrConflict("idempotency_key_reuse", "idempotency key reused with different request")
			return err.Status, errorPayload(err)
		}
		return prev.Status, prev.RespJSON
	}

	// Step 6: stale_time
	if day < e.state.HighestDay {
		err := domain.ErrConflict("stale_time", "day is older than highest accepted day")
		resp := errorPayload(err)
		rec := &MutationRecord{
			Idem: IdemRecord{
				Caller:     scope,
				Key:        iKey,
				MethodPath: methodPath,
				ReqJSON:    reqCanon,
				Status:     err.Status,
				RespJSON:   resp,
			},
			Op: "none",
		}
		if walErr := e.wal.Append(WalRecord{Type: WalMutation, Mutation: rec}); walErr != nil {
			iErr := &domain.APIError{Status: 500, Code: "internal_error", Message: "persistence failure"}
			return iErr.Status, errorPayload(iErr)
		}
		_ = e.applyMutationRecord(rec)
		return err.Status, resp
	}

	// Step 7: State checks & mutation
	op, mutData, status, respObj, domErr := domainFn(e.state, caller, parsed)
	if domErr != nil {
		resp := errorPayload(domErr)
		rec := &MutationRecord{
			Idem: IdemRecord{
				Caller:     scope,
				Key:        iKey,
				MethodPath: methodPath,
				ReqJSON:    reqCanon,
				Status:     domErr.Status,
				RespJSON:   resp,
			},
			Op: "none",
		}
		if walErr := e.wal.Append(WalRecord{Type: WalMutation, Mutation: rec}); walErr != nil {
			iErr := &domain.APIError{Status: 500, Code: "internal_error", Message: "persistence failure"}
			return iErr.Status, errorPayload(iErr)
		}
		_ = e.applyMutationRecord(rec)
		return domErr.Status, resp
	}

	dataBytes, err := json.Marshal(mutData)
	if err != nil {
		iErr := &domain.APIError{Status: 500, Code: "internal_error", Message: "marshal mutation failed"}
		return iErr.Status, errorPayload(iErr)
	}
	respBytes, err := json.Marshal(respObj)
	if err != nil {
		iErr := &domain.APIError{Status: 500, Code: "internal_error", Message: "marshal response failed"}
		return iErr.Status, errorPayload(iErr)
	}

	newDay := day
	rec := &MutationRecord{
		Idem: IdemRecord{
			Caller:     scope,
			Key:        iKey,
			MethodPath: methodPath,
			ReqJSON:    reqCanon,
			Status:     status,
			RespJSON:   respBytes,
		},
		Op:     op,
		NewDay: &newDay,
		Data:   dataBytes,
	}
	if walErr := e.wal.Append(WalRecord{Type: WalMutation, Mutation: rec}); walErr != nil {
		iErr := &domain.APIError{Status: 500, Code: "internal_error", Message: "persistence failure"}
		return iErr.Status, errorPayload(iErr)
	}
	if applyErr := e.applyMutationRecord(rec); applyErr != nil {
		iErr := &domain.APIError{Status: 500, Code: "internal_error", Message: "apply mutation failed"}
		return iErr.Status, errorPayload(iErr)
	}
	return status, respBytes
}

// Endpoint mutations

func (e *Engine) SetToken(token string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleOps},
		nil,
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.TokenRequest)
			var targetRole domain.Role
			var oldToken string
			var respToken map[string]any

			if req.TeamID != "" {
				team, ok := st.Teams[req.TeamID]
				if !ok {
					return "", nil, 0, nil, domain.ErrNotFound("team not found")
				}
				targetRole = domain.RoleTeam
				oldToken = team.Token
				respToken = map[string]any{
					"team_id": req.TeamID,
					"day":     req.Day,
				}
			} else if req.Role == string(domain.RoleFeed) {
				targetRole = domain.RoleFeed
				oldToken = st.FeedToken
				respToken = map[string]any{
					"role": req.Role,
					"day":  req.Day,
				}
			} else {
				targetRole = domain.RoleScanner
				oldToken = st.ScannerToken
				respToken = map[string]any{
					"role": req.Role,
					"day":  req.Day,
				}
			}

			if _, active := st.ActiveTokens[req.Token]; active {
				return "", nil, 0, nil, domain.ErrConflict("token_taken", "token is already in use")
			}
			if _, retired := st.RetiredTokens[req.Token]; retired {
				return "", nil, 0, nil, domain.ErrConflict("token_taken", "token was previously used")
			}

			mut := tokenMutationData{
				TargetRole: string(targetRole),
				TeamID:     req.TeamID,
				OldToken:   oldToken,
				NewToken:   req.Token,
			}
			return "token", mut, 200, map[string]any{"token": respToken}, nil
		},
	)
}

func (e *Engine) AddRelease(token string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleFeed},
		nil,
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.ReleaseRequest)
			ck := domain.PkgCanonKey{Ecosystem: req.Eco, Package: req.Package, Canon: req.Ver.Canon}
			if _, exists := st.Releases[ck]; exists {
				return "", nil, 0, nil, domain.ErrConflict("already_released", "package version already released")
			}
			rel := domain.Release{
				Ecosystem: req.Eco,
				Package:   req.Package,
				Version:   req.Version,
				Day:       req.Day,
			}
			return "release", rel, 201, map[string]any{"release": rel}, nil
		},
	)
}

func (e *Engine) YankRelease(token string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleFeed},
		nil,
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.YankRequest)
			ck := domain.PkgCanonKey{Ecosystem: req.Eco, Package: req.Package, Canon: req.Ver.Canon}
			rel, exists := st.Releases[ck]
			if !exists {
				return "", nil, 0, nil, domain.ErrConflict("unknown_release", "package version has not been released")
			}
			if rel.Yanked {
				return "", nil, 0, nil, domain.ErrConflict("already_yanked", "release has already been yanked")
			}
			yank := domain.Yank{
				Ecosystem: req.Eco,
				Package:   req.Package,
				Version:   rel.Version,
				Day:       req.Day,
			}
			return "yank", yank, 200, map[string]any{"yank": yank}, nil
		},
	)
}

func (e *Engine) AddFreeze(token string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleTeam, domain.RoleOps},
		nil,
		validateReq,
		func(st *State, caller domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.FreezeRequest)
			dep, ok := st.Deployments[req.DeploymentID]
			if !ok || (caller.Role == domain.RoleTeam && dep.TeamID != caller.TeamID) {
				return "", nil, 0, nil, domain.ErrNotFound("deployment not found")
			}
			frz := domain.Freeze{
				DeploymentID: req.DeploymentID,
				From:         req.From,
				Until:        req.Until,
				Day:          req.Day,
			}
			return "freeze", frz, 201, map[string]any{"freeze": frz}, nil
		},
	)
}

func (e *Engine) AddAdvisory(token string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleFeed},
		nil,
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.AdvisoryRequest)
			if _, exists := st.Advisories[req.AdvisoryID]; exists {
				return "", nil, 0, nil, domain.ErrConflict("already_exists", "advisory already exists")
			}
			adv := domain.Advisory{
				AdvisoryID:   req.AdvisoryID,
				Ecosystem:    req.Eco,
				Package:      req.Package,
				Ranges:       req.Ranges,
				Severity:     req.Severity,
				Likelihood:   req.Likelihood,
				PublishedDay: req.Day,
				ExploitedDay: nil,
			}
			return "advisory", adv, 201, map[string]any{"advisory": adv}, nil
		},
	)
}

func (e *Engine) MarkExploited(token, advisoryID string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleFeed},
		func(st *State) *domain.APIError {
			if _, ok := st.Advisories[advisoryID]; !ok {
				return domain.ErrNotFound("advisory not found")
			}
			return nil
		},
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.DayOnlyRequest)
			adv := st.Advisories[advisoryID]
			if adv.ExploitedDay != nil {
				return "", nil, 0, nil, domain.ErrConflict("already_exploited", "advisory already marked exploited")
			}
			cp := *adv
			d := req.Day
			cp.ExploitedDay = &d
			mut := exploitMutationData{AdvisoryID: advisoryID, Day: req.Day}
			return "exploited", mut, 200, map[string]any{"advisory": cp}, nil
		},
	)
}

func (e *Engine) RecordScan(token, deploymentID string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleScanner},
		func(st *State) *domain.APIError {
			if _, ok := st.Deployments[deploymentID]; !ok {
				return domain.ErrNotFound("deployment not found")
			}
			return nil
		},
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.ScanRequest)
			pkgVers := make([]domain.PackageVer, len(req.Packages))
			for i, sp := range req.Packages {
				ck := domain.PkgCanonKey{Ecosystem: sp.Eco, Package: sp.Package, Canon: sp.Ver.Canon}
				if _, ok := st.Releases[ck]; !ok {
					return "", nil, 0, nil, domain.ErrConflict("unknown_release", "package version has not been released")
				}
				pkgVers[i] = domain.PackageVer{Ecosystem: sp.Eco, Package: sp.Package, Version: sp.Version}
			}
			sortedPkgs := make([]domain.PackageVer, len(pkgVers))
			copy(sortedPkgs, pkgVers)
			domain.SortPkgList(sortedPkgs)

			dep := st.Deployments[deploymentID]
			view := deploymentView(dep)
			view.PkgList = sortedPkgs
			d := req.Day
			view.LastScanDay = &d

			mut := scanMutationData{
				DeploymentID: deploymentID,
				Day:          req.Day,
				Packages:     sortedPkgs,
			}
			return "scan", mut, 200, map[string]any{"deployment": view}, nil
		},
	)
}

func (e *Engine) ChangeDeployment(token, deploymentID string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleOps},
		func(st *State) *domain.APIError {
			if _, ok := st.Deployments[deploymentID]; !ok {
				return domain.ErrNotFound("deployment not found")
			}
			return nil
		},
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.ChangeRequest)
			dep := st.Deployments[deploymentID]
			view := deploymentView(dep)
			if req.Criticality != nil {
				view.Criticality = *req.Criticality
			}
			if len(req.Windows) > 0 {
				view.Windows = append([]int(nil), req.Windows...)
			}
			mut := changeMutationData{
				DeploymentID: deploymentID,
				Criticality:  req.Criticality,
				Windows:      req.Windows,
			}
			return "change", mut, 200, map[string]any{"deployment": view}, nil
		},
	)
}

func (e *Engine) CreatePlan(token string, validateReq func() (string, string, string, int64, any, *domain.APIError)) (int, []byte) {
	return e.execMutation(
		token,
		[]domain.Role{domain.RoleOps},
		nil,
		validateReq,
		func(st *State, _ domain.Caller, parsed any) (string, any, int, any, *domain.APIError) {
			req := parsed.(*domain.PlanRequest)
			if _, exists := st.Plans[req.Day]; exists {
				return "", nil, 0, nil, domain.ErrConflict("already_planned", "a plan already exists for this day")
			}
			plan := domain.ComputeOptimalPlan(
				req.Day,
				req.Slots,
				st.Deployments,
				st.ReleasesByPkg,
				st.AdvisoriesByPkg,
				st.OpenExposures,
			)
			return "plan", plan, 201, map[string]any{"plan": plan}, nil
		},
	)
}
