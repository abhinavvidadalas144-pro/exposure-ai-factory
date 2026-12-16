package store

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"

	"exposure/internal/domain"
)

const (
	Stage1ExportSchema = "exposure.stage1.export.v1"
	ExportSchema       = "exposure.stage2.export.v1"
)

type idemKey struct {
	Caller string
	Key    string
}

type State struct {
	HighestDay      int64
	Teams           map[string]*domain.Team
	FeedToken       string
	ScannerToken    string
	OpsToken        string
	ActiveTokens    map[string]domain.Caller
	RetiredTokens   map[string]struct{}
	Deployments     map[string]*domain.Deployment
	Releases        map[domain.PkgCanonKey]*domain.Release
	ReleasesByPkg   map[domain.PkgKey][]*domain.Release
	Yanks           []domain.Yank
	Freezes         []domain.Freeze
	Advisories      map[string]*domain.Advisory
	AdvisoriesByPkg map[domain.PkgKey][]*domain.Advisory
	OpenExposures   map[string]map[string]*domain.Exposure // deployment_id -> advisory_id -> *Exposure
	Plans           map[int64]domain.Plan
	Idempotency     map[idemKey]IdemRecord
}

func newEmptyState() *State {
	return &State{
		HighestDay:      0,
		Teams:           make(map[string]*domain.Team),
		ActiveTokens:    make(map[string]domain.Caller),
		RetiredTokens:   make(map[string]struct{}),
		Deployments:     make(map[string]*domain.Deployment),
		Releases:        make(map[domain.PkgCanonKey]*domain.Release),
		ReleasesByPkg:   make(map[domain.PkgKey][]*domain.Release),
		Yanks:           []domain.Yank{},
		Freezes:         []domain.Freeze{},
		Advisories:      make(map[string]*domain.Advisory),
		AdvisoriesByPkg: make(map[domain.PkgKey][]*domain.Advisory),
		OpenExposures:   make(map[string]map[string]*domain.Exposure),
		Plans:           make(map[int64]domain.Plan),
		Idempotency:     make(map[idemKey]IdemRecord),
	}
}

type Engine struct {
	mu    sync.RWMutex
	wal   *WAL
	state *State
}

func NewEngine(dataDir string) (*Engine, error) {
	wal, records, err := OpenWAL(dataDir)
	if err != nil {
		return nil, err
	}
	eng := &Engine{
		wal:   wal,
		state: newEmptyState(),
	}
	for i, rec := range records {
		if err := eng.replayRecord(rec); err != nil {
			_ = wal.Close()
			return nil, fmt.Errorf("replay wal record %d: %w", i, err)
		}
	}
	return eng, nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.wal != nil {
		return e.wal.Close()
	}
	return nil
}

func (e *Engine) replayRecord(rec WalRecord) error {
	switch rec.Type {
	case WalReset:
		req, apiErr := domain.ParseResetRequest(rec.Reset)
		if apiErr != nil {
			return fmt.Errorf("invalid reset record in wal: %s", apiErr.Message)
		}
		e.state = stateFromReset(req)
		return nil
	case WalImport:
		st, apiErr := parseAndBuildImportState(rec.Import)
		if apiErr != nil {
			return fmt.Errorf("invalid import record in wal: %s", apiErr.Message)
		}
		e.state = st
		return nil
	case WalMutation:
		if rec.Mutation == nil {
			return fmt.Errorf("missing mutation payload")
		}
		return e.applyMutationRecord(rec.Mutation)
	default:
		return fmt.Errorf("unknown wal record type %q", rec.Type)
	}
}

func stateFromReset(req *domain.ResetRequest) *State {
	st := newEmptyState()
	st.FeedToken = req.FeedToken
	st.ScannerToken = req.ScannerToken
	st.OpsToken = req.OpsToken
	st.ActiveTokens[req.FeedToken] = domain.Caller{Role: domain.RoleFeed}
	st.ActiveTokens[req.ScannerToken] = domain.Caller{Role: domain.RoleScanner}
	st.ActiveTokens[req.OpsToken] = domain.Caller{Role: domain.RoleOps}

	for _, t := range req.Teams {
		st.Teams[t.TeamID] = &domain.Team{TeamID: t.TeamID, Token: t.Token}
		st.ActiveTokens[t.Token] = domain.Caller{Role: domain.RoleTeam, TeamID: t.TeamID}
	}
	for _, d := range req.Deployments {
		wins := append([]int(nil), d.Windows...)
		st.Deployments[d.DeploymentID] = &domain.Deployment{
			DeploymentID: d.DeploymentID,
			TeamID:       d.TeamID,
			Criticality:  d.Criticality,
			Windows:      wins,
			Packages:     make(map[domain.PkgKey]domain.Version),
			PkgList:      []domain.PackageVer{},
			LastScanDay:  nil,
			Freezes:      []domain.Freeze{},
		}
		st.OpenExposures[d.DeploymentID] = make(map[string]*domain.Exposure)
	}
	return st
}

// Mutation payloads stored in WAL

type tokenMutationData struct {
	TargetRole string `json:"target_role"`
	TeamID     string `json:"team_id,omitempty"`
	OldToken   string `json:"old_token"`
	NewToken   string `json:"new_token"`
}

type exploitMutationData struct {
	AdvisoryID string `json:"advisory_id"`
	Day        int64  `json:"day"`
}

type scanMutationData struct {
	DeploymentID string              `json:"deployment_id"`
	Day          int64               `json:"day"`
	Packages     []domain.PackageVer `json:"packages"`
}

type changeMutationData struct {
	DeploymentID string `json:"deployment_id"`
	Criticality  *int64 `json:"criticality,omitempty"`
	Windows      []int  `json:"windows,omitempty"`
}

func (e *Engine) applyMutationRecord(m *MutationRecord) error {
	st := e.state
	st.Idempotency[idemKey{Caller: m.Idem.Caller, Key: m.Idem.Key}] = m.Idem

	if m.NewDay != nil && *m.NewDay > st.HighestDay {
		st.HighestDay = *m.NewDay
	}

	switch m.Op {
	case "none":
		return nil
	case "token":
		var d tokenMutationData
		if err := json.Unmarshal(m.Data, &d); err != nil {
			return err
		}
		applyTokenMutation(st, d)
	case "release":
		var r domain.Release
		if err := json.Unmarshal(m.Data, &r); err != nil {
			return err
		}
		ver, err := domain.ParseVersion(r.Ecosystem, r.Version)
		if err != nil {
			return err
		}
		r.Ver = ver
		applyReleaseMutation(st, r)
	case "yank":
		var y domain.Yank
		if err := json.Unmarshal(m.Data, &y); err != nil {
			return err
		}
		if err := applyYankMutation(st, y); err != nil {
			return err
		}
	case "freeze":
		var f domain.Freeze
		if err := json.Unmarshal(m.Data, &f); err != nil {
			return err
		}
		if err := applyFreezeMutation(st, f); err != nil {
			return err
		}
	case "advisory":
		var a domain.Advisory
		if err := json.Unmarshal(m.Data, &a); err != nil {
			return err
		}
		if err := hydrateAdvisoryRanges(&a); err != nil {
			return err
		}
		applyAdvisoryMutation(st, &a)
	case "exploited":
		var d exploitMutationData
		if err := json.Unmarshal(m.Data, &d); err != nil {
			return err
		}
		adv := st.Advisories[d.AdvisoryID]
		if adv == nil {
			return fmt.Errorf("wal replay: missing advisory %s", d.AdvisoryID)
		}
		day := d.Day
		adv.ExploitedDay = &day
	case "scan":
		var d scanMutationData
		if err := json.Unmarshal(m.Data, &d); err != nil {
			return err
		}
		if err := applyScanMutation(st, d.DeploymentID, d.Day, d.Packages); err != nil {
			return err
		}
	case "change":
		var d changeMutationData
		if err := json.Unmarshal(m.Data, &d); err != nil {
			return err
		}
		dep := st.Deployments[d.DeploymentID]
		if dep == nil {
			return fmt.Errorf("wal replay: missing deployment %s", d.DeploymentID)
		}
		if d.Criticality != nil {
			dep.Criticality = *d.Criticality
		}
		if len(d.Windows) > 0 {
			dep.Windows = append([]int(nil), d.Windows...)
		}
	case "plan":
		var p domain.Plan
		if err := json.Unmarshal(m.Data, &p); err != nil {
			return err
		}
		if p.Upgrades == nil {
			p.Upgrades = []domain.Upgrade{}
		}
		st.Plans[p.Day] = p
	default:
		return fmt.Errorf("unknown wal mutation op %q", m.Op)
	}
	return nil
}

func hydrateAdvisoryRanges(a *domain.Advisory) error {
	for i := range a.Ranges {
		if a.Ranges[i].IntroStr != nil {
			v, err := domain.ParseVersion(a.Ecosystem, *a.Ranges[i].IntroStr)
			if err != nil {
				return err
			}
			a.Ranges[i].Introduced = &v
		}
		if a.Ranges[i].FixedStr != nil {
			v, err := domain.ParseVersion(a.Ecosystem, *a.Ranges[i].FixedStr)
			if err != nil {
				return err
			}
			a.Ranges[i].Fixed = &v
		}
	}
	return nil
}

func applyTokenMutation(st *State, d tokenMutationData) {
	delete(st.ActiveTokens, d.OldToken)
	st.RetiredTokens[d.OldToken] = struct{}{}

	switch domain.Role(d.TargetRole) {
	case domain.RoleFeed:
		st.FeedToken = d.NewToken
		st.ActiveTokens[d.NewToken] = domain.Caller{Role: domain.RoleFeed}
	case domain.RoleScanner:
		st.ScannerToken = d.NewToken
		st.ActiveTokens[d.NewToken] = domain.Caller{Role: domain.RoleScanner}
	case domain.RoleTeam:
		t := st.Teams[d.TeamID]
		t.Token = d.NewToken
		st.ActiveTokens[d.NewToken] = domain.Caller{Role: domain.RoleTeam, TeamID: d.TeamID}
	}
}

func applyReleaseMutation(st *State, r domain.Release) {
	cp := r
	ck := domain.PkgCanonKey{Ecosystem: r.Ecosystem, Package: r.Package, Canon: r.Ver.Canon}
	pk := domain.PkgKey{Ecosystem: r.Ecosystem, Package: r.Package}
	st.Releases[ck] = &cp
	st.ReleasesByPkg[pk] = append(st.ReleasesByPkg[pk], &cp)
}

func applyYankMutation(st *State, y domain.Yank) error {
	ver, err := domain.ParseVersion(y.Ecosystem, y.Version)
	if err != nil {
		return err
	}
	ck := domain.PkgCanonKey{Ecosystem: y.Ecosystem, Package: y.Package, Canon: ver.Canon}
	rel := st.Releases[ck]
	if rel == nil {
		return fmt.Errorf("wal replay: missing release for yank %s %s %s", y.Ecosystem, y.Package, y.Version)
	}
	d := y.Day
	rel.Yanked = true
	rel.YankedDay = &d
	st.Yanks = append(st.Yanks, y)
	return nil
}

func applyFreezeMutation(st *State, f domain.Freeze) error {
	dep := st.Deployments[f.DeploymentID]
	if dep == nil {
		return fmt.Errorf("wal replay: missing deployment for freeze %s", f.DeploymentID)
	}
	dep.Freezes = append(dep.Freezes, f)
	st.Freezes = append(st.Freezes, f)
	return nil
}

func applyAdvisoryMutation(st *State, adv *domain.Advisory) {
	pk := domain.PkgKey{Ecosystem: adv.Ecosystem, Package: adv.Package}
	st.Advisories[adv.AdvisoryID] = adv
	st.AdvisoriesByPkg[pk] = append(st.AdvisoriesByPkg[pk], adv)
	fixBy := adv.PublishedDay + domain.FixByOffset(adv.Severity)

	for depID, dep := range st.Deployments {
		v, running := dep.Packages[pk]
		if !running {
			continue
		}
		if adv.Contains(v) {
			st.OpenExposures[depID][adv.AdvisoryID] = &domain.Exposure{
				DeploymentID: depID,
				AdvisoryID:   adv.AdvisoryID,
				Ecosystem:    adv.Ecosystem,
				Package:      adv.Package,
				Version:      v.String(),
				Ver:          v,
				OpenedDay:    adv.PublishedDay,
				FixBy:        fixBy,
			}
		}
	}
}

func applyScanMutation(st *State, depID string, day int64, pkgs []domain.PackageVer) error {
	dep := st.Deployments[depID]
	if dep == nil {
		return fmt.Errorf("missing deployment %s", depID)
	}

	newMap := make(map[domain.PkgKey]domain.Version, len(pkgs))
	newList := make([]domain.PackageVer, len(pkgs))
	for i, pv := range pkgs {
		v, err := domain.ParseVersion(pv.Ecosystem, pv.Version)
		if err != nil {
			return err
		}
		pk := domain.PkgKey{Ecosystem: pv.Ecosystem, Package: pv.Package}
		newMap[pk] = v
		newList[i] = pv
	}
	domain.SortPkgList(newList)
	dep.Packages = newMap
	dep.PkgList = newList
	dCopy := day
	dep.LastScanDay = &dCopy

	currOpen := st.OpenExposures[depID]

	// Close exposures that no longer hold; keep & update version for ones that still hold.
	for advID, exp := range currOpen {
		adv := st.Advisories[advID]
		pk := domain.PkgKey{Ecosystem: exp.Ecosystem, Package: exp.Package}
		v, running := newMap[pk]
		if !running || !adv.Contains(v) {
			delete(currOpen, advID)
			continue
		}
		exp.Version = v.String()
		exp.Ver = v
	}

	// Open exposures for newly matched advisories on running packages.
	for pk, v := range newMap {
		for _, adv := range st.AdvisoriesByPkg[pk] {
			if _, alreadyOpen := currOpen[adv.AdvisoryID]; alreadyOpen {
				continue
			}
			if adv.Contains(v) {
				currOpen[adv.AdvisoryID] = &domain.Exposure{
					DeploymentID: depID,
					AdvisoryID:   adv.AdvisoryID,
					Ecosystem:    pk.Ecosystem,
					Package:      pk.Package,
					Version:      v.String(),
					Ver:          v,
					OpenedDay:    day,
					FixBy:        day + domain.FixByOffset(adv.Severity),
				}
			}
		}
	}
	return nil
}

// Reset and Import / Export

func (e *Engine) Reset(rawBody []byte) *domain.APIError {
	req, apiErr := domain.ParseResetRequest(rawBody)
	if apiErr != nil {
		return apiErr
	}
	newState := stateFromReset(req)
	canon, err := json.Marshal(req)
	if err != nil {
		return &domain.APIError{Status: 500, Code: "internal_error", Message: "marshal reset failed"}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.wal.Replace(WalRecord{Type: WalReset, Reset: canon}); err != nil {
		return &domain.APIError{Status: 500, Code: "internal_error", Message: "persist reset failed"}
	}
	e.state = newState
	return nil
}

type ExportDoc struct {
	Schema        string              `json:"schema"`
	HighestDay    int64               `json:"highest_day"`
	Teams         []domain.Team       `json:"teams"`
	FeedToken     string              `json:"feed_token"`
	ScannerToken  string              `json:"scanner_token"`
	OpsToken      string              `json:"ops_token"`
	RetiredTokens []string            `json:"retired_tokens"`
	Deployments   []domain.Deployment `json:"deployments"`
	Releases      []domain.Release    `json:"releases"`
	Yanks         []domain.Yank       `json:"yanks"`
	Freezes       []domain.Freeze     `json:"freezes"`
	Advisories    []domain.Advisory   `json:"advisories"`
	Exposures     []domain.Exposure   `json:"exposures"`
	Plans         []domain.Plan       `json:"plans"`
	Idempotency   []IdemRecord        `json:"idempotency"`
}

func (e *Engine) Export() ([]byte, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := e.state

	teams := make([]domain.Team, 0, len(st.Teams))
	for _, t := range st.Teams {
		teams = append(teams, *t)
	}
	sort.Slice(teams, func(i, j int) bool { return teams[i].TeamID < teams[j].TeamID })

	retired := make([]string, 0, len(st.RetiredTokens))
	for tok := range st.RetiredTokens {
		retired = append(retired, tok)
	}
	sort.Strings(retired)

	deps := make([]domain.Deployment, 0, len(st.Deployments))
	for _, d := range st.Deployments {
		deps = append(deps, deploymentView(d))
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].DeploymentID < deps[j].DeploymentID })

	rels := make([]domain.Release, 0, len(st.Releases))
	for _, r := range st.Releases {
		rels = append(rels, *r)
	}
	sort.Slice(rels, func(i, j int) bool {
		if rels[i].Ecosystem != rels[j].Ecosystem {
			return rels[i].Ecosystem < rels[j].Ecosystem
		}
		if rels[i].Package != rels[j].Package {
			return rels[i].Package < rels[j].Package
		}
		return rels[i].Ver.Compare(rels[j].Ver) < 0
	})

	yanks := make([]domain.Yank, len(st.Yanks))
	copy(yanks, st.Yanks)
	sort.Slice(yanks, func(i, j int) bool {
		if yanks[i].Ecosystem != yanks[j].Ecosystem {
			return yanks[i].Ecosystem < yanks[j].Ecosystem
		}
		if yanks[i].Package != yanks[j].Package {
			return yanks[i].Package < yanks[j].Package
		}
		return yanks[i].Version < yanks[j].Version
	})

	freezes := make([]domain.Freeze, len(st.Freezes))
	copy(freezes, st.Freezes)
	sort.Slice(freezes, func(i, j int) bool {
		if freezes[i].DeploymentID != freezes[j].DeploymentID {
			return freezes[i].DeploymentID < freezes[j].DeploymentID
		}
		if freezes[i].Day != freezes[j].Day {
			return freezes[i].Day < freezes[j].Day
		}
		if freezes[i].From != freezes[j].From {
			return freezes[i].From < freezes[j].From
		}
		return freezes[i].Until < freezes[j].Until
	})

	advs := make([]domain.Advisory, 0, len(st.Advisories))
	for _, a := range st.Advisories {
		cp := *a
		cp.Ranges = append([]domain.Range(nil), a.Ranges...)
		if a.ExploitedDay != nil {
			v := *a.ExploitedDay
			cp.ExploitedDay = &v
		}
		advs = append(advs, cp)
	}
	sort.Slice(advs, func(i, j int) bool { return advs[i].AdvisoryID < advs[j].AdvisoryID })

	exps := make([]domain.Exposure, 0)
	for _, m := range st.OpenExposures {
		for _, ex := range m {
			exps = append(exps, *ex)
		}
	}
	sort.Slice(exps, func(i, j int) bool {
		if exps[i].DeploymentID != exps[j].DeploymentID {
			return exps[i].DeploymentID < exps[j].DeploymentID
		}
		return exps[i].AdvisoryID < exps[j].AdvisoryID
	})

	plans := make([]domain.Plan, 0, len(st.Plans))
	for _, p := range st.Plans {
		cp := p
		cp.Upgrades = make([]domain.Upgrade, len(p.Upgrades))
		copy(cp.Upgrades, p.Upgrades)
		plans = append(plans, cp)
	}
	sort.Slice(plans, func(i, j int) bool { return plans[i].Day < plans[j].Day })

	idems := make([]IdemRecord, 0, len(st.Idempotency))
	for _, r := range st.Idempotency {
		idems = append(idems, r)
	}
	sort.Slice(idems, func(i, j int) bool {
		if idems[i].Caller != idems[j].Caller {
			return idems[i].Caller < idems[j].Caller
		}
		return idems[i].Key < idems[j].Key
	})

	doc := ExportDoc{
		Schema:        ExportSchema,
		HighestDay:    st.HighestDay,
		Teams:         teams,
		FeedToken:     st.FeedToken,
		ScannerToken:  st.ScannerToken,
		OpsToken:      st.OpsToken,
		RetiredTokens: retired,
		Deployments:   deps,
		Releases:      rels,
		Yanks:         yanks,
		Freezes:       freezes,
		Advisories:    advs,
		Exposures:     exps,
		Plans:         plans,
		Idempotency:   idems,
	}
	return json.Marshal(doc)
}

func (e *Engine) Import(rawBody []byte) *domain.APIError {
	st, apiErr := parseAndBuildImportState(rawBody)
	if apiErr != nil {
		return apiErr
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.wal.Replace(WalRecord{Type: WalImport, Import: json.RawMessage(rawBody)}); err != nil {
		return &domain.APIError{Status: 500, Code: "internal_error", Message: "persist import failed"}
	}
	e.state = st
	return nil
}

func parseAndBuildImportState(rawBody []byte) (*State, *domain.APIError) {
	obj, apiErr := domain.DecodeStrictObject(rawBody)
	if apiErr != nil {
		return nil, apiErr
	}

	schema, apiErr := domain.ReqString(obj, "schema")
	if apiErr != nil {
		return nil, domain.ErrValidation("invalid export schema")
	}

	var isStage1 bool
	switch schema {
	case Stage1ExportSchema:
		isStage1 = true
		if apiErr := domain.CheckAllowedKeys(obj,
			"schema", "highest_day", "teams", "feed_token", "scanner_token", "ops_token",
			"retired_tokens", "deployments", "releases", "advisories", "exposures", "plans", "idempotency",
		); apiErr != nil {
			return nil, apiErr
		}
	case ExportSchema:
		isStage1 = false
		if apiErr := domain.CheckAllowedKeys(obj,
			"schema", "highest_day", "teams", "feed_token", "scanner_token", "ops_token",
			"retired_tokens", "deployments", "releases", "yanks", "freezes",
			"advisories", "exposures", "plans", "idempotency",
		); apiErr != nil {
			return nil, apiErr
		}
	default:
		return nil, domain.ErrValidation("invalid export schema")
	}

	highestDay, apiErr := domain.ReqInt64(obj, "highest_day")
	if apiErr != nil || highestDay < 0 {
		return nil, domain.ErrValidation("invalid highest_day")
	}

	feedTok, apiErr := domain.ReqString(obj, "feed_token")
	if apiErr != nil || feedTok == "" {
		return nil, domain.ErrValidation("invalid feed_token")
	}
	scannerTok, apiErr := domain.ReqString(obj, "scanner_token")
	if apiErr != nil || scannerTok == "" {
		return nil, domain.ErrValidation("invalid scanner_token")
	}
	opsTok, apiErr := domain.ReqString(obj, "ops_token")
	if apiErr != nil || opsTok == "" {
		return nil, domain.ErrValidation("invalid ops_token")
	}

	st := newEmptyState()
	st.HighestDay = highestDay
	st.FeedToken = feedTok
	st.ScannerToken = scannerTok
	st.OpsToken = opsTok

	st.ActiveTokens[feedTok] = domain.Caller{Role: domain.RoleFeed}
	st.ActiveTokens[scannerTok] = domain.Caller{Role: domain.RoleScanner}
	st.ActiveTokens[opsTok] = domain.Caller{Role: domain.RoleOps}
	if len(st.ActiveTokens) != 3 {
		return nil, domain.ErrValidation("duplicate system tokens in export")
	}

	// Teams
	rawTeams, apiErr := domain.ReqArray(obj, "teams")
	if apiErr != nil {
		return nil, apiErr
	}
	for _, item := range rawTeams {
		tm, apiErr := domain.ReqObject(item, "team")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := domain.CheckAllowedKeys(tm, "team_id", "token"); apiErr != nil {
			return nil, apiErr
		}
		tid, apiErr := domain.ReqString(tm, "team_id")
		if apiErr != nil || !domain.IDRe.MatchString(tid) {
			return nil, domain.ErrValidation("invalid team_id in export")
		}
		if _, dup := st.Teams[tid]; dup {
			return nil, domain.ErrValidation("duplicate team_id in export")
		}
		tok, apiErr := domain.ReqString(tm, "token")
		if apiErr != nil || tok == "" {
			return nil, domain.ErrValidation("invalid team token in export")
		}
		if _, dup := st.ActiveTokens[tok]; dup {
			return nil, domain.ErrValidation("duplicate active token in export")
		}
		st.Teams[tid] = &domain.Team{TeamID: tid, Token: tok}
		st.ActiveTokens[tok] = domain.Caller{Role: domain.RoleTeam, TeamID: tid}
	}

	// Retired tokens
	rawRetired, apiErr := domain.ReqArray(obj, "retired_tokens")
	if apiErr != nil {
		return nil, apiErr
	}
	for _, item := range rawRetired {
		tok, ok := item.(string)
		if !ok || tok == "" {
			return nil, domain.ErrValidation("invalid retired token in export")
		}
		if _, active := st.ActiveTokens[tok]; active {
			return nil, domain.ErrValidation("retired token also active in export")
		}
		if _, dup := st.RetiredTokens[tok]; dup {
			return nil, domain.ErrValidation("duplicate retired token in export")
		}
		st.RetiredTokens[tok] = struct{}{}
	}

	// Releases
	rawReleases, apiErr := domain.ReqArray(obj, "releases")
	if apiErr != nil {
		return nil, apiErr
	}
	for _, item := range rawReleases {
		rm, apiErr := domain.ReqObject(item, "release")
		if apiErr != nil {
			return nil, apiErr
		}
		var eco domain.Ecosystem
		if isStage1 {
			if apiErr := domain.CheckAllowedKeys(rm, "package", "version", "day"); apiErr != nil {
				return nil, apiErr
			}
			eco = domain.EcoPlain
		} else {
			if apiErr := domain.CheckAllowedKeys(rm, "ecosystem", "package", "version", "day"); apiErr != nil {
				return nil, apiErr
			}
			ecoStr, apiErr := domain.ReqString(rm, "ecosystem")
			if apiErr != nil {
				return nil, apiErr
			}
			var err error
			eco, err = domain.ParseEcosystem(ecoStr)
			if err != nil {
				return nil, domain.ErrValidation(err.Error())
			}
		}
		pkg, apiErr := domain.ReqString(rm, "package")
		if apiErr != nil || !domain.PkgNameRe.MatchString(pkg) {
			return nil, domain.ErrValidation("invalid release package")
		}
		verStr, apiErr := domain.ReqString(rm, "version")
		if apiErr != nil {
			return nil, apiErr
		}
		ver, err := domain.ParseVersion(eco, verStr)
		if err != nil {
			return nil, domain.ErrValidation("invalid release version")
		}
		day, apiErr := domain.ReqInt64(rm, "day")
		if apiErr != nil || day < 0 || day > highestDay {
			return nil, domain.ErrValidation("invalid release day")
		}
		ck := domain.PkgCanonKey{Ecosystem: eco, Package: pkg, Canon: ver.Canon}
		if _, dup := st.Releases[ck]; dup {
			return nil, domain.ErrValidation("duplicate release in export")
		}
		applyReleaseMutation(st, domain.Release{Ecosystem: eco, Package: pkg, Version: verStr, Ver: ver, Day: day})
	}

	// Yanks (Stage 2 only)
	if !isStage1 {
		rawYanks, apiErr := domain.ReqArray(obj, "yanks")
		if apiErr != nil {
			return nil, apiErr
		}
		for _, item := range rawYanks {
			ym, apiErr := domain.ReqObject(item, "yank")
			if apiErr != nil {
				return nil, apiErr
			}
			if apiErr := domain.CheckAllowedKeys(ym, "ecosystem", "package", "version", "day"); apiErr != nil {
				return nil, apiErr
			}
			ecoStr, apiErr := domain.ReqString(ym, "ecosystem")
			if apiErr != nil {
				return nil, apiErr
			}
			eco, err := domain.ParseEcosystem(ecoStr)
			if err != nil {
				return nil, domain.ErrValidation(err.Error())
			}
			pkg, apiErr := domain.ReqString(ym, "package")
			if apiErr != nil || !domain.PkgNameRe.MatchString(pkg) {
				return nil, domain.ErrValidation("invalid yank package")
			}
			verStr, apiErr := domain.ReqString(ym, "version")
			if apiErr != nil {
				return nil, apiErr
			}
			ver, err := domain.ParseVersion(eco, verStr)
			if err != nil {
				return nil, domain.ErrValidation("invalid yank version")
			}
			day, apiErr := domain.ReqInt64(ym, "day")
			if apiErr != nil || day < 0 || day > highestDay {
				return nil, domain.ErrValidation("invalid yank day")
			}
			ck := domain.PkgCanonKey{Ecosystem: eco, Package: pkg, Canon: ver.Canon}
			rel := st.Releases[ck]
			if rel == nil || rel.Version != verStr || day < rel.Day {
				return nil, domain.ErrValidation("yank does not match release")
			}
			if rel.Yanked {
				return nil, domain.ErrValidation("duplicate yank in export")
			}
			if err := applyYankMutation(st, domain.Yank{Ecosystem: eco, Package: pkg, Version: verStr, Day: day}); err != nil {
				return nil, domain.ErrValidation(err.Error())
			}
		}
	}

	// Deployments
	rawDeps, apiErr := domain.ReqArray(obj, "deployments")
	if apiErr != nil {
		return nil, apiErr
	}
	for _, item := range rawDeps {
		dm, apiErr := domain.ReqObject(item, "deployment")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := domain.CheckAllowedKeys(dm, "deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"); apiErr != nil {
			return nil, apiErr
		}
		did, apiErr := domain.ReqString(dm, "deployment_id")
		if apiErr != nil || !domain.IDRe.MatchString(did) {
			return nil, domain.ErrValidation("invalid deployment_id in export")
		}
		if _, dup := st.Deployments[did]; dup {
			return nil, domain.ErrValidation("duplicate deployment_id in export")
		}
		tid, apiErr := domain.ReqString(dm, "team_id")
		if apiErr != nil {
			return nil, apiErr
		}
		if _, ok := st.Teams[tid]; !ok {
			return nil, domain.ErrValidation("deployment references unknown team")
		}
		crit, apiErr := domain.ReqInt64(dm, "criticality")
		if apiErr != nil || crit < 1 || crit > 5 {
			return nil, domain.ErrValidation("invalid criticality in export")
		}
		wins, apiErr := domain.ValidateWindows(dm["windows"], "windows")
		if apiErr != nil {
			return nil, apiErr
		}
		var lastScan *int64
		lsRaw, hasLS := dm["last_scan_day"]
		if !hasLS {
			return nil, domain.ErrValidation("missing last_scan_day in export")
		}
		if lsRaw != nil {
			ls, apiErr := domain.AsInt64(lsRaw, "last_scan_day")
			if apiErr != nil || ls < 0 || ls > highestDay {
				return nil, domain.ErrValidation("invalid last_scan_day in export")
			}
			lastScan = &ls
		}

		rawPkgs, apiErr := domain.ReqArray(dm, "packages")
		if apiErr != nil {
			return nil, apiErr
		}
		if lastScan == nil && len(rawPkgs) > 0 {
			return nil, domain.ErrValidation("unscanned deployment cannot have packages")
		}
		pkgMap := make(map[domain.PkgKey]domain.Version, len(rawPkgs))
		pkgList := make([]domain.PackageVer, len(rawPkgs))
		for i, pItem := range rawPkgs {
			pm, apiErr := domain.ReqObject(pItem, "package")
			if apiErr != nil {
				return nil, apiErr
			}
			var eco domain.Ecosystem
			if isStage1 {
				if apiErr := domain.CheckAllowedKeys(pm, "package", "version"); apiErr != nil {
					return nil, apiErr
				}
				eco = domain.EcoPlain
			} else {
				if apiErr := domain.CheckAllowedKeys(pm, "ecosystem", "package", "version"); apiErr != nil {
					return nil, apiErr
				}
				ecoStr, apiErr := domain.ReqString(pm, "ecosystem")
				if apiErr != nil {
					return nil, apiErr
				}
				var err error
				eco, err = domain.ParseEcosystem(ecoStr)
				if err != nil {
					return nil, domain.ErrValidation(err.Error())
				}
			}
			pkg, apiErr := domain.ReqString(pm, "package")
			if apiErr != nil || !domain.PkgNameRe.MatchString(pkg) {
				return nil, domain.ErrValidation("invalid deployment package")
			}
			pk := domain.PkgKey{Ecosystem: eco, Package: pkg}
			if _, dup := pkgMap[pk]; dup {
				return nil, domain.ErrValidation("duplicate deployment package")
			}
			verStr, apiErr := domain.ReqString(pm, "version")
			if apiErr != nil {
				return nil, apiErr
			}
			ver, err := domain.ParseVersion(eco, verStr)
			if err != nil {
				return nil, domain.ErrValidation("invalid deployment package version")
			}
			if _, ok := st.Releases[domain.PkgCanonKey{Ecosystem: eco, Package: pkg, Canon: ver.Canon}]; !ok {
				return nil, domain.ErrValidation("deployment runs unreleased package version")
			}
			pkgMap[pk] = ver
			pkgList[i] = domain.PackageVer{Ecosystem: eco, Package: pkg, Version: verStr}
		}
		domain.SortPkgList(pkgList)
		st.Deployments[did] = &domain.Deployment{
			DeploymentID: did,
			TeamID:       tid,
			Criticality:  crit,
			Windows:      wins,
			Packages:     pkgMap,
			PkgList:      pkgList,
			LastScanDay:  lastScan,
			Freezes:      []domain.Freeze{},
		}
		st.OpenExposures[did] = make(map[string]*domain.Exposure)
	}

	// Freezes (Stage 2 only)
	if !isStage1 {
		rawFreezes, apiErr := domain.ReqArray(obj, "freezes")
		if apiErr != nil {
			return nil, apiErr
		}
		for _, item := range rawFreezes {
			fm, apiErr := domain.ReqObject(item, "freeze")
			if apiErr != nil {
				return nil, apiErr
			}
			if apiErr := domain.CheckAllowedKeys(fm, "deployment_id", "from", "until", "day"); apiErr != nil {
				return nil, apiErr
			}
			did, apiErr := domain.ReqString(fm, "deployment_id")
			if apiErr != nil || st.Deployments[did] == nil {
				return nil, domain.ErrValidation("freeze references unknown deployment")
			}
			day, apiErr := domain.ReqInt64(fm, "day")
			if apiErr != nil || day < 0 || day > highestDay {
				return nil, domain.ErrValidation("invalid freeze day")
			}
			from, apiErr := domain.ReqInt64(fm, "from")
			if apiErr != nil || from < day {
				return nil, domain.ErrValidation("invalid freeze from")
			}
			until, apiErr := domain.ReqInt64(fm, "until")
			if apiErr != nil || until < from {
				return nil, domain.ErrValidation("invalid freeze until")
			}
			if err := applyFreezeMutation(st, domain.Freeze{DeploymentID: did, From: from, Until: until, Day: day}); err != nil {
				return nil, domain.ErrValidation(err.Error())
			}
		}
	}

	// Advisories
	rawAdvs, apiErr := domain.ReqArray(obj, "advisories")
	if apiErr != nil {
		return nil, apiErr
	}
	for _, item := range rawAdvs {
		am, apiErr := domain.ReqObject(item, "advisory")
		if apiErr != nil {
			return nil, apiErr
		}
		var eco domain.Ecosystem
		if isStage1 {
			if apiErr := domain.CheckAllowedKeys(am, "advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"); apiErr != nil {
				return nil, apiErr
			}
			eco = domain.EcoPlain
		} else {
			if apiErr := domain.CheckAllowedKeys(am, "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"); apiErr != nil {
				return nil, apiErr
			}
			ecoStr, apiErr := domain.ReqString(am, "ecosystem")
			if apiErr != nil {
				return nil, apiErr
			}
			var err error
			eco, err = domain.ParseEcosystem(ecoStr)
			if err != nil {
				return nil, domain.ErrValidation(err.Error())
			}
		}
		aid, apiErr := domain.ReqString(am, "advisory_id")
		if apiErr != nil || !domain.IDRe.MatchString(aid) {
			return nil, domain.ErrValidation("invalid advisory_id in export")
		}
		if _, dup := st.Advisories[aid]; dup {
			return nil, domain.ErrValidation("duplicate advisory_id in export")
		}
		pkg, apiErr := domain.ReqString(am, "package")
		if apiErr != nil || !domain.PkgNameRe.MatchString(pkg) {
			return nil, domain.ErrValidation("invalid advisory package in export")
		}
		rawRanges, apiErr := domain.ReqArray(am, "ranges")
		if apiErr != nil || len(rawRanges) < 1 || len(rawRanges) > 10 {
			return nil, domain.ErrValidation("invalid advisory ranges in export")
		}
		ranges := make([]domain.Range, len(rawRanges))
		for i, rItem := range rawRanges {
			rm, apiErr := domain.ReqObject(rItem, "range")
			if apiErr != nil {
				return nil, apiErr
			}
			if apiErr := domain.CheckAllowedKeys(rm, "introduced", "fixed"); apiErr != nil {
				return nil, apiErr
			}
			r, apiErr := domain.ParseRangeObject(rm, eco)
			if apiErr != nil {
				return nil, apiErr
			}
			ranges[i] = r
		}
		sev, apiErr := domain.ReqInt64(am, "severity")
		if apiErr != nil || sev < 0 || sev > 100 {
			return nil, domain.ErrValidation("invalid advisory severity in export")
		}
		lik, apiErr := domain.ReqInt64(am, "likelihood")
		if apiErr != nil || lik < 0 || lik > 1000 {
			return nil, domain.ErrValidation("invalid advisory likelihood in export")
		}
		pubDay, apiErr := domain.ReqInt64(am, "published_day")
		if apiErr != nil || pubDay < 0 || pubDay > highestDay {
			return nil, domain.ErrValidation("invalid published_day in export")
		}
		var expDay *int64
		edRaw, hasED := am["exploited_day"]
		if !hasED {
			return nil, domain.ErrValidation("missing exploited_day in export")
		}
		if edRaw != nil {
			ed, apiErr := domain.AsInt64(edRaw, "exploited_day")
			if apiErr != nil || ed < pubDay || ed > highestDay {
				return nil, domain.ErrValidation("invalid exploited_day in export")
			}
			expDay = &ed
		}
		adv := &domain.Advisory{
			AdvisoryID:   aid,
			Ecosystem:    eco,
			Package:      pkg,
			Ranges:       ranges,
			Severity:     sev,
			Likelihood:   lik,
			PublishedDay: pubDay,
			ExploitedDay: expDay,
		}
		pk := domain.PkgKey{Ecosystem: eco, Package: pkg}
		st.Advisories[aid] = adv
		st.AdvisoriesByPkg[pk] = append(st.AdvisoriesByPkg[pk], adv)
	}

	// Exposures + Rule 2 exact consistency verification
	rawExps, apiErr := domain.ReqArray(obj, "exposures")
	if apiErr != nil {
		return nil, apiErr
	}
	expectedExposures := 0
	for _, dep := range st.Deployments {
		for pk, ver := range dep.Packages {
			for _, adv := range st.AdvisoriesByPkg[pk] {
				if adv.Contains(ver) {
					expectedExposures++
				}
			}
		}
	}
	if len(rawExps) != expectedExposures {
		return nil, domain.ErrValidation("exposures count inconsistent with fleet and advisories")
	}
	for _, item := range rawExps {
		em, apiErr := domain.ReqObject(item, "exposure")
		if apiErr != nil {
			return nil, apiErr
		}
		var eco domain.Ecosystem
		if isStage1 {
			if apiErr := domain.CheckAllowedKeys(em, "deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"); apiErr != nil {
				return nil, apiErr
			}
			eco = domain.EcoPlain
		} else {
			if apiErr := domain.CheckAllowedKeys(em, "deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by"); apiErr != nil {
				return nil, apiErr
			}
			ecoStr, apiErr := domain.ReqString(em, "ecosystem")
			if apiErr != nil {
				return nil, apiErr
			}
			var err error
			eco, err = domain.ParseEcosystem(ecoStr)
			if err != nil {
				return nil, domain.ErrValidation(err.Error())
			}
		}
		did, apiErr := domain.ReqString(em, "deployment_id")
		if apiErr != nil {
			return nil, apiErr
		}
		aid, apiErr := domain.ReqString(em, "advisory_id")
		if apiErr != nil {
			return nil, apiErr
		}
		dep := st.Deployments[did]
		adv := st.Advisories[aid]
		if dep == nil || adv == nil {
			return nil, domain.ErrValidation("exposure references unknown deployment or advisory")
		}
		if _, dup := st.OpenExposures[did][aid]; dup {
			return nil, domain.ErrValidation("duplicate exposure in export")
		}
		pkg, apiErr := domain.ReqString(em, "package")
		if apiErr != nil || pkg != adv.Package || eco != adv.Ecosystem {
			return nil, domain.ErrValidation("exposure package mismatch")
		}
		verStr, apiErr := domain.ReqString(em, "version")
		if apiErr != nil {
			return nil, apiErr
		}
		pk := domain.PkgKey{Ecosystem: eco, Package: pkg}
		runVer, running := dep.Packages[pk]
		if !running || runVer.String() != verStr || !adv.Contains(runVer) {
			return nil, domain.ErrValidation("exposure inconsistent with running package or advisory ranges")
		}
		openedDay, apiErr := domain.ReqInt64(em, "opened_day")
		if apiErr != nil || openedDay < 0 || openedDay > highestDay {
			return nil, domain.ErrValidation("invalid exposure opened_day")
		}
		fixBy, apiErr := domain.ReqInt64(em, "fix_by")
		if apiErr != nil || fixBy != openedDay+domain.FixByOffset(adv.Severity) {
			return nil, domain.ErrValidation("invalid exposure fix_by")
		}
		st.OpenExposures[did][aid] = &domain.Exposure{
			DeploymentID: did,
			AdvisoryID:   aid,
			Ecosystem:    eco,
			Package:      pkg,
			Version:      verStr,
			Ver:          runVer,
			OpenedDay:    openedDay,
			FixBy:        fixBy,
		}
	}

	// Plans
	rawPlans, apiErr := domain.ReqArray(obj, "plans")
	if apiErr != nil {
		return nil, apiErr
	}
	for _, item := range rawPlans {
		pm, apiErr := domain.ReqObject(item, "plan")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := domain.CheckAllowedKeys(pm, "day", "slots", "upgrades"); apiErr != nil {
			return nil, apiErr
		}
		day, apiErr := domain.ReqInt64(pm, "day")
		if apiErr != nil || day < 0 || day > highestDay {
			return nil, domain.ErrValidation("invalid plan day in export")
		}
		if _, dup := st.Plans[day]; dup {
			return nil, domain.ErrValidation("duplicate plan day in export")
		}
		slots, apiErr := domain.ReqInt64(pm, "slots")
		if apiErr != nil || slots < 0 || slots > 1000 {
			return nil, domain.ErrValidation("invalid plan slots in export")
		}
		rawUpgs, apiErr := domain.ReqArray(pm, "upgrades")
		if apiErr != nil {
			return nil, domain.ErrValidation("invalid plan upgrades in export")
		}
		upgs := make([]domain.Upgrade, len(rawUpgs))
		seenDepPkg := make(map[domain.DepPkgKey]struct{}, len(rawUpgs))
		sharedSlots := make(map[domain.PkgCanonKey]struct{})
		usedSlots := int64(0)
		for i, uItem := range rawUpgs {
			um, apiErr := domain.ReqObject(uItem, "upgrade")
			if apiErr != nil {
				return nil, apiErr
			}
			var eco domain.Ecosystem
			if isStage1 {
				if apiErr := domain.CheckAllowedKeys(um, "deployment_id", "package", "version"); apiErr != nil {
					return nil, apiErr
				}
				eco = domain.EcoPlain
			} else {
				if apiErr := domain.CheckAllowedKeys(um, "deployment_id", "ecosystem", "package", "version"); apiErr != nil {
					return nil, apiErr
				}
				ecoStr, apiErr := domain.ReqString(um, "ecosystem")
				if apiErr != nil {
					return nil, apiErr
				}
				var err error
				eco, err = domain.ParseEcosystem(ecoStr)
				if err != nil {
					return nil, domain.ErrValidation(err.Error())
				}
			}
			did, apiErr := domain.ReqString(um, "deployment_id")
			if apiErr != nil || st.Deployments[did] == nil {
				return nil, domain.ErrValidation("plan upgrade references unknown deployment")
			}
			pkg, apiErr := domain.ReqString(um, "package")
			if apiErr != nil || !domain.PkgNameRe.MatchString(pkg) {
				return nil, domain.ErrValidation("invalid plan upgrade package")
			}
			verStr, apiErr := domain.ReqString(um, "version")
			if apiErr != nil {
				return nil, apiErr
			}
			ver, err := domain.ParseVersion(eco, verStr)
			if err != nil {
				return nil, domain.ErrValidation("invalid plan upgrade version")
			}
			ck := domain.PkgCanonKey{Ecosystem: eco, Package: pkg, Canon: ver.Canon}
			if _, ok := st.Releases[ck]; !ok {
				return nil, domain.ErrValidation("plan upgrade references unreleased version")
			}
			dpk := domain.DepPkgKey{DeploymentID: did, Package: domain.PkgKey{Ecosystem: eco, Package: pkg}}
			if _, dup := seenDepPkg[dpk]; dup {
				return nil, domain.ErrValidation("duplicate deployment package in plan")
			}
			seenDepPkg[dpk] = struct{}{}
			if eco == domain.EcoPlain {
				usedSlots++
			} else {
				if _, seen := sharedSlots[ck]; !seen {
					sharedSlots[ck] = struct{}{}
					usedSlots++
				}
			}
			upgs[i] = domain.Upgrade{DeploymentID: did, Ecosystem: eco, Package: pkg, Version: verStr}
		}
		if usedSlots > slots {
			return nil, domain.ErrValidation("plan exceeds slots in export")
		}
		st.Plans[day] = domain.Plan{Day: day, Slots: slots, Upgrades: upgs}
	}

	// Idempotency
	rawIdems, apiErr := domain.ReqArray(obj, "idempotency")
	if apiErr != nil {
		return nil, apiErr
	}
	for _, item := range rawIdems {
		im, apiErr := domain.ReqObject(item, "idempotency")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := domain.CheckAllowedKeys(im, "caller", "key", "method_path", "req_json", "status", "resp_json"); apiErr != nil {
			return nil, apiErr
		}
		caller, apiErr := domain.ReqString(im, "caller")
		if apiErr != nil || caller == "" {
			return nil, domain.ErrValidation("invalid idempotency caller")
		}
		key, apiErr := domain.ReqString(im, "key")
		if apiErr != nil || key == "" {
			return nil, domain.ErrValidation("invalid idempotency key")
		}
		mp, apiErr := domain.ReqString(im, "method_path")
		if apiErr != nil || mp == "" {
			return nil, domain.ErrValidation("invalid idempotency method_path")
		}
		reqJSON, apiErr := domain.ReqString(im, "req_json")
		if apiErr != nil {
			return nil, domain.ErrValidation("invalid idempotency req_json")
		}
		status, apiErr := domain.ReqInt64(im, "status")
		if apiErr != nil || status < 200 || status > 599 {
			return nil, domain.ErrValidation("invalid idempotency status")
		}
		respVal, ok := im["resp_json"]
		if !ok || respVal == nil {
			return nil, domain.ErrValidation("missing idempotency resp_json")
		}
		respBytes, err := json.Marshal(respVal)
		if err != nil {
			return nil, domain.ErrValidation("invalid idempotency resp_json")
		}
		ik := idemKey{Caller: caller, Key: key}
		if _, dup := st.Idempotency[ik]; dup {
			return nil, domain.ErrValidation("duplicate idempotency entry")
		}
		st.Idempotency[ik] = IdemRecord{
			Caller:     caller,
			Key:        key,
			MethodPath: mp,
			ReqJSON:    reqJSON,
			Status:     int(status),
			RespJSON:   respBytes,
		}
	}

	return st, nil
}
