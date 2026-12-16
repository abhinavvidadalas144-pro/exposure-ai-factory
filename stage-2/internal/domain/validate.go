package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	PkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	IDRe      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

const maxJSONDepth = 32

func ErrValidation(msg string) *APIError {
	return &APIError{Status: 422, Code: "validation_failed", Message: msg}
}

func ErrUnauthenticated(msg string) *APIError {
	return &APIError{Status: 401, Code: "unauthenticated", Message: msg}
}

func ErrForbidden(msg string) *APIError {
	return &APIError{Status: 403, Code: "forbidden", Message: msg}
}

func ErrNotFound(msg string) *APIError {
	return &APIError{Status: 404, Code: "not_found", Message: msg}
}

func ErrConflict(code, msg string) *APIError {
	return &APIError{Status: 409, Code: code, Message: msg}
}

// DecodeStrictObject parses a single JSON object from body, rejecting malformed JSON,
// trailing tokens, non-object roots, and deeply nested structures.
func DecodeStrictObject(body []byte) (map[string]any, *APIError) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, ErrValidation("empty request body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	val, err := decodeValue(dec, 0)
	if err != nil {
		return nil, ErrValidation("malformed JSON: " + err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrValidation("trailing data after JSON object")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, ErrValidation("request body must be a JSON object")
	}
	return obj, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("maximum JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := make(map[string]any)
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, errors.New("expected string object key")
				}
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = val
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if endTok != json.Delim('}') {
				return nil, errors.New("expected '}'")
			}
			return m, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if endTok != json.Delim(']') {
				return nil, errors.New("expected ']'")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %v", t)
		}
	default:
		return t, nil
	}
}

func CheckAllowedKeys(obj map[string]any, allowed ...string) *APIError {
	set := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		set[k] = struct{}{}
	}
	for k := range obj {
		if _, ok := set[k]; !ok {
			return ErrValidation(fmt.Sprintf("unknown field %q", k))
		}
	}
	return nil
}

func ReqString(obj map[string]any, key string) (string, *APIError) {
	v, ok := obj[key]
	if !ok {
		return "", ErrValidation(fmt.Sprintf("missing field %q", key))
	}
	s, ok := v.(string)
	if !ok {
		return "", ErrValidation(fmt.Sprintf("field %q must be a string", key))
	}
	return s, nil
}

// OptEcosystem parses optional "ecosystem" (defaults to plain when absent).
// Returns (rawProvidedValue, normalizedEcosystem, err).
func OptEcosystem(obj map[string]any) (string, Ecosystem, *APIError) {
	v, ok := obj["ecosystem"]
	if !ok {
		return "", EcoPlain, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", "", ErrValidation("field \"ecosystem\" must be a string")
	}
	eco, err := ParseEcosystem(s)
	if err != nil {
		return "", "", ErrValidation(err.Error())
	}
	return s, eco, nil
}

func ReqInt64(obj map[string]any, key string) (int64, *APIError) {
	v, ok := obj[key]
	if !ok {
		return 0, ErrValidation(fmt.Sprintf("missing field %q", key))
	}
	return AsInt64(v, key)
}

func AsInt64(v any, name string) (int64, *APIError) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, ErrValidation(fmt.Sprintf("%s must be an integer", name))
	}
	s := num.String()
	if s == "" {
		return 0, ErrValidation(fmt.Sprintf("%s must be an integer", name))
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, ErrValidation(fmt.Sprintf("%s must be a valid integer", name))
	}
	return n, nil
}

func ReqArray(obj map[string]any, key string) ([]any, *APIError) {
	v, ok := obj[key]
	if !ok {
		return nil, ErrValidation(fmt.Sprintf("missing field %q", key))
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, ErrValidation(fmt.Sprintf("field %q must be an array", key))
	}
	return arr, nil
}

func ReqObject(v any, name string) (map[string]any, *APIError) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, ErrValidation(fmt.Sprintf("%s must be an object", name))
	}
	return m, nil
}

func ValidateWindows(v any, name string) ([]int, *APIError) {
	arr, ok := v.([]any)
	if !ok {
		return nil, ErrValidation(fmt.Sprintf("%s must be an array", name))
	}
	if len(arr) == 0 || len(arr) > 7 {
		return nil, ErrValidation(fmt.Sprintf("%s must be a non-empty list of distinct integers 0..6", name))
	}
	seen := make(map[int]struct{}, len(arr))
	out := make([]int, len(arr))
	for i, elem := range arr {
		n, apiErr := AsInt64(elem, name)
		if apiErr != nil {
			return nil, apiErr
		}
		if n < 0 || n > 6 {
			return nil, ErrValidation(fmt.Sprintf("%s values must be between 0 and 6", name))
		}
		wn := int(n)
		if _, dup := seen[wn]; dup {
			return nil, ErrValidation(fmt.Sprintf("%s contains duplicate weekday %d", name, wn))
		}
		seen[wn] = struct{}{}
		out[i] = wn
	}
	return out, nil
}

// Request models after strict validation

type ResetTeam struct {
	TeamID string `json:"team_id"`
	Token  string `json:"token"`
}

type ResetDeployment struct {
	DeploymentID string `json:"deployment_id"`
	TeamID       string `json:"team_id"`
	Criticality  int64  `json:"criticality"`
	Windows      []int  `json:"windows"`
}

type ResetRequest struct {
	Teams        []ResetTeam       `json:"teams"`
	Deployments  []ResetDeployment `json:"deployments"`
	FeedToken    string            `json:"feed_token"`
	ScannerToken string            `json:"scanner_token"`
	OpsToken     string            `json:"ops_token"`
}

func ParseResetRequest(body []byte) (*ResetRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "teams", "deployments", "feed_token", "scanner_token", "ops_token"); apiErr != nil {
		return nil, apiErr
	}

	feedTok, apiErr := ReqString(obj, "feed_token")
	if apiErr != nil || feedTok == "" {
		if apiErr != nil {
			return nil, apiErr
		}
		return nil, ErrValidation("feed_token must be non-empty")
	}
	scannerTok, apiErr := ReqString(obj, "scanner_token")
	if apiErr != nil || scannerTok == "" {
		if apiErr != nil {
			return nil, apiErr
		}
		return nil, ErrValidation("scanner_token must be non-empty")
	}
	opsTok, apiErr := ReqString(obj, "ops_token")
	if apiErr != nil || opsTok == "" {
		if apiErr != nil {
			return nil, apiErr
		}
		return nil, ErrValidation("ops_token must be non-empty")
	}

	usedTokens := map[string]struct{}{
		feedTok:    {},
		scannerTok: {},
		opsTok:     {},
	}
	if len(usedTokens) != 3 {
		return nil, ErrValidation("tokens must be unique")
	}

	rawTeams, apiErr := ReqArray(obj, "teams")
	if apiErr != nil {
		return nil, apiErr
	}
	teams := make([]ResetTeam, len(rawTeams))
	teamSet := make(map[string]struct{}, len(rawTeams))
	for i, item := range rawTeams {
		tm, apiErr := ReqObject(item, "teams element")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := CheckAllowedKeys(tm, "team_id", "token"); apiErr != nil {
			return nil, apiErr
		}
		tid, apiErr := ReqString(tm, "team_id")
		if apiErr != nil {
			return nil, apiErr
		}
		if !IDRe.MatchString(tid) {
			return nil, ErrValidation("invalid team_id")
		}
		if _, dup := teamSet[tid]; dup {
			return nil, ErrValidation("duplicate team_id")
		}
		teamSet[tid] = struct{}{}

		tok, apiErr := ReqString(tm, "token")
		if apiErr != nil {
			return nil, apiErr
		}
		if tok == "" {
			return nil, ErrValidation("team token must be non-empty")
		}
		if _, dup := usedTokens[tok]; dup {
			return nil, ErrValidation("tokens must be unique")
		}
		usedTokens[tok] = struct{}{}
		teams[i] = ResetTeam{TeamID: tid, Token: tok}
	}

	rawDeps, apiErr := ReqArray(obj, "deployments")
	if apiErr != nil {
		return nil, apiErr
	}
	deps := make([]ResetDeployment, len(rawDeps))
	depSet := make(map[string]struct{}, len(rawDeps))
	for i, item := range rawDeps {
		dm, apiErr := ReqObject(item, "deployments element")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := CheckAllowedKeys(dm, "deployment_id", "team_id", "criticality", "windows"); apiErr != nil {
			return nil, apiErr
		}
		did, apiErr := ReqString(dm, "deployment_id")
		if apiErr != nil {
			return nil, apiErr
		}
		if !IDRe.MatchString(did) {
			return nil, ErrValidation("invalid deployment_id")
		}
		if _, dup := depSet[did]; dup {
			return nil, ErrValidation("duplicate deployment_id")
		}
		depSet[did] = struct{}{}

		tid, apiErr := ReqString(dm, "team_id")
		if apiErr != nil {
			return nil, apiErr
		}
		if _, ok := teamSet[tid]; !ok {
			return nil, ErrValidation("deployment team_id must exist in teams")
		}
		crit, apiErr := ReqInt64(dm, "criticality")
		if apiErr != nil {
			return nil, apiErr
		}
		if crit < 1 || crit > 5 {
			return nil, ErrValidation("criticality must be between 1 and 5")
		}
		rawWin, ok := dm["windows"]
		if !ok {
			return nil, ErrValidation("missing field \"windows\"")
		}
		wins, apiErr := ValidateWindows(rawWin, "windows")
		if apiErr != nil {
			return nil, apiErr
		}
		deps[i] = ResetDeployment{
			DeploymentID: did,
			TeamID:       tid,
			Criticality:  crit,
			Windows:      wins,
		}
	}

	return &ResetRequest{
		Teams:        teams,
		Deployments:  deps,
		FeedToken:    feedTok,
		ScannerToken: scannerTok,
		OpsToken:     opsTok,
	}, nil
}

type TokenRequest struct {
	TeamID string `json:"team_id,omitempty"`
	Role   string `json:"role,omitempty"`
	Token  string `json:"token"`
	Day    int64  `json:"day"`
}

func ParseTokenRequest(body []byte) (*TokenRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "team_id", "role", "token", "day"); apiErr != nil {
		return nil, apiErr
	}
	tok, apiErr := ReqString(obj, "token")
	if apiErr != nil {
		return nil, apiErr
	}
	if tok == "" {
		return nil, ErrValidation("token must be non-empty")
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}

	_, hasTeam := obj["team_id"]
	_, hasRole := obj["role"]
	if hasTeam == hasRole {
		return nil, ErrValidation("body must name exactly one of role or team_id")
	}

	req := &TokenRequest{Token: tok, Day: day}
	if hasTeam {
		tid, apiErr := ReqString(obj, "team_id")
		if apiErr != nil {
			return nil, apiErr
		}
		if !IDRe.MatchString(tid) {
			return nil, ErrValidation("invalid team_id")
		}
		req.TeamID = tid
	} else {
		role, apiErr := ReqString(obj, "role")
		if apiErr != nil {
			return nil, apiErr
		}
		if role != string(RoleFeed) && role != string(RoleScanner) {
			return nil, ErrValidation("role must be 'feed' or 'scanner'")
		}
		req.Role = role
	}
	return req, nil
}

type ReleaseRequest struct {
	RawEco  string    `json:"ecosystem,omitempty"`
	Eco     Ecosystem `json:"-"`
	Package string    `json:"package"`
	Version string    `json:"version"`
	Ver     Version   `json:"-"`
	Day     int64     `json:"day"`
}

func ParseReleaseRequest(body []byte) (*ReleaseRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "ecosystem", "package", "version", "day"); apiErr != nil {
		return nil, apiErr
	}
	rawEco, eco, apiErr := OptEcosystem(obj)
	if apiErr != nil {
		return nil, apiErr
	}
	pkg, apiErr := ReqString(obj, "package")
	if apiErr != nil {
		return nil, apiErr
	}
	if !PkgNameRe.MatchString(pkg) {
		return nil, ErrValidation("invalid package name")
	}
	verStr, apiErr := ReqString(obj, "version")
	if apiErr != nil {
		return nil, apiErr
	}
	ver, err := ParseVersion(eco, verStr)
	if err != nil {
		return nil, ErrValidation(err.Error())
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	return &ReleaseRequest{
		RawEco:  rawEco,
		Eco:     eco,
		Package: pkg,
		Version: verStr,
		Ver:     ver,
		Day:     day,
	}, nil
}

type YankRequest struct {
	RawEco  string    `json:"ecosystem,omitempty"`
	Eco     Ecosystem `json:"-"`
	Package string    `json:"package"`
	Version string    `json:"version"`
	Ver     Version   `json:"-"`
	Day     int64     `json:"day"`
}

func ParseYankRequest(body []byte) (*YankRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "ecosystem", "package", "version", "day"); apiErr != nil {
		return nil, apiErr
	}
	rawEco, eco, apiErr := OptEcosystem(obj)
	if apiErr != nil {
		return nil, apiErr
	}
	pkg, apiErr := ReqString(obj, "package")
	if apiErr != nil {
		return nil, apiErr
	}
	if !PkgNameRe.MatchString(pkg) {
		return nil, ErrValidation("invalid package name")
	}
	verStr, apiErr := ReqString(obj, "version")
	if apiErr != nil {
		return nil, apiErr
	}
	ver, err := ParseVersion(eco, verStr)
	if err != nil {
		return nil, ErrValidation(err.Error())
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	return &YankRequest{
		RawEco:  rawEco,
		Eco:     eco,
		Package: pkg,
		Version: verStr,
		Ver:     ver,
		Day:     day,
	}, nil
}

type FreezeRequest struct {
	DeploymentID string `json:"deployment_id"`
	From         int64  `json:"from"`
	Until        int64  `json:"until"`
	Day          int64  `json:"day"`
}

func ParseFreezeRequest(body []byte) (*FreezeRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "deployment_id", "from", "until", "day"); apiErr != nil {
		return nil, apiErr
	}
	depID, apiErr := ReqString(obj, "deployment_id")
	if apiErr != nil {
		return nil, apiErr
	}
	if !IDRe.MatchString(depID) {
		return nil, ErrValidation("invalid deployment_id")
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	from, apiErr := ReqInt64(obj, "from")
	if apiErr != nil {
		return nil, apiErr
	}
	if from < day {
		return nil, ErrValidation("freeze 'from' must be >= day")
	}
	until, apiErr := ReqInt64(obj, "until")
	if apiErr != nil {
		return nil, apiErr
	}
	if until < from {
		return nil, ErrValidation("freeze 'until' must be >= from")
	}
	return &FreezeRequest{
		DeploymentID: depID,
		From:         from,
		Until:        until,
		Day:          day,
	}, nil
}

type AdvisoryRequest struct {
	AdvisoryID string    `json:"advisory_id"`
	RawEco     string    `json:"ecosystem,omitempty"`
	Eco        Ecosystem `json:"-"`
	Package    string    `json:"package"`
	Ranges     []Range   `json:"ranges"`
	Severity   int64     `json:"severity"`
	Likelihood int64     `json:"likelihood"`
	Day        int64     `json:"day"`
}

func ParseAdvisoryRequest(body []byte) (*AdvisoryRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"); apiErr != nil {
		return nil, apiErr
	}
	advID, apiErr := ReqString(obj, "advisory_id")
	if apiErr != nil {
		return nil, apiErr
	}
	if !IDRe.MatchString(advID) {
		return nil, ErrValidation("invalid advisory_id")
	}
	rawEco, eco, apiErr := OptEcosystem(obj)
	if apiErr != nil {
		return nil, apiErr
	}
	pkg, apiErr := ReqString(obj, "package")
	if apiErr != nil {
		return nil, apiErr
	}
	if !PkgNameRe.MatchString(pkg) {
		return nil, ErrValidation("invalid package name")
	}
	rawRanges, apiErr := ReqArray(obj, "ranges")
	if apiErr != nil {
		return nil, apiErr
	}
	if len(rawRanges) < 1 || len(rawRanges) > 10 {
		return nil, ErrValidation("ranges must have 1 to 10 items")
	}
	ranges := make([]Range, len(rawRanges))
	for i, item := range rawRanges {
		rm, apiErr := ReqObject(item, "range")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := CheckAllowedKeys(rm, "introduced", "fixed"); apiErr != nil {
			return nil, apiErr
		}
		r, apiErr := ParseRangeObject(rm, eco)
		if apiErr != nil {
			return nil, apiErr
		}
		ranges[i] = r
	}
	sev, apiErr := ReqInt64(obj, "severity")
	if apiErr != nil {
		return nil, apiErr
	}
	if sev < 0 || sev > 100 {
		return nil, ErrValidation("severity must be between 0 and 100")
	}
	lik, apiErr := ReqInt64(obj, "likelihood")
	if apiErr != nil {
		return nil, apiErr
	}
	if lik < 0 || lik > 1000 {
		return nil, ErrValidation("likelihood must be between 0 and 1000")
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	return &AdvisoryRequest{
		AdvisoryID: advID,
		RawEco:     rawEco,
		Eco:        eco,
		Package:    pkg,
		Ranges:     ranges,
		Severity:   sev,
		Likelihood: lik,
		Day:        day,
	}, nil
}

func ParseRangeObject(rm map[string]any, eco Ecosystem) (Range, *APIError) {
	introVal, hasIntro := rm["introduced"]
	if !hasIntro {
		return Range{}, ErrValidation("range missing field \"introduced\"")
	}
	fixedVal, hasFixed := rm["fixed"]
	if !hasFixed {
		return Range{}, ErrValidation("range missing field \"fixed\"")
	}

	var r Range
	if introVal != nil {
		s, ok := introVal.(string)
		if !ok {
			return Range{}, ErrValidation("range.introduced must be a version string or null")
		}
		v, err := ParseVersion(eco, s)
		if err != nil {
			return Range{}, ErrValidation(err.Error())
		}
		r.Introduced = &v
		r.IntroStr = &s
	}
	if fixedVal != nil {
		s, ok := fixedVal.(string)
		if !ok {
			return Range{}, ErrValidation("range.fixed must be a version string or null")
		}
		v, err := ParseVersion(eco, s)
		if err != nil {
			return Range{}, ErrValidation(err.Error())
		}
		r.Fixed = &v
		r.FixedStr = &s
	}
	if r.Introduced != nil && r.Fixed != nil && r.Introduced.Compare(*r.Fixed) >= 0 {
		return Range{}, ErrValidation("range.introduced must be older than range.fixed")
	}
	return r, nil
}

type DayOnlyRequest struct {
	Day int64 `json:"day"`
}

func ParseDayOnlyRequest(body []byte) (*DayOnlyRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "day"); apiErr != nil {
		return nil, apiErr
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	return &DayOnlyRequest{Day: day}, nil
}

type ScanPkg struct {
	RawEco  string    `json:"ecosystem,omitempty"`
	Eco     Ecosystem `json:"-"`
	Package string    `json:"package"`
	Version string    `json:"version"`
	Ver     Version   `json:"-"`
}

type ScanRequest struct {
	Day      int64     `json:"day"`
	Packages []ScanPkg `json:"packages"`
}

func ParseScanRequest(body []byte) (*ScanRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "day", "packages"); apiErr != nil {
		return nil, apiErr
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	rawPkgs, apiErr := ReqArray(obj, "packages")
	if apiErr != nil {
		return nil, apiErr
	}
	pkgs := make([]ScanPkg, len(rawPkgs))
	seen := make(map[PkgKey]struct{}, len(rawPkgs))
	for i, item := range rawPkgs {
		pm, apiErr := ReqObject(item, "packages element")
		if apiErr != nil {
			return nil, apiErr
		}
		if apiErr := CheckAllowedKeys(pm, "ecosystem", "package", "version"); apiErr != nil {
			return nil, apiErr
		}
		rawEco, eco, apiErr := OptEcosystem(pm)
		if apiErr != nil {
			return nil, apiErr
		}
		pkg, apiErr := ReqString(pm, "package")
		if apiErr != nil {
			return nil, apiErr
		}
		if !PkgNameRe.MatchString(pkg) {
			return nil, ErrValidation("invalid package name")
		}
		pk := PkgKey{Ecosystem: eco, Package: pkg}
		if _, dup := seen[pk]; dup {
			return nil, ErrValidation("duplicate package in scan")
		}
		seen[pk] = struct{}{}
		verStr, apiErr := ReqString(pm, "version")
		if apiErr != nil {
			return nil, apiErr
		}
		ver, err := ParseVersion(eco, verStr)
		if err != nil {
			return nil, ErrValidation(err.Error())
		}
		pkgs[i] = ScanPkg{RawEco: rawEco, Eco: eco, Package: pkg, Version: verStr, Ver: ver}
	}
	return &ScanRequest{Day: day, Packages: pkgs}, nil
}

type ChangeRequest struct {
	Day         int64  `json:"day"`
	Criticality *int64 `json:"criticality,omitempty"`
	Windows     []int  `json:"windows,omitempty"`
}

func ParseChangeRequest(body []byte) (*ChangeRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "day", "criticality", "windows"); apiErr != nil {
		return nil, apiErr
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	rawCrit, hasCrit := obj["criticality"]
	rawWin, hasWin := obj["windows"]
	if !hasCrit && !hasWin {
		return nil, ErrValidation("change must specify at least one of criticality or windows")
	}
	req := &ChangeRequest{Day: day}
	if hasCrit {
		crit, apiErr := AsInt64(rawCrit, "criticality")
		if apiErr != nil {
			return nil, apiErr
		}
		if crit < 1 || crit > 5 {
			return nil, ErrValidation("criticality must be between 1 and 5")
		}
		req.Criticality = &crit
	}
	if hasWin {
		wins, apiErr := ValidateWindows(rawWin, "windows")
		if apiErr != nil {
			return nil, apiErr
		}
		req.Windows = wins
	}
	return req, nil
}

type PlanRequest struct {
	Day   int64 `json:"day"`
	Slots int64 `json:"slots"`
}

func ParsePlanRequest(body []byte) (*PlanRequest, *APIError) {
	obj, apiErr := DecodeStrictObject(body)
	if apiErr != nil {
		return nil, apiErr
	}
	if apiErr := CheckAllowedKeys(obj, "day", "slots"); apiErr != nil {
		return nil, apiErr
	}
	day, apiErr := ReqInt64(obj, "day")
	if apiErr != nil {
		return nil, apiErr
	}
	if day < 0 {
		return nil, ErrValidation("day must be >= 0")
	}
	slots, apiErr := ReqInt64(obj, "slots")
	if apiErr != nil {
		return nil, apiErr
	}
	if slots < 0 || slots > 1000 {
		return nil, ErrValidation("slots must be between 0 and 1000")
	}
	return &PlanRequest{Day: day, Slots: slots}, nil
}

// ParseAfterParam parses "<deployment_id>/<advisory_id>"
func ParseAfterParam(after string) (string, string, *APIError) {
	parts := strings.Split(after, "/")
	if len(parts) != 2 {
		return "", "", ErrValidation("after must be <deployment_id>/<advisory_id>")
	}
	if !IDRe.MatchString(parts[0]) || !IDRe.MatchString(parts[1]) {
		return "", "", ErrValidation("after contains invalid id")
	}
	return parts[0], parts[1], nil
}

// CanonicalJSON returns deterministic JSON bytes for idempotency body comparison.
func CanonicalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

func SortPkgList(pkgs []PackageVer) {
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Ecosystem != pkgs[j].Ecosystem {
			return pkgs[i].Ecosystem < pkgs[j].Ecosystem
		}
		return pkgs[i].Package < pkgs[j].Package
	})
}
