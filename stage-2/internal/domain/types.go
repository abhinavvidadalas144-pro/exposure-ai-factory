package domain

import "fmt"

type PkgKey struct {
	Ecosystem Ecosystem
	Package   string
}

type PkgCanonKey struct {
	Ecosystem Ecosystem
	Package   string
	Canon     string
}

// Range is [introduced, fixed) where either bound may be nil.
type Range struct {
	Introduced *Version `json:"-"`
	Fixed      *Version `json:"-"`
	IntroStr   *string  `json:"introduced"`
	FixedStr   *string  `json:"fixed"`
}

func (r Range) Contains(v Version) bool {
	if r.Introduced != nil && v.Compare(*r.Introduced) < 0 {
		return false
	}
	if r.Fixed != nil && v.Compare(*r.Fixed) >= 0 {
		return false
	}
	return true
}

func FixByOffset(severity int64) int64 {
	switch {
	case severity >= 90:
		return 7
	case severity >= 70:
		return 30
	case severity >= 40:
		return 90
	default:
		return 180
	}
}

type Role string

const (
	RoleFeed    Role = "feed"
	RoleScanner Role = "scanner"
	RoleOps     Role = "ops"
	RoleTeam    Role = "team"
)

type Caller struct {
	Role   Role   `json:"role"`
	TeamID string `json:"team_id,omitempty"`
}

func (c Caller) ScopeKey() string {
	if c.Role == RoleTeam {
		return "team:" + c.TeamID
	}
	return string(c.Role)
}

type Team struct {
	TeamID string `json:"team_id"`
	Token  string `json:"token"`
}

type PackageVer struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Package   string    `json:"package"`
	Version   string    `json:"version"`
}

type Freeze struct {
	DeploymentID string `json:"deployment_id"`
	From         int64  `json:"from"`
	Until        int64  `json:"until"`
	Day          int64  `json:"day"`
}

type Deployment struct {
	DeploymentID string             `json:"deployment_id"`
	TeamID       string             `json:"team_id"`
	Criticality  int64              `json:"criticality"`
	Windows      []int              `json:"windows"`
	Packages     map[PkgKey]Version `json:"-"`
	PkgList      []PackageVer       `json:"packages"`
	LastScanDay  *int64             `json:"last_scan_day"`
	Freezes      []Freeze           `json:"-"`
}

func (d *Deployment) HasWindow(day int64) bool {
	mod := int(day % 7)
	for _, w := range d.Windows {
		if w == mod {
			return true
		}
	}
	return false
}

func (d *Deployment) IsFrozen(day int64) bool {
	for _, f := range d.Freezes {
		if day >= f.From && day <= f.Until {
			return true
		}
	}
	return false
}

type Release struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Package   string    `json:"package"`
	Version   string    `json:"version"`
	Ver       Version   `json:"-"`
	Day       int64     `json:"day"`
	Yanked    bool      `json:"-"`
	YankedDay *int64    `json:"-"`
}

type Yank struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Package   string    `json:"package"`
	Version   string    `json:"version"`
	Day       int64     `json:"day"`
}

type Advisory struct {
	AdvisoryID   string    `json:"advisory_id"`
	Ecosystem    Ecosystem `json:"ecosystem"`
	Package      string    `json:"package"`
	Ranges       []Range   `json:"ranges"`
	Severity     int64     `json:"severity"`
	Likelihood   int64     `json:"likelihood"`
	PublishedDay int64     `json:"published_day"`
	ExploitedDay *int64    `json:"exploited_day"`
}

func (a *Advisory) Contains(v Version) bool {
	for _, r := range a.Ranges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

type Exposure struct {
	DeploymentID string    `json:"deployment_id"`
	AdvisoryID   string    `json:"advisory_id"`
	Ecosystem    Ecosystem `json:"ecosystem"`
	Package      string    `json:"package"`
	Version      string    `json:"version"`
	Ver          Version   `json:"-"`
	OpenedDay    int64     `json:"opened_day"`
	FixBy        int64     `json:"fix_by"`
}

type ExposureView struct {
	DeploymentID string    `json:"deployment_id"`
	AdvisoryID   string    `json:"advisory_id"`
	Ecosystem    Ecosystem `json:"ecosystem"`
	Package      string    `json:"package"`
	Version      string    `json:"version"`
	OpenedDay    int64     `json:"opened_day"`
	FixBy        int64     `json:"fix_by"`
	Exploited    bool      `json:"exploited"`
	Overdue      bool      `json:"overdue"`
}

func ExposureWeight(criticality, severity int64, exploitedDay *int64, fixBy, day int64) int64 {
	w := criticality * severity
	if exploitedDay != nil && *exploitedDay <= day {
		w *= 10
	}
	if day > fixBy {
		w *= 5
	}
	return w
}

type Upgrade struct {
	DeploymentID string    `json:"deployment_id"`
	Ecosystem    Ecosystem `json:"ecosystem"`
	Package      string    `json:"package"`
	Version      string    `json:"version"`
}

type Plan struct {
	Day      int64     `json:"day"`
	Slots    int64     `json:"slots"`
	Upgrades []Upgrade `json:"upgrades"`
}

type Summary struct {
	Day           int64 `json:"day"`
	OpenExposures int64 `json:"open_exposures"`
	Overdue       int64 `json:"overdue"`
	ExploitedOpen int64 `json:"exploited_open"`
	Risk          int64 `json:"risk"`
}

type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}
