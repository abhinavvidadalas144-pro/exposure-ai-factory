package domain

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	PkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	IDRe      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	verPartRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)
)

// Version represents a Stage 1 MAJOR.MINOR.PATCH version.
type Version struct {
	Major uint32
	Minor uint32
	Patch uint32
	Raw   string
}

func ParseVersion(s string) (Version, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("invalid version %q", s)
	}
	var nums [3]uint32
	for i, p := range parts {
		if !verPartRe.MatchString(p) {
			return Version{}, fmt.Errorf("invalid version component %q", p)
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return Version{}, fmt.Errorf("version overflow %q", p)
		}
		nums[i] = uint32(v)
	}
	return Version{
		Major: nums[0],
		Minor: nums[1],
		Patch: nums[2],
		Raw:   s,
	}, nil
}

func (v Version) String() string {
	if v.Raw != "" {
		return v.Raw
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// Compare returns -1 if v < o, 0 if v == o, +1 if v > o.
func (v Version) Compare(o Version) int {
	if v.Major != o.Major {
		if v.Major < o.Major {
			return -1
		}
		return 1
	}
	if v.Minor != o.Minor {
		if v.Minor < o.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != o.Patch {
		if v.Patch < o.Patch {
			return -1
		}
		return 1
	}
	return 0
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
	Package string `json:"package"`
	Version string `json:"version"`
}

type Deployment struct {
	DeploymentID string                `json:"deployment_id"`
	TeamID       string                `json:"team_id"`
	Criticality  int64                 `json:"criticality"`
	Windows      []int                 `json:"windows"`
	Packages     map[string]Version    `json:"-"`
	PkgList      []PackageVer          `json:"packages"`
	LastScanDay  *int64                `json:"last_scan_day"`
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

type Release struct {
	Package string  `json:"package"`
	Version string  `json:"version"`
	Ver     Version `json:"-"`
	Day     int64   `json:"day"`
}

type Advisory struct {
	AdvisoryID   string  `json:"advisory_id"`
	Package      string  `json:"package"`
	Ranges       []Range `json:"ranges"`
	Severity     int64   `json:"severity"`
	Likelihood   int64   `json:"likelihood"`
	PublishedDay int64   `json:"published_day"`
	ExploitedDay *int64  `json:"exploited_day"`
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
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	Ver          Version `json:"-"`
	OpenedDay    int64  `json:"opened_day"`
	FixBy        int64  `json:"fix_by"`
}

type ExposureView struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int64  `json:"opened_day"`
	FixBy        int64  `json:"fix_by"`
	Exploited    bool   `json:"exploited"`
	Overdue      bool   `json:"overdue"`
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
	DeploymentID string `json:"deployment_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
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
