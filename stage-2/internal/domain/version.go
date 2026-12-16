package domain

import (
	"fmt"
	"strconv"
	"strings"
)

type Ecosystem string

const (
	EcoPlain Ecosystem = "plain"
	EcoWren  Ecosystem = "wren"
	EcoHeron Ecosystem = "heron"
	EcoCrane Ecosystem = "crane"
)

func ParseEcosystem(s string) (Ecosystem, error) {
	switch Ecosystem(s) {
	case EcoPlain, EcoWren, EcoHeron, EcoCrane:
		return Ecosystem(s), nil
	default:
		return "", fmt.Errorf("invalid ecosystem %q", s)
	}
}

func isValidNumberStr(s string) bool {
	if s == "0" {
		return true
	}
	if len(s) == 0 || len(s) > 9 {
		return false
	}
	if s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseNumber(s string) (uint32, bool) {
	if !isValidNumberStr(s) {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

type wrenIdent struct {
	isNum bool
	num   uint32
	str   string
}

type craneRun struct {
	nd string
	d  uint32
}

const (
	heronSufDev  uint8 = 0
	heronSufA    uint8 = 1
	heronSufB    uint8 = 2
	heronSufRC   uint8 = 3
	heronSufNone uint8 = 4
	heronSufPost uint8 = 5
)

// Version represents a version in one of the four Stage 2 ecosystems.
type Version struct {
	Eco   Ecosystem
	Raw   string
	Canon string

	// plain & wren
	Major   uint32
	Minor   uint32
	Patch   uint32
	WrenPre []wrenIdent

	// heron
	Epoch        uint32
	HeronRel     [5]uint32
	HeronSufKind uint8
	HeronSufNum  uint32

	// crane (uses Epoch too)
	CraneUp  []craneRun
	CraneRev []craneRun
}

func (v Version) String() string {
	if v.Raw != "" {
		return v.Raw
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

func ParseVersion(eco Ecosystem, s string) (Version, error) {
	if len(s) == 0 || len(s) > 64 {
		return Version{}, fmt.Errorf("version length invalid for %q", s)
	}
	switch eco {
	case EcoPlain:
		return parsePlainVersion(s)
	case EcoWren:
		return parseWrenVersion(s)
	case EcoHeron:
		return parseHeronVersion(s)
	case EcoCrane:
		return parseCraneVersion(s)
	default:
		return Version{}, fmt.Errorf("unknown ecosystem %q", eco)
	}
}

func parsePlainVersion(s string) (Version, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("invalid plain version %q", s)
	}
	var nums [3]uint32
	for i, p := range parts {
		n, ok := parseNumber(p)
		if !ok {
			return Version{}, fmt.Errorf("invalid plain version component %q", p)
		}
		nums[i] = n
	}
	return Version{
		Eco:   EcoPlain,
		Raw:   s,
		Canon: fmt.Sprintf("%d.%d.%d", nums[0], nums[1], nums[2]),
		Major: nums[0],
		Minor: nums[1],
		Patch: nums[2],
	}, nil
}

func isWrenIdentChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '-'
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseWrenVersion(s string) (Version, error) {
	coreAndPre := s
	if plusIdx := strings.IndexByte(s, '+'); plusIdx >= 0 {
		build := s[plusIdx+1:]
		if build == "" {
			return Version{}, fmt.Errorf("empty build metadata in wren version %q", s)
		}
		buildParts := strings.Split(build, ".")
		for _, bp := range buildParts {
			if bp == "" {
				return Version{}, fmt.Errorf("empty build identifier in wren version %q", s)
			}
			for i := 0; i < len(bp); i++ {
				if !isWrenIdentChar(bp[i]) {
					return Version{}, fmt.Errorf("invalid build char in wren version %q", s)
				}
			}
		}
		coreAndPre = s[:plusIdx]
	}

	core := coreAndPre
	var preStr string
	hasPre := false
	if dashIdx := strings.IndexByte(coreAndPre, '-'); dashIdx >= 0 {
		hasPre = true
		core = coreAndPre[:dashIdx]
		preStr = coreAndPre[dashIdx+1:]
		if preStr == "" {
			return Version{}, fmt.Errorf("empty prerelease in wren version %q", s)
		}
	}

	coreParts := strings.Split(core, ".")
	if len(coreParts) != 3 {
		return Version{}, fmt.Errorf("invalid wren core version %q", s)
	}
	var nums [3]uint32
	for i, p := range coreParts {
		n, ok := parseNumber(p)
		if !ok {
			return Version{}, fmt.Errorf("invalid wren core component %q", p)
		}
		nums[i] = n
	}

	var preIdents []wrenIdent
	if hasPre {
		rawIdents := strings.Split(preStr, ".")
		preIdents = make([]wrenIdent, len(rawIdents))
		for i, id := range rawIdents {
			if id == "" {
				return Version{}, fmt.Errorf("empty prerelease identifier in %q", s)
			}
			for j := 0; j < len(id); j++ {
				if !isWrenIdentChar(id[j]) {
					return Version{}, fmt.Errorf("invalid prerelease char in %q", s)
				}
			}
			if isAllDigits(id) {
				n, ok := parseNumber(id)
				if !ok {
					return Version{}, fmt.Errorf("invalid numeric prerelease identifier %q", id)
				}
				preIdents[i] = wrenIdent{isNum: true, num: n}
			} else {
				preIdents[i] = wrenIdent{isNum: false, str: id}
			}
		}
	}

	canon := fmt.Sprintf("%d.%d.%d", nums[0], nums[1], nums[2])
	if hasPre {
		canon += "-" + preStr
	}

	return Version{
		Eco:     EcoWren,
		Raw:     s,
		Canon:   canon,
		Major:   nums[0],
		Minor:   nums[1],
		Patch:   nums[2],
		WrenPre: preIdents,
	}, nil
}

func parseHeronVersion(s string) (Version, error) {
	rem := s
	var epoch uint32
	if bangIdx := strings.IndexByte(rem, '!'); bangIdx >= 0 {
		epStr := rem[:bangIdx]
		n, ok := parseNumber(epStr)
		if !ok {
			return Version{}, fmt.Errorf("invalid heron epoch in %q", s)
		}
		epoch = n
		rem = rem[bangIdx+1:]
		if strings.IndexByte(rem, '!') >= 0 {
			return Version{}, fmt.Errorf("multiple epochs in heron version %q", s)
		}
	}
	if rem == "" {
		return Version{}, fmt.Errorf("empty heron release in %q", s)
	}

	// Find first non-(digit or '.') character to locate optional suffix.
	firstNonRel := -1
	for i := 0; i < len(rem); i++ {
		c := rem[i]
		if (c < '0' || c > '9') && c != '.' {
			firstNonRel = i
			break
		}
	}

	relStr := rem
	sufKind := heronSufNone
	var sufNum uint32

	if firstNonRel >= 0 {
		tail := rem[firstNonRel:]
		switch {
		case strings.HasPrefix(tail, "post"):
			if firstNonRel == 0 || rem[firstNonRel-1] != '.' {
				return Version{}, fmt.Errorf("heron post suffix must start with '.post' in %q", s)
			}
			relStr = rem[:firstNonRel-1]
			n, ok := parseNumber(tail[len("post"):])
			if !ok {
				return Version{}, fmt.Errorf("invalid heron .post number in %q", s)
			}
			sufKind = heronSufPost
			sufNum = n
		case strings.HasPrefix(tail, "dev"):
			if firstNonRel == 0 || rem[firstNonRel-1] != '.' {
				return Version{}, fmt.Errorf("heron dev suffix must start with '.dev' in %q", s)
			}
			relStr = rem[:firstNonRel-1]
			n, ok := parseNumber(tail[len("dev"):])
			if !ok {
				return Version{}, fmt.Errorf("invalid heron .dev number in %q", s)
			}
			sufKind = heronSufDev
			sufNum = n
		case strings.HasPrefix(tail, "rc"):
			relStr = rem[:firstNonRel]
			n, ok := parseNumber(tail[len("rc"):])
			if !ok {
				return Version{}, fmt.Errorf("invalid heron rc number in %q", s)
			}
			sufKind = heronSufRC
			sufNum = n
		case strings.HasPrefix(tail, "a"):
			relStr = rem[:firstNonRel]
			n, ok := parseNumber(tail[1:])
			if !ok {
				return Version{}, fmt.Errorf("invalid heron a number in %q", s)
			}
			sufKind = heronSufA
			sufNum = n
		case strings.HasPrefix(tail, "b"):
			relStr = rem[:firstNonRel]
			n, ok := parseNumber(tail[1:])
			if !ok {
				return Version{}, fmt.Errorf("invalid heron b number in %q", s)
			}
			sufKind = heronSufB
			sufNum = n
		default:
			return Version{}, fmt.Errorf("invalid heron suffix in %q", s)
		}
	}

	relParts := strings.Split(relStr, ".")
	if len(relParts) < 1 || len(relParts) > 5 {
		return Version{}, fmt.Errorf("heron release must have 1 to 5 parts in %q", s)
	}
	var rel [5]uint32
	for i, p := range relParts {
		n, ok := parseNumber(p)
		if !ok {
			return Version{}, fmt.Errorf("invalid heron release component %q in %q", p, s)
		}
		rel[i] = n
	}

	canon := fmt.Sprintf("%d!%d.%d.%d.%d.%d#%d:%d",
		epoch, rel[0], rel[1], rel[2], rel[3], rel[4], sufKind, sufNum)

	return Version{
		Eco:          EcoHeron,
		Raw:          s,
		Canon:        canon,
		Epoch:        epoch,
		HeronRel:     rel,
		HeronSufKind: sufKind,
		HeronSufNum:  sufNum,
	}, nil
}

func isCraneChar(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		b == '.' || b == '+' || b == '~'
}

func parseCranePart(part string) ([]craneRun, error) {
	if len(part) == 0 {
		return nil, fmt.Errorf("empty crane part")
	}
	for i := 0; i < len(part); i++ {
		if !isCraneChar(part[i]) {
			return nil, fmt.Errorf("invalid crane char %q", part[i])
		}
	}

	var runs []craneRun
	i := 0
	for i < len(part) {
		startND := i
		for i < len(part) && (part[i] < '0' || part[i] > '9') {
			i++
		}
		nd := part[startND:i]

		startD := i
		for i < len(part) && part[i] >= '0' && part[i] <= '9' {
			i++
		}
		var d uint32
		if i > startD {
			if i-startD > 9 {
				return nil, fmt.Errorf("crane digit run exceeds 9 digits")
			}
			v, err := strconv.ParseUint(part[startD:i], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("crane digit run overflow")
			}
			d = uint32(v)
		}
		runs = append(runs, craneRun{nd: nd, d: d})
	}
	// Trim trailing ("", 0) runs because implicit trailing runs are ("", 0).
	for len(runs) > 0 && runs[len(runs)-1].nd == "" && runs[len(runs)-1].d == 0 {
		runs = runs[:len(runs)-1]
	}
	return runs, nil
}

func formatCraneRuns(runs []craneRun) string {
	if len(runs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range runs {
		b.WriteByte('(')
		b.WriteString(r.nd)
		b.WriteByte(',')
		b.WriteString(strconv.FormatUint(uint64(r.d), 10))
		b.WriteByte(')')
	}
	return b.String()
}

func parseCraneVersion(s string) (Version, error) {
	rem := s
	var epoch uint32
	if colonIdx := strings.IndexByte(rem, ':'); colonIdx >= 0 {
		n, ok := parseNumber(rem[:colonIdx])
		if !ok {
			return Version{}, fmt.Errorf("invalid crane epoch in %q", s)
		}
		epoch = n
		rem = rem[colonIdx+1:]
	}
	if rem == "" {
		return Version{}, fmt.Errorf("empty crane upstream in %q", s)
	}

	upStr := rem
	revStr := "0"
	if dashIdx := strings.IndexByte(rem, '-'); dashIdx >= 0 {
		upStr = rem[:dashIdx]
		revStr = rem[dashIdx+1:]
	}
	if upStr == "" || upStr[0] < '0' || upStr[0] > '9' {
		return Version{}, fmt.Errorf("crane upstream must start with digit in %q", s)
	}

	upRuns, err := parseCranePart(upStr)
	if err != nil {
		return Version{}, fmt.Errorf("invalid crane upstream in %q: %w", s, err)
	}
	revRuns, err := parseCranePart(revStr)
	if err != nil {
		return Version{}, fmt.Errorf("invalid crane revision in %q: %w", s, err)
	}

	canon := fmt.Sprintf("%d:%s-%s", epoch, formatCraneRuns(upRuns), formatCraneRuns(revRuns))
	return Version{
		Eco:      EcoCrane,
		Raw:      s,
		Canon:    canon,
		Epoch:    epoch,
		CraneUp:  upRuns,
		CraneRev: revRuns,
	}, nil
}

// Compare returns -1 if v < o, 0 if v == o, +1 if v > o.
func (v Version) Compare(o Version) int {
	if v.Eco != o.Eco {
		if v.Eco < o.Eco {
			return -1
		}
		return 1
	}
	switch v.Eco {
	case EcoPlain:
		return compareTriple(v.Major, v.Minor, v.Patch, o.Major, o.Minor, o.Patch)
	case EcoWren:
		if c := compareTriple(v.Major, v.Minor, v.Patch, o.Major, o.Minor, o.Patch); c != 0 {
			return c
		}
		vHasPre := len(v.WrenPre) > 0
		oHasPre := len(o.WrenPre) > 0
		if !vHasPre && !oHasPre {
			return 0
		}
		if !vHasPre && oHasPre {
			return 1
		}
		if vHasPre && !oHasPre {
			return -1
		}
		n := len(v.WrenPre)
		if len(o.WrenPre) < n {
			n = len(o.WrenPre)
		}
		for i := 0; i < n; i++ {
			a, b := v.WrenPre[i], o.WrenPre[i]
			if a.isNum && b.isNum {
				if a.num != b.num {
					if a.num < b.num {
						return -1
					}
					return 1
				}
			} else if !a.isNum && !b.isNum {
				if a.str != b.str {
					if a.str < b.str {
						return -1
					}
					return 1
				}
			} else {
				// Numeric identifier is newer than alphanumeric identifier in wren.
				if a.isNum {
					return 1
				}
				return -1
			}
		}
		if len(v.WrenPre) != len(o.WrenPre) {
			if len(v.WrenPre) < len(o.WrenPre) {
				return -1
			}
			return 1
		}
		return 0

	case EcoHeron:
		if v.Epoch != o.Epoch {
			if v.Epoch < o.Epoch {
				return -1
			}
			return 1
		}
		for i := 0; i < 5; i++ {
			if v.HeronRel[i] != o.HeronRel[i] {
				if v.HeronRel[i] < o.HeronRel[i] {
					return -1
				}
				return 1
			}
		}
		if v.HeronSufKind != o.HeronSufKind {
			if v.HeronSufKind < o.HeronSufKind {
				return -1
			}
			return 1
		}
		if v.HeronSufKind != heronSufNone && v.HeronSufNum != o.HeronSufNum {
			if v.HeronSufNum < o.HeronSufNum {
				return -1
			}
			return 1
		}
		return 0

	case EcoCrane:
		if v.Epoch != o.Epoch {
			if v.Epoch < o.Epoch {
				return -1
			}
			return 1
		}
		if c := compareCraneRuns(v.CraneUp, o.CraneUp); c != 0 {
			return c
		}
		return compareCraneRuns(v.CraneRev, o.CraneRev)

	default:
		return 0
	}
}

func compareTriple(a1, a2, a3, b1, b2, b3 uint32) int {
	if a1 != b1 {
		if a1 < b1 {
			return -1
		}
		return 1
	}
	if a2 != b2 {
		if a2 < b2 {
			return -1
		}
		return 1
	}
	if a3 != b3 {
		if a3 < b3 {
			return -1
		}
		return 1
	}
	return 0
}

func craneCharRank(b byte) int {
	switch {
	case b == '~':
		return 0
	case b == '.':
		return 300
	case b == '+':
		return 301
	default:
		// Letters A-Z, a-z: 2 + ASCII value preserves string order and sits between end-of-run (1) and '.' (300).
		return 2 + int(b)
	}
}

func compareCraneNonDigit(a, b string) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		ra := 1 // end of run
		if i < len(a) {
			ra = craneCharRank(a[i])
		}
		rb := 1 // end of run
		if i < len(b) {
			rb = craneCharRank(b[i])
		}
		if ra != rb {
			if ra < rb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func compareCraneRuns(a, b []craneRun) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var ra, rb craneRun
		if i < len(a) {
			ra = a[i]
		}
		if i < len(b) {
			rb = b[i]
		}
		if c := compareCraneNonDigit(ra.nd, rb.nd); c != 0 {
			return c
		}
		if ra.d != rb.d {
			if ra.d < rb.d {
				return -1
			}
			return 1
		}
	}
	return 0
}
