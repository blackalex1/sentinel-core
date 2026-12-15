package artifacts

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	validTagRE    = regexp.MustCompile(`^v?\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?$`)
	digitsChunkRE = regexp.MustCompile(`\d+`)
)

// NormalizeChannel normalizes an update channel to "stable" or "beta".
func NormalizeChannel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "beta", "prerelease", "pre-release", "pre", "all":
		return "beta"
	default:
		return "stable"
	}
}

// IsValidVersionTag prevents URL/argument injection on version tags.
func IsValidVersionTag(tag string) bool {
	t := strings.TrimSpace(tag)
	if t == "" {
		return true
	}
	return validTagRE.MatchString(t)
}

// IsPrereleaseTag detects whether a version string represents a pre-release build.
func IsPrereleaseTag(ver string, explicitFlag bool) bool {
	if explicitFlag {
		return true
	}
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ver)), "app/")
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return false
	}
	if strings.Contains(v, "-") {
		return true
	}
	for _, kw := range []string{"beta", "alpha", "rc", "pre", "dev"} {
		if strings.Contains(v, kw) {
			return true
		}
	}
	return false
}

// NormalizeVersion strips "app/" / "v" prefix and keeps SemVer numeric+prerelease identifier.
func NormalizeVersion(ver string) string {
	s := strings.TrimSpace(ver)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(s, "app/"), "v"), "V")
	if idx := strings.Index(s, "+"); idx >= 0 {
		s = s[:idx]
	}
	lower := strings.ToLower(s)
	if lower == "unknown" || lower == "dev" || lower == "not installed" {
		return ""
	}
	if s == "" || s[0] < '0' || s[0] > '9' {
		return ""
	}
	return s
}

type parsedSemVer struct {
	nums [4]int
	pre  []string
}

func parseSemVer(ver string) (parsedSemVer, bool) {
	norm := NormalizeVersion(ver)
	if norm == "" {
		return parsedSemVer{}, false
	}
	core := norm
	var preParts []string
	if idx := strings.Index(norm, "-"); idx >= 0 {
		core = norm[:idx]
		rawPre := norm[idx+1:]
		for _, p := range strings.Split(rawPre, ".") {
			if p != "" {
				preParts = append(preParts, strings.ToLower(p))
			}
		}
	}
	matches := digitsChunkRE.FindAllString(core, 4)
	if len(matches) == 0 {
		return parsedSemVer{}, false
	}
	var res parsedSemVer
	for i := 0; i < len(matches) && i < 4; i++ {
		res.nums[i], _ = strconv.Atoi(matches[i])
	}
	res.pre = preParts
	return res, true
}

// CompareVersions returns >0 if a > b, <0 if a < b, 0 if equal.
func CompareVersions(a, b string) int {
	pa, okA := parseSemVer(a)
	pb, okB := parseSemVer(b)
	if !okA && !okB {
		return 0
	}
	if !okA {
		return -1
	}
	if !okB {
		return 1
	}
	for i := 0; i < 4; i++ {
		if pa.nums[i] != pb.nums[i] {
			if pa.nums[i] > pb.nums[i] {
				return 1
			}
			return -1
		}
	}
	// Stable release (empty pre) ranks strictly above prerelease with same X.Y.Z.
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0
	}
	if len(pa.pre) == 0 {
		return 1
	}
	if len(pb.pre) == 0 {
		return -1
	}
	limit := len(pa.pre)
	if len(pb.pre) < limit {
		limit = len(pb.pre)
	}
	for i := 0; i < limit; i++ {
		x, y := pa.pre[i], pb.pre[i]
		xi, errX := strconv.Atoi(x)
		yi, errY := strconv.Atoi(y)
		switch {
		case errX == nil && errY == nil:
			if xi != yi {
				if xi > yi {
					return 1
				}
				return -1
			}
		case errX == nil:
			return -1
		case errY == nil:
			return 1
		default:
			if x != y {
				if x > y {
					return 1
				}
				return -1
			}
		}
	}
	if len(pa.pre) > len(pb.pre) {
		return 1
	}
	if len(pa.pre) < len(pb.pre) {
		return -1
	}
	return 0
}

// IsNewerVersion returns true strictly when candidate SemVer > current SemVer.
func IsNewerVersion(candidate, current string) bool {
	if NormalizeVersion(candidate) == "" || NormalizeVersion(current) == "" {
		return false
	}
	return CompareVersions(candidate, current) > 0
}

// IsRestartRequired reports whether a RAM-loaded library version differs from disk version.
func IsRestartRequired(isInstalled bool, diskVersion, loadedVersion string) bool {
	if !isInstalled || strings.TrimSpace(loadedVersion) == "" {
		return false
	}
	diskNorm := NormalizeVersion(diskVersion)
	if strings.EqualFold(strings.TrimSpace(loadedVersion), "dev") {
		return diskNorm != ""
	}
	loadedNorm := NormalizeVersion(loadedVersion)
	if diskNorm != "" && loadedNorm != "" {
		return loadedNorm != diskNorm
	}
	return false
}
