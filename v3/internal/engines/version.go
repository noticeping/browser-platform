package engines

import "strings"

type VersionRelation string

const (
	VersionUpToDate    VersionRelation = "up_to_date"
	VersionAhead       VersionRelation = "ahead"
	VersionUpdatePatch VersionRelation = "update_patch"
	VersionUpdateMajor VersionRelation = "update_major"
	VersionCustom      VersionRelation = "custom"
)

func (r VersionRelation) HasUpdate() bool {
	return r == VersionUpdatePatch || r == VersionUpdateMajor
}

func CompareVersion(installed, upstream string) VersionRelation {
	installedCore, installedPre, installedOK := parseVersion(installed)
	upstreamCore, upstreamPre, upstreamOK := parseVersion(upstream)
	if !installedOK || !upstreamOK {
		return VersionCustom
	}

	for index := 0; index < len(installedCore) || index < len(upstreamCore); index++ {
		installedPart, upstreamPart := "0", "0"
		if index < len(installedCore) {
			installedPart = installedCore[index]
		}
		if index < len(upstreamCore) {
			upstreamPart = upstreamCore[index]
		}
		comparison := compareNumeric(installedPart, upstreamPart)
		if comparison > 0 {
			return VersionAhead
		}
		if comparison < 0 {
			if compareNumeric(installedCore[0], upstreamCore[0]) != 0 {
				return VersionUpdateMajor
			}
			return VersionUpdatePatch
		}
	}

	if len(installedPre) == 0 && len(upstreamPre) == 0 {
		return VersionUpToDate
	}
	if len(installedPre) == 0 {
		return VersionAhead
	}
	if len(upstreamPre) == 0 {
		return VersionUpdatePatch
	}

	for index := 0; index < len(installedPre) && index < len(upstreamPre); index++ {
		installedPart, upstreamPart := installedPre[index], upstreamPre[index]
		comparison := strings.Compare(strings.ToLower(installedPart), strings.ToLower(upstreamPart))
		if isDigits(installedPart) && isDigits(upstreamPart) {
			comparison = compareNumeric(installedPart, upstreamPart)
		}
		if comparison > 0 {
			return VersionAhead
		}
		if comparison < 0 {
			return VersionUpdatePatch
		}
	}
	if len(installedPre) > len(upstreamPre) {
		return VersionAhead
	}
	if len(installedPre) < len(upstreamPre) {
		return VersionUpdatePatch
	}
	return VersionUpToDate
}

func parseVersion(version string) ([]string, []string, bool) {
	version = strings.TrimSpace(version)
	version = strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V")
	version, _, _ = strings.Cut(version, "+")
	core, pre, hasPre := strings.Cut(version, "-")
	coreParts := strings.Split(core, ".")
	for _, part := range coreParts {
		if !isDigits(part) {
			return nil, nil, false
		}
	}
	if !hasPre || pre == "" {
		return coreParts, nil, true
	}

	preParts := strings.Split(pre, ".")
	first := strings.ToLower(preParts[0])
	if !isDigits(preParts[0]) && first != "alpha" && first != "beta" && first != "rc" && first != "pre" && first != "dev" && first != "nightly" {
		return nil, nil, false
	}
	return coreParts, preParts, true
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func compareNumeric(left, right string) int {
	left = strings.TrimLeft(left, "0")
	right = strings.TrimLeft(right, "0")
	if left == "" {
		left = "0"
	}
	if right == "" {
		right = "0"
	}
	if len(left) > len(right) {
		return 1
	}
	if len(left) < len(right) {
		return -1
	}
	return strings.Compare(left, right)
}
