package buildinfo

import (
	"fmt"
	"strings"
)

var (
	Version   = "v3.0-dev"
	Commit    = ""
	BuildTime = ""
)

func Short() string {
	version := strings.TrimSpace(Version)
	if version == "" {
		return "v3.0-dev"
	}
	return version
}

func Full() string {
	commit := strings.TrimSpace(Commit)
	if commit == "" {
		return Short()
	}
	return fmt.Sprintf("%s (%s)", Short(), commit)
}

func Compare(a, b string) int {
	a = normalize(a)
	b = normalize(b)
	if a == b {
		return 0
	}

	aVersion, aValid := parseRelease(a)
	bVersion, bValid := parseRelease(b)
	if aValid && !bValid {
		return 1
	}
	if !aValid && bValid {
		return -1
	}
	if !aValid {
		return strings.Compare(a, b)
	}

	for index := range aVersion.numbers {
		if comparison := compareNumber(aVersion.numbers[index], bVersion.numbers[index]); comparison != 0 {
			return comparison
		}
	}
	if aVersion.prerelease == "" && bVersion.prerelease != "" {
		return 1
	}
	if aVersion.prerelease != "" && bVersion.prerelease == "" {
		return -1
	}
	return strings.Compare(aVersion.prerelease, bVersion.prerelease)
}

func IsOutdated(current, latest string) bool {
	return strings.TrimSpace(latest) != "" && Compare(current, latest) < 0
}

func IsRelease(value string) bool {
	_, ok := parseRelease(normalize(value))
	return ok
}

type releaseVersion struct {
	numbers    [3]string
	prerelease string
}

func normalize(value string) string {
	value = strings.TrimSpace(value)
	return strings.TrimPrefix(strings.TrimPrefix(value, "v"), "V")
}

func parseRelease(value string) (releaseVersion, bool) {
	parts := strings.SplitN(value, "-", 2)
	numbers := strings.Split(parts[0], ".")
	if len(numbers) != 3 {
		return releaseVersion{}, false
	}
	for _, number := range numbers {
		if number == "" || len(number) > 1 && number[0] == '0' {
			return releaseVersion{}, false
		}
		for _, digit := range number {
			if digit < '0' || digit > '9' {
				return releaseVersion{}, false
			}
		}
	}
	prerelease := ""
	if len(parts) == 2 {
		prerelease = parts[1]
		if prerelease == "" {
			return releaseVersion{}, false
		}
		for _, identifier := range strings.Split(prerelease, ".") {
			if identifier == "" {
				return releaseVersion{}, false
			}
			numeric := true
			for _, character := range identifier {
				if character < '0' || character > '9' {
					numeric = false
				}
				if character != '-' && (character < '0' || character > '9') &&
					(character < 'A' || character > 'Z') && (character < 'a' || character > 'z') {
					return releaseVersion{}, false
				}
			}
			if numeric && len(identifier) > 1 && identifier[0] == '0' {
				return releaseVersion{}, false
			}
		}
	}
	return releaseVersion{numbers: [3]string{numbers[0], numbers[1], numbers[2]}, prerelease: prerelease}, true
}

func compareNumber(a, b string) int {
	if len(a) > len(b) {
		return 1
	}
	if len(a) < len(b) {
		return -1
	}
	return strings.Compare(a, b)
}
