package engines

import "testing"

func TestCompareVersion(t *testing.T) {
	tests := []struct {
		name      string
		installed string
		upstream  string
		want      VersionRelation
	}{
		{name: "v prefix and build metadata", installed: " v157.0.8103.78+local ", upstream: "157.0.8103.78+release", want: VersionUpToDate},
		{name: "same version", installed: "157.0.8103.78", upstream: "157.0.8103.78", want: VersionUpToDate},
		{name: "patch update", installed: "157.0.8103.78", upstream: "157.0.8103.79", want: VersionUpdatePatch},
		{name: "major update", installed: "157.0.8103.78", upstream: "158.0.1", want: VersionUpdateMajor},
		{name: "installed is ahead", installed: "158.0.1", upstream: "157.9.9", want: VersionAhead},
		{name: "prerelease numeric identifiers", installed: "1.2.3-beta.43", upstream: "1.2.3-beta.100", want: VersionUpdatePatch},
		{name: "prerelease sorts before release", installed: "1.2.3-beta", upstream: "1.2.3", want: VersionUpdatePatch},
		{name: "release sorts after prerelease", installed: "1.2.3", upstream: "1.2.3-beta.100", want: VersionAhead},
		{name: "prerelease text comparison", installed: "1.2.3-alpha.1", upstream: "1.2.3-beta.1", want: VersionUpdatePatch},
		{name: "short prerelease sorts first", installed: "1.2.3-beta", upstream: "1.2.3-beta.1", want: VersionUpdatePatch},
		{name: "custom fork suffix", installed: "157.0.8103.78-myfork", upstream: "158.0.1", want: VersionCustom},
		{name: "custom prerelease suffix", installed: "1.2.3-custom", upstream: "1.2.3", want: VersionCustom},
		{name: "custom version string", installed: "custom-202612", upstream: "158.0.1", want: VersionCustom},
		{name: "empty installed version", installed: "", upstream: "1.2.3", want: VersionCustom},
		{name: "empty upstream version", installed: "1.2.3", upstream: "", want: VersionCustom},
		{name: "empty core segment", installed: "1..3", upstream: "1.0.3", want: VersionCustom},
		{name: "large numeric segments", installed: "999999999999999999999999.1", upstream: "1000000000000000000000000.1", want: VersionUpdateMajor},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := CompareVersion(test.installed, test.upstream); got != test.want {
				t.Fatalf("CompareVersion(%q, %q) = %q, want %q", test.installed, test.upstream, got, test.want)
			}
		})
	}
}

func TestVersionRelationHasUpdate(t *testing.T) {
	for relation, want := range map[VersionRelation]bool{
		VersionUpToDate:    false,
		VersionAhead:       false,
		VersionUpdatePatch: true,
		VersionUpdateMajor: true,
		VersionCustom:      false,
	} {
		if got := relation.HasUpdate(); got != want {
			t.Errorf("%q.HasUpdate() = %t, want %t", relation, got, want)
		}
	}
}
