package noderuntime

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBrowserDefaultsHeartbeatInterval(t *testing.T) {
	for _, raw := range []string{"", `{}`, `{"heartbeat_interval_seconds":0}`} {
		defaults := ParseBrowserDefaults(raw)
		if defaults.HeartbeatIntervalSeconds != DefaultHeartbeatIntervalSeconds {
			t.Fatalf("ParseBrowserDefaults(%q) heartbeat interval = %d", raw, defaults.HeartbeatIntervalSeconds)
		}
		if err := ValidateBrowserDefaults(defaults); err != nil {
			t.Fatalf("ValidateBrowserDefaults(%q) = %v", raw, err)
		}
	}

	for _, seconds := range []int{MinHeartbeatIntervalSeconds, MaxHeartbeatIntervalSeconds} {
		defaults := ParseBrowserDefaults("")
		defaults.HeartbeatIntervalSeconds = seconds
		if err := ValidateBrowserDefaults(defaults); err != nil {
			t.Errorf("ValidateBrowserDefaults(%d) = %v", seconds, err)
		}
	}

	for _, seconds := range []int{0, MinHeartbeatIntervalSeconds - 1, MaxHeartbeatIntervalSeconds + 1} {
		defaults := ParseBrowserDefaults("")
		defaults.HeartbeatIntervalSeconds = seconds
		if err := ValidateBrowserDefaults(defaults); err == nil {
			t.Errorf("ValidateBrowserDefaults(%d) succeeded", seconds)
		}
	}
}

func TestNodeOfflineWindowSeconds(t *testing.T) {
	for _, test := range []struct {
		interval int
		want     int64
	}{
		{interval: -1, want: 180},
		{interval: 0, want: 180},
		{interval: 10, want: 180},
		{interval: 60, want: 180},
		{interval: 90, want: 270},
		{interval: 300, want: 900},
	} {
		if got := NodeOfflineWindowSeconds(test.interval); got != test.want {
			t.Errorf("NodeOfflineWindowSeconds(%d) = %d, want %d", test.interval, got, test.want)
		}
	}
}

func TestBrowserPolicyCacheLimit(t *testing.T) {
	for _, limit := range []int{0, MinCacheLimitMiB, MaxCacheLimitMiB} {
		policy := BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit", CacheLimitMiB: limit, DiskWarnMode: "inherit"}
		if err := ValidateBrowserPolicy(policy); err != nil {
			t.Errorf("ValidateBrowserPolicy(cache limit %d) = %v", limit, err)
		}
	}

	for _, limit := range []int{MinCacheLimitMiB - 1, MaxCacheLimitMiB + 1} {
		policy := BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit", CacheLimitMiB: limit, DiskWarnMode: "inherit"}
		if err := ValidateBrowserPolicy(policy); err == nil {
			t.Errorf("ValidateBrowserPolicy(cache limit %d) succeeded", limit)
		}
	}
}

func TestBrowserPolicyDiskWarning(t *testing.T) {
	for _, raw := range []string{"", `{}`, `{"disk_warn_mode":""}`} {
		policy := ParseBrowserPolicy(raw)
		if policy.DiskWarnMode != "inherit" || policy.DiskWarnMiB != 0 {
			t.Errorf("ParseBrowserPolicy(%q) disk warning = %q/%d, want inherit/0", raw, policy.DiskWarnMode, policy.DiskWarnMiB)
		}
	}

	for _, test := range []struct {
		mode string
		mib  int
	}{
		{mode: "inherit"},
		{mode: "off"},
		{mode: "custom", mib: MinCacheLimitMiB},
		{mode: "custom", mib: MaxProfileDiskWarnMiB},
		{mode: "inherit", mib: MinCacheLimitMiB},
	} {
		policy := BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit", DiskWarnMode: test.mode, DiskWarnMiB: test.mib}
		if err := ValidateBrowserPolicy(policy); err != nil {
			t.Errorf("ValidateBrowserPolicy(disk warning %#v) = %v", test, err)
		}
	}

	for _, test := range []struct {
		mode string
		mib  int
	}{
		{mode: "invalid"},
		{mode: "custom"},
		{mode: "inherit", mib: MinCacheLimitMiB - 1},
		{mode: "off", mib: MaxProfileDiskWarnMiB + 1},
	} {
		policy := BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit", DiskWarnMode: test.mode, DiskWarnMiB: test.mib}
		if err := ValidateBrowserPolicy(policy); err == nil {
			t.Errorf("ValidateBrowserPolicy(disk warning %#v) succeeded", test)
		}
	}
}

func TestBrowserDefaultsCacheLimit(t *testing.T) {
	for _, limit := range []int{0, MinCacheLimitMiB, MaxCacheLimitMiB} {
		defaults := ParseBrowserDefaults("")
		defaults.GlobalCacheLimitMiB = limit
		if err := ValidateBrowserDefaults(defaults); err != nil {
			t.Errorf("ValidateBrowserDefaults(cache limit %d) = %v", limit, err)
		}
	}

	for _, limit := range []int{MinCacheLimitMiB - 1, MaxCacheLimitMiB + 1} {
		defaults := ParseBrowserDefaults("")
		defaults.GlobalCacheLimitMiB = limit
		if err := ValidateBrowserDefaults(defaults); err == nil {
			t.Errorf("ValidateBrowserDefaults(cache limit %d) succeeded", limit)
		}
	}
}

func TestBrowserDefaultsResourceThresholds(t *testing.T) {
	defaults := ParseBrowserDefaults("")
	if defaults.ProfileDiskWarnMiB != DefaultProfileDiskWarnMiB || defaults.MinFreeDiskMiB != DefaultMinFreeDiskMiB || defaults.MinFreeMemMiB != DefaultMinFreeMemMiB {
		t.Fatalf("default resource thresholds = %#v", defaults)
	}
	legacy := ParseBrowserDefaults(`{"global_idle_mode":"off"}`)
	if legacy.ProfileDiskWarnMiB != DefaultProfileDiskWarnMiB || legacy.MinFreeDiskMiB != DefaultMinFreeDiskMiB || legacy.MinFreeMemMiB != DefaultMinFreeMemMiB {
		t.Fatalf("legacy defaults = %#v", legacy)
	}

	explicitZero := ParseBrowserDefaults(`{"profile_disk_warn_mib":0,"min_free_disk_mib":0,"min_free_mem_mib":0}`)
	if explicitZero.ProfileDiskWarnMiB != 0 || explicitZero.MinFreeDiskMiB != 0 || explicitZero.MinFreeMemMiB != 0 {
		t.Fatalf("explicit zero thresholds = %#v", explicitZero)
	}
	encoded, err := json.Marshal(explicitZero)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"profile_disk_warn_mib":0`, `"min_free_disk_mib":0`, `"min_free_mem_mib":0`} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("serialized defaults missing %s: %s", field, encoded)
		}
	}
}

func TestBrowserDefaultsResourceThresholdValidation(t *testing.T) {
	for _, test := range []struct {
		name string
		set  func(*BrowserDefaults, int)
		min  int
		max  int
	}{
		{"profile disk warning", func(d *BrowserDefaults, v int) { d.ProfileDiskWarnMiB = v }, MinCacheLimitMiB, MaxProfileDiskWarnMiB},
		{"minimum free disk", func(d *BrowserDefaults, v int) { d.MinFreeDiskMiB = v }, MinFreeDiskFloorMiB, MaxMinFreeDiskMiB},
		{"minimum free memory", func(d *BrowserDefaults, v int) { d.MinFreeMemMiB = v }, MinFreeMemFloorMiB, MaxMinFreeMemMiB},
	} {
		for _, value := range []int{0, test.min, test.max} {
			defaults := ParseBrowserDefaults("")
			test.set(&defaults, value)
			if err := ValidateBrowserDefaults(defaults); err != nil {
				t.Errorf("%s threshold %d rejected: %v", test.name, value, err)
			}
		}
		for _, value := range []int{test.min - 1, test.max + 1} {
			defaults := ParseBrowserDefaults("")
			test.set(&defaults, value)
			if err := ValidateBrowserDefaults(defaults); err == nil {
				t.Errorf("%s threshold %d accepted", test.name, value)
			}
		}
	}
}

func TestEffectiveCacheLimitMiB(t *testing.T) {
	defaults := BrowserDefaults{GlobalCacheLimitMiB: 512}
	for _, test := range []struct {
		mode string
		mib  int
		want int
	}{
		{mode: "unlimited", mib: 1024, want: 0},
		{mode: "limit", mib: 256, want: 256},
		{mode: "inherit", mib: 1024, want: 512},
		{mode: "", mib: 0, want: 512},
	} {
		policy := BrowserPolicy{CacheLimitMode: test.mode, CacheLimitMiB: test.mib}
		if got := EffectiveCacheLimitMiB(policy, defaults); got != test.want {
			t.Errorf("EffectiveCacheLimitMiB(%#v) = %d, want %d", policy, got, test.want)
		}
	}
}

func TestEffectiveProfileDiskWarnMiB(t *testing.T) {
	defaults := BrowserDefaults{ProfileDiskWarnMiB: DefaultProfileDiskWarnMiB}
	for _, test := range []struct {
		mode string
		mib  int
		want int
	}{
		{mode: "inherit", want: DefaultProfileDiskWarnMiB},
		{mode: "off", mib: 8192},
		{mode: "custom", mib: 8192, want: 8192},
		{mode: "", want: DefaultProfileDiskWarnMiB},
	} {
		policy := BrowserPolicy{DiskWarnMode: test.mode, DiskWarnMiB: test.mib}
		if got := EffectiveProfileDiskWarnMiB(policy, defaults); got != test.want {
			t.Errorf("EffectiveProfileDiskWarnMiB(%#v) = %d, want %d", policy, got, test.want)
		}
	}
}

func TestEffectiveCacheStopBurstMiB(t *testing.T) {
	defaults := BrowserDefaults{GlobalCacheLimitMiB: 65, CacheStopMultiplier: 1.5}
	for _, test := range []struct {
		policy BrowserPolicy
		want   int
	}{
		{policy: BrowserPolicy{}, want: 98},
		{policy: BrowserPolicy{CacheLimitMode: "limit", CacheLimitMiB: 512}, want: 768},
		{policy: BrowserPolicy{CacheLimitMode: "unlimited", CacheLimitMiB: 512}},
		{policy: BrowserPolicy{CacheLimitMode: "inherit"}, want: 98},
	} {
		if got := EffectiveCacheStopBurstMiB(test.policy, defaults); got != test.want {
			t.Errorf("EffectiveCacheStopBurstMiB(%#v) = %d, want %d", test.policy, got, test.want)
		}
	}
	if got := EffectiveCacheStopBurstMiB(BrowserPolicy{CacheLimitMode: "limit", CacheLimitMiB: 512}, BrowserDefaults{CacheStopMultiplier: 1.5}); got != 768 {
		t.Errorf("EffectiveCacheStopBurstMiB with missing limit = %d, want 768", got)
	}
}
