package noderuntime

import (
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultHeartbeatIntervalSeconds = 60
	MinHeartbeatIntervalSeconds     = 10
	MaxHeartbeatIntervalSeconds     = 300
	MinCacheLimitMiB                = 64
	MaxCacheLimitMiB                = 16384
	DefaultProfileDiskWarnMiB       = 4096
	MaxProfileDiskWarnMiB           = 131072
	DefaultMinFreeDiskMiB           = 2048
	MinFreeDiskFloorMiB             = 256
	MaxMinFreeDiskMiB               = 131072
	DefaultMinFreeMemMiB            = 512
	MinFreeMemFloorMiB              = 128
	MaxMinFreeMemMiB                = 65536
)

type BrowserPolicy struct {
	SessionMode       string           `json:"session_mode"`
	StartURL          string           `json:"start_url"`
	IdleMode          string           `json:"idle_mode"`
	IdleMinutes       int              `json:"idle_minutes"`
	CacheLimitMode    string           `json:"cache_limit_mode"`
	CacheLimitMiB     int              `json:"cache_limit_mib"`
	DiskWarnMode      string           `json:"disk_warn_mode,omitempty"`
	DiskWarnMiB       int              `json:"disk_warn_mib,omitempty"`
	AccountPoolFolder string           `json:"account_pool_folder"`
	Accounts          []BrowserAccount `json:"accounts"`
	CollabAllowed      *bool            `json:"collab_allowed,omitempty"`
	CollabReadOnly     bool             `json:"collab_read_only,omitempty"`
	DisableControlPort bool             `json:"disable_control_port,omitempty"`
}

type CollabState struct {
	Allowed         bool   `json:"allowed"`
	ReadOnlyView    bool   `json:"read_only_view"`
	Active          bool   `json:"active"`
	Owner           string `json:"owner"`
	Reason          string `json:"reason"`
	AutoStartedByAI bool   `json:"auto_started_by_ai"`
	UpdatedAt       int64  `json:"updated_at"`
}

type BrowserAccount struct {
	ID        string    `json:"id"`
	Site      string    `json:"site"`
	Account   string    `json:"account"`
	Status    string    `json:"status"`
	Source    string    `json:"source"`
	ItemID    string    `json:"item_id"`
	Folder    string    `json:"folder"`
	HasSecret bool      `json:"has_secret"`
	HasTOTP   bool      `json:"has_totp"`
	UpdatedAt time.Time `json:"updated_at"`
}

type BrowserDefaults struct {
	DefaultStartURL          string  `json:"default_start_url"`
	GlobalIdleMode           string  `json:"global_idle_mode"`
	GlobalIdleMinutes        int     `json:"global_idle_minutes"`
	GlobalCacheLimitMiB      int     `json:"global_cache_limit_mib"`
	CacheStopMultiplier      float64 `json:"cache_stop_multiplier"`
	HeartbeatIntervalSeconds int     `json:"heartbeat_interval_seconds,omitempty"`
	ProfileDiskWarnMiB       int     `json:"profile_disk_warn_mib"`
	MinFreeDiskMiB           int     `json:"min_free_disk_mib"`
	MinFreeMemMiB            int     `json:"min_free_mem_mib"`
}

func ParseBrowserPolicy(raw string) BrowserPolicy {
	policy := BrowserPolicy{SessionMode: "persistent", IdleMode: "inherit", CacheLimitMode: "inherit", DiskWarnMode: "inherit"}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &policy)
	}
	if policy.SessionMode == "" {
		policy.SessionMode = "persistent"
	}
	if policy.IdleMode == "" {
		policy.IdleMode = "inherit"
	}
	if policy.CacheLimitMode == "" {
		policy.CacheLimitMode = "inherit"
	}
	if policy.DiskWarnMode == "" {
		policy.DiskWarnMode = "inherit"
	}
	return policy
}

func ValidateBrowserPolicy(policy BrowserPolicy) error {
	if policy.SessionMode != "persistent" && policy.SessionMode != "account_round" {
		return errors.New("invalid session mode")
	}
	if policy.StartURL != "" && !validHTTPURL(policy.StartURL) {
		return errors.New("invalid start URL")
	}
	if policy.IdleMode != "inherit" && policy.IdleMode != "off" && policy.IdleMode != "disconnected" {
		return errors.New("invalid idle mode")
	}
	if policy.IdleMinutes != 0 && (policy.IdleMinutes < 1 || policy.IdleMinutes > 1440) ||
		policy.IdleMode == "disconnected" && policy.IdleMinutes == 0 {
		return errors.New("invalid idle minutes")
	}
	if policy.CacheLimitMode != "inherit" && policy.CacheLimitMode != "unlimited" && policy.CacheLimitMode != "limit" {
		return errors.New("invalid cache limit mode")
	}
	if policy.CacheLimitMiB != 0 && (policy.CacheLimitMiB < MinCacheLimitMiB || policy.CacheLimitMiB > MaxCacheLimitMiB) {
		return errors.New("invalid cache limit")
	}
	if policy.DiskWarnMode != "inherit" && policy.DiskWarnMode != "off" && policy.DiskWarnMode != "custom" {
		return errors.New("invalid disk warning mode")
	}
	if policy.DiskWarnMiB != 0 && (policy.DiskWarnMiB < MinCacheLimitMiB || policy.DiskWarnMiB > MaxProfileDiskWarnMiB) ||
		policy.DiskWarnMode == "custom" && policy.DiskWarnMiB == 0 {
		return errors.New("invalid disk warning threshold")
	}
	for _, account := range policy.Accounts {
		if account.ID == "" || account.Site == "" || account.Account == "" ||
			(account.Status != "active" && account.Status != "invalid") ||
			(account.Source != "manual" && account.Source != "broker") {
			return errors.New("invalid browser account")
		}
	}
	return nil
}

func ParseBrowserDefaults(raw string) BrowserDefaults {
	defaults := BrowserDefaults{
		GlobalIdleMode: "off", GlobalIdleMinutes: 30, CacheStopMultiplier: 1.5,
		ProfileDiskWarnMiB: DefaultProfileDiskWarnMiB,
		MinFreeDiskMiB:     DefaultMinFreeDiskMiB,
		MinFreeMemMiB:      DefaultMinFreeMemMiB,
	}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &defaults)
	}
	if defaults.GlobalIdleMode == "" {
		defaults.GlobalIdleMode = "off"
	}
	if defaults.GlobalIdleMinutes == 0 {
		defaults.GlobalIdleMinutes = 30
	}
	if defaults.CacheStopMultiplier == 0 {
		defaults.CacheStopMultiplier = 1.5
	}
	if defaults.HeartbeatIntervalSeconds == 0 {
		defaults.HeartbeatIntervalSeconds = DefaultHeartbeatIntervalSeconds
	}
	return defaults
}

func ValidateBrowserDefaults(defaults BrowserDefaults) error {
	if defaults.DefaultStartURL != "" && !validHTTPURL(defaults.DefaultStartURL) {
		return errors.New("invalid default start URL")
	}
	if defaults.GlobalIdleMode != "off" && defaults.GlobalIdleMode != "disconnected" {
		return errors.New("invalid global idle mode")
	}
	if defaults.GlobalIdleMinutes < 1 || defaults.GlobalIdleMinutes > 1440 {
		return errors.New("invalid global idle minutes")
	}
	if defaults.GlobalCacheLimitMiB != 0 && (defaults.GlobalCacheLimitMiB < MinCacheLimitMiB || defaults.GlobalCacheLimitMiB > MaxCacheLimitMiB) {
		return errors.New("invalid global cache limit")
	}
	if defaults.CacheStopMultiplier < 1 || defaults.CacheStopMultiplier > 3 {
		return errors.New("invalid cache stop multiplier")
	}
	if defaults.HeartbeatIntervalSeconds < MinHeartbeatIntervalSeconds || defaults.HeartbeatIntervalSeconds > MaxHeartbeatIntervalSeconds {
		return errors.New("invalid heartbeat interval")
	}
	if defaults.ProfileDiskWarnMiB != 0 && (defaults.ProfileDiskWarnMiB < MinCacheLimitMiB || defaults.ProfileDiskWarnMiB > MaxProfileDiskWarnMiB) {
		return errors.New("invalid profile disk warning threshold")
	}
	if defaults.MinFreeDiskMiB != 0 && (defaults.MinFreeDiskMiB < MinFreeDiskFloorMiB || defaults.MinFreeDiskMiB > MaxMinFreeDiskMiB) {
		return errors.New("invalid minimum free disk threshold")
	}
	if defaults.MinFreeMemMiB != 0 && (defaults.MinFreeMemMiB < MinFreeMemFloorMiB || defaults.MinFreeMemMiB > MaxMinFreeMemMiB) {
		return errors.New("invalid minimum free memory threshold")
	}
	return nil
}

func EffectiveCacheLimitMiB(policy BrowserPolicy, defaults BrowserDefaults) int {
	if policy.CacheLimitMode == "unlimited" {
		return 0
	}
	if policy.CacheLimitMode == "limit" {
		return policy.CacheLimitMiB
	}
	return defaults.GlobalCacheLimitMiB
}

func EffectiveProfileDiskWarnMiB(policy BrowserPolicy, defaults BrowserDefaults) int {
	if policy.DiskWarnMode == "off" {
		return 0
	}
	if policy.DiskWarnMode == "custom" {
		return policy.DiskWarnMiB
	}
	return defaults.ProfileDiskWarnMiB
}

func EffectiveCacheStopBurstMiB(policy BrowserPolicy, defaults BrowserDefaults) int {
	limit := EffectiveCacheLimitMiB(policy, defaults)
	if limit <= 0 {
		return 0
	}
	return int(math.Ceil(float64(limit) * defaults.CacheStopMultiplier))
}

func NodeOfflineWindowSeconds(intervalSeconds int) int64 {
	if intervalSeconds <= 0 {
		intervalSeconds = DefaultHeartbeatIntervalSeconds
	}
	window := int64(intervalSeconds) * 3
	if window < 180 {
		return 180
	}
	return window
}

func validHTTPURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil
}
