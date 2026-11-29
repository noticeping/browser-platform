package fptemplates

import (
	"crypto/sha256"
	"encoding/binary"
	"strconv"
)

type RegionTemplate struct {
	ID        string
	Name      string
	Timezone  string
	Languages []string
}

type DisplayTemplate struct {
	ID     string
	Name   string
	Mode   string
	DPR    string
	Width  int
	Height int
}

type Persona struct {
	Engine           string
	FingerprintSeed  uint64
	CanvasSeed       uint64
	AudioSeed        uint64
	FontsSpacingSeed uint64
	HWConcurrency    int
	DeviceMemory     int
	StorageQuotaMB   int
}

func BuiltinRegions() []RegionTemplate {
	return []RegionTemplate{
		{ID: "region-us", Name: "通用 US", Timezone: "America/New_York", Languages: []string{"en-US", "en"}},
		{ID: "region-us-west", Name: "通用 US 西部", Timezone: "America/Los_Angeles", Languages: []string{"en-US", "en"}},
		{ID: "region-us-central", Name: "通用 US 中部", Timezone: "America/Chicago", Languages: []string{"en-US", "en"}},
		{ID: "region-tw", Name: "通用 TW", Timezone: "Asia/Taipei", Languages: []string{"zh-TW", "zh", "en-US", "en"}},
		{ID: "region-jp", Name: "通用 JP", Timezone: "Asia/Tokyo", Languages: []string{"ja-JP", "ja", "en-US", "en"}},
		{ID: "region-cn", Name: "通用 CN", Timezone: "Asia/Shanghai", Languages: []string{"zh-CN", "zh", "en-US", "en"}},
		{ID: "region-de", Name: "通用 DE", Timezone: "Europe/Berlin", Languages: []string{"de-DE", "de", "en-US", "en"}},
		{ID: "region-sg", Name: "通用 SG", Timezone: "Asia/Singapore", Languages: []string{"en-SG", "en-US", "en"}},
		{ID: "region-gb", Name: "通用 UK", Timezone: "Europe/London", Languages: []string{"en-GB", "en-US", "en"}},
		{ID: "region-hk", Name: "通用 HK", Timezone: "Asia/Hong_Kong", Languages: []string{"zh-HK", "zh-TW", "zh", "en-US", "en"}},
		{ID: "region-kr", Name: "通用 KR", Timezone: "Asia/Seoul", Languages: []string{"ko-KR", "ko", "en-US", "en"}},
		{ID: "region-fr", Name: "通用 FR", Timezone: "Europe/Paris", Languages: []string{"fr-FR", "fr", "en-US", "en"}},
	}
}

func BuiltinDisplays() []DisplayTemplate {
	return []DisplayTemplate{
		{ID: "auto", Name: "自动分辨率 · DPR 随缩放变化", Mode: "auto", DPR: "system", Width: 1280, Height: 720},
		{ID: "fixed", Name: "固定 1920×1080 · DPR 1", Mode: "fixed", DPR: "fixed-1", Width: 1920, Height: 1080},
		{ID: "fixed-1440x900", Name: "1440x900", Mode: "fixed", DPR: "fixed-1", Width: 1440, Height: 900},
		{ID: "fixed-1536x864", Name: "1536x864", Mode: "fixed", DPR: "fixed-1", Width: 1536, Height: 864},
		{ID: "fixed-1366x768", Name: "1366x768", Mode: "fixed", DPR: "fixed-1", Width: 1366, Height: 768},
		{ID: "fixed-2560x1440", Name: "2560x1440", Mode: "fixed", DPR: "fixed-1", Width: 2560, Height: 1440},
	}
}

func DeriveChromixHardware(seed uint64) Persona {
	sum := sha256.Sum256([]byte("chromix-hw-v1:" + strconv.FormatUint(seed, 10)))
	return Persona{
		HWConcurrency:  []int{4, 6, 8, 12, 16}[int(sum[0])%5],
		DeviceMemory:   []int{4, 8}[int(sum[1])%2],
		StorageQuotaMB: []int{65536, 102400, 131072, 262144}[int(sum[2])%4],
	}
}

func DeriveRoundPersona(browserID, engine, roundID, accountKey string) Persona {
	scope, subject := "round", roundID
	if accountKey != "" {
		scope, subject = "account", accountKey
	}
	root := sha256.Sum256([]byte("v3-round-persona-v1\x00" + browserID + "\x00" + engine + "\x00" + scope + "\x00" + subject))
	derive := func(label string) [32]byte {
		return sha256.Sum256(append(append([]byte("v3-round-persona:"+label+"\x00"), root[:]...), 0))
	}
	seed64 := func(label string) uint64 {
		digest := derive(label)
		return binary.BigEndian.Uint64(digest[:8])
	}
	seed32 := func(label string) uint64 {
		digest := derive(label)
		value := uint64(binary.BigEndian.Uint32(digest[:4]))
		if value == 0 {
			return 1
		}
		return value
	}
	persona := Persona{Engine: engine}
	if engine == "chromix" {
		persona.FingerprintSeed = seed64("fingerprint")
		persona.CanvasSeed = seed64("canvas")
		persona.AudioSeed = seed64("audio")
		hardware := DeriveChromixHardware(persona.FingerprintSeed)
		persona.HWConcurrency = hardware.HWConcurrency
		persona.DeviceMemory = hardware.DeviceMemory
		persona.StorageQuotaMB = hardware.StorageQuotaMB
		return persona
	}
	persona.CanvasSeed = seed32("canvas")
	persona.AudioSeed = seed32("audio")
	persona.FontsSpacingSeed = seed32("fonts-spacing")
	persona.HWConcurrency = []int{4, 6, 8, 12, 16}[int(root[0])%5]
	return persona
}
