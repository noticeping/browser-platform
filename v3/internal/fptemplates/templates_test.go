package fptemplates

import (
	"reflect"
	"testing"
)

func TestBuiltinTemplates(t *testing.T) {
	regions := BuiltinRegions()
	if len(regions) != 12 {
		t.Fatalf("got %d regions", len(regions))
	}
	wantRegionIDs := []string{"region-us", "region-us-west", "region-us-central", "region-tw", "region-jp", "region-cn", "region-de", "region-sg", "region-gb", "region-hk", "region-kr", "region-fr"}
	for i, id := range wantRegionIDs {
		if regions[i].ID != id || regions[i].Timezone == "" || len(regions[i].Languages) == 0 {
			t.Fatalf("invalid region template at index %d: %+v", i, regions[i])
		}
	}
	displays := BuiltinDisplays()
	if len(displays) != 6 {
		t.Fatalf("got %d display templates", len(displays))
	}
	wantDimensions := [][2]int{{1280, 720}, {1920, 1080}, {1440, 900}, {1536, 864}, {1366, 768}, {2560, 1440}}
	for i, dimensions := range wantDimensions {
		if displays[i].Width != dimensions[0] || displays[i].Height != dimensions[1] {
			t.Fatalf("invalid display template at index %d: %+v", i, displays[i])
		}
	}
	if displays[0].Mode != "auto" || displays[0].DPR != "system" || displays[1].Mode != "fixed" || displays[1].DPR != "fixed-1" {
		t.Fatal("auto and fixed display modes are incomplete")
	}
}

func TestPersonaDerivation(t *testing.T) {
	hardware := DeriveChromixHardware(9876)
	if !reflect.DeepEqual(hardware, DeriveChromixHardware(9876)) || hardware.HWConcurrency == 0 || hardware.DeviceMemory == 0 || hardware.StorageQuotaMB == 0 {
		t.Fatalf("invalid deterministic hardware: %+v", hardware)
	}
	first := DeriveRoundPersona("browser-1", "chromix", "round-1", "")
	if !reflect.DeepEqual(first, DeriveRoundPersona("browser-1", "chromix", "round-1", "")) {
		t.Fatal("same round input produced different Chromix personas")
	}
	if first == DeriveRoundPersona("browser-1", "chromix", "round-2", "") {
		t.Fatal("different rounds produced the same Chromix persona")
	}
	account := DeriveRoundPersona("browser-1", "camoufox", "round-1", "account-a")
	if account != DeriveRoundPersona("browser-1", "camoufox", "round-2", "account-a") {
		t.Fatal("account-scoped persona changed with round ID")
	}
	if account == DeriveRoundPersona("browser-1", "camoufox", "round-1", "account-b") {
		t.Fatal("different account keys produced the same Camoufox persona")
	}
	if account.CanvasSeed == 0 || account.CanvasSeed > uint64(^uint32(0)) || account.AudioSeed == 0 || account.AudioSeed > uint64(^uint32(0)) || account.FontsSpacingSeed == 0 || account.FontsSpacingSeed > uint64(^uint32(0)) || account.HWConcurrency == 0 {
		t.Fatalf("invalid Camoufox persona: %+v", account)
	}
}
