package center

import (
	"encoding/json"
	"errors"
	"regexp"

	"browser-platform/v3/internal/fptemplates"
)

var presetIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)

func (s *Server) CustomRegions() []fptemplates.RegionTemplate {
	var regions []fptemplates.RegionTemplate
	encoded, err := s.store.GetSetting("custom_regions_json")
	if err != nil || json.Unmarshal([]byte(encoded), &regions) != nil {
		return []fptemplates.RegionTemplate{}
	}
	return regions
}

func (s *Server) AllRegions() []fptemplates.RegionTemplate {
	regions := fptemplates.BuiltinRegions()
	return append(regions, s.CustomRegions()...)
}

func (s *Server) FindRegion(id string) (fptemplates.RegionTemplate, bool) {
	for _, region := range s.AllRegions() {
		if region.ID == id {
			return region, true
		}
	}
	return fptemplates.RegionTemplate{}, false
}

func (s *Server) SaveCustomRegion(region fptemplates.RegionTemplate) error {
	if !presetIDPattern.MatchString(region.ID) || region.Name == "" || region.Timezone == "" || len(region.Languages) == 0 {
		return errors.New("invalid custom region")
	}
	for _, builtin := range fptemplates.BuiltinRegions() {
		if builtin.ID == region.ID {
			return errors.New("custom region ID conflicts with builtin region")
		}
	}
	regions := s.CustomRegions()
	for index, existing := range regions {
		if existing.ID == region.ID {
			regions[index] = region
			return s.saveCustomRegions(regions)
		}
	}
	return s.saveCustomRegions(append(regions, region))
}

func (s *Server) DeleteCustomRegion(id string) error {
	regions := s.CustomRegions()
	remaining := make([]fptemplates.RegionTemplate, 0, len(regions))
	for _, region := range regions {
		if region.ID != id {
			remaining = append(remaining, region)
		}
	}
	if len(remaining) == len(regions) {
		return errors.New("custom region not found")
	}
	return s.saveCustomRegions(remaining)
}

func (s *Server) saveCustomRegions(regions []fptemplates.RegionTemplate) error {
	encoded, err := json.Marshal(regions)
	if err != nil {
		return err
	}
	return s.store.SetSetting("custom_regions_json", string(encoded))
}

func (s *Server) CustomDisplays() []fptemplates.DisplayTemplate {
	var displays []fptemplates.DisplayTemplate
	encoded, err := s.store.GetSetting("custom_displays_json")
	if err != nil || json.Unmarshal([]byte(encoded), &displays) != nil {
		return []fptemplates.DisplayTemplate{}
	}
	return displays
}

func (s *Server) AllDisplays() []fptemplates.DisplayTemplate {
	displays := fptemplates.BuiltinDisplays()
	return append(displays, s.CustomDisplays()...)
}

func (s *Server) FindDisplay(id string) (fptemplates.DisplayTemplate, bool) {
	for _, display := range s.AllDisplays() {
		if display.ID == id {
			return display, true
		}
	}
	return fptemplates.DisplayTemplate{}, false
}

func (s *Server) SaveCustomDisplay(display fptemplates.DisplayTemplate) error {
	if !presetIDPattern.MatchString(display.ID) || display.Name == "" ||
		(display.Mode != "fixed" && display.Mode != "auto") || display.Width < 640 || display.Width > 3840 ||
		display.Height < 480 || display.Height > 2160 ||
		(display.Mode == "auto" && display.DPR != "system") ||
		(display.Mode == "fixed" && display.DPR != "fixed-1" && display.DPR != "fixed-2" && display.DPR != "fixed-3") {
		return errors.New("invalid custom display")
	}
	for _, builtin := range fptemplates.BuiltinDisplays() {
		if builtin.ID == display.ID {
			return errors.New("custom display ID conflicts with builtin display")
		}
	}
	displays := s.CustomDisplays()
	for index, existing := range displays {
		if existing.ID == display.ID {
			displays[index] = display
			return s.saveCustomDisplays(displays)
		}
	}
	return s.saveCustomDisplays(append(displays, display))
}

func (s *Server) DeleteCustomDisplay(id string) error {
	displays := s.CustomDisplays()
	remaining := make([]fptemplates.DisplayTemplate, 0, len(displays))
	for _, display := range displays {
		if display.ID != id {
			remaining = append(remaining, display)
		}
	}
	if len(remaining) == len(displays) {
		return errors.New("custom display not found")
	}
	return s.saveCustomDisplays(remaining)
}

func (s *Server) saveCustomDisplays(displays []fptemplates.DisplayTemplate) error {
	encoded, err := json.Marshal(displays)
	if err != nil {
		return err
	}
	return s.store.SetSetting("custom_displays_json", string(encoded))
}
