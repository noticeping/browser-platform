package engines

import "fmt"

type AutomationPlugin interface {
	Plugin
	ControlProtocols() []string
}

func (ChromixPlugin) ControlProtocols() []string { return []string{"cdp"} }

func (CamoufoxPlugin) ControlProtocols() []string { return []string{"bidi"} }

func DefaultAutomationPlugins() []AutomationPlugin {
	return []AutomationPlugin{ChromixPlugin{}, CamoufoxPlugin{}}
}

func IsSupportedControlProtocol(protocol string) bool {
	for _, plugin := range DefaultAutomationPlugins() {
		for _, supported := range plugin.ControlProtocols() {
			if supported == protocol {
				return true
			}
		}
	}
	return false
}

func ResolveAutomationTarget(engine, protocol string) (string, string, error) {
	plugins := DefaultAutomationPlugins()
	if engine == "" && protocol == "" {
		return plugins[0].Name(), plugins[0].ControlProtocols()[0], nil
	}
	if engine != "" {
		for _, plugin := range plugins {
			if plugin.Name() != engine {
				continue
			}
			protocols := plugin.ControlProtocols()
			if protocol == "" {
				return plugin.Name(), protocols[0], nil
			}
			for _, supported := range protocols {
				if supported == protocol {
					return plugin.Name(), protocol, nil
				}
			}
			return "", "", fmt.Errorf("engine %q does not support control protocol %q", engine, protocol)
		}
		return "", "", fmt.Errorf("unsupported automation engine %q", engine)
	}
	for _, plugin := range plugins {
		for _, supported := range plugin.ControlProtocols() {
			if supported == protocol {
				return plugin.Name(), protocol, nil
			}
		}
	}
	return "", "", fmt.Errorf("unsupported control protocol %q", protocol)
}
