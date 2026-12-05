package center

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	DefaultProxyEndpointID     = "default"
	ProxyRouteAuto             = "auto"
	ProxyRouteDirectOnly       = "direct_only"
	MaxAlternateProxyEndpoints = 8
	routeHysteresisPercent     = 75
	routeHysteresisMinGainMs   = 40
)

type ProxyEndpoint struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	CAPEM    string `json:"ca_pem,omitempty"`
}

// JumpRouteCandidate reserves the Phase 3 cluster jump-node input slot so
// ResolveProxyRoute compares direct, alternate POP, and jump paths uniformly.
type JumpRouteCandidate struct {
	JumpNodeID    string
	JumpNodeName  string
	JumpAddress   string
	NodeToJumpMs  int64
	JumpToProxyMs int64
	OK            bool
}

type ProxyRouteDecision struct {
	Mode               string
	Reason             string
	SelectedEndpointID string
	SelectedName       string
	Protocol           string
	Host               string
	Port               int
	CAPEM              string
	HasMetrics         bool
	MetricKind         string
	SelectedMs         int64
	DefaultMs          int64
	SavedMs            int64
	DefaultOK          bool
	SelectedOK         bool
	JumpNodeID         string
	Summary            string
}

func ResolveProxyRoute(proxy StructuredProxy, nodeID string, jumps []JumpRouteCandidate) ProxyRouteDecision {
	mode := normalizeProxyRouteMode(proxy.RouteMode)
	decision := ProxyRouteDecision{
		Mode:               mode,
		Reason:             "auto_default",
		SelectedEndpointID: DefaultProxyEndpointID,
		SelectedName:       "默认入口",
		Protocol:           proxy.Protocol,
		Host:               proxy.Host,
		Port:               proxy.Port,
		CAPEM:              proxy.CAPEM,
	}
	probes := nodeEndpointProbeMap(proxy, nodeID)
	defaultProbe, hasDefault := probes[DefaultProxyEndpointID]
	if hasDefault {
		decision.HasMetrics = true
		decision.DefaultOK = defaultProbe.OK
		decision.SelectedOK = defaultProbe.OK
		decision.MetricKind, decision.DefaultMs = singleProbeMetric(defaultProbe)
		decision.SelectedMs = decision.DefaultMs
	}
	if mode == ProxyRouteDirectOnly {
		decision.Reason = ProxyRouteDirectOnly
		decision.Summary = formatProxyRouteSummary(decision)
		return decision
	}
	if pinnedJumpID := proxy.NodeJumpOverrides[nodeID]; pinnedJumpID != "" && pinnedJumpID != nodeID {
		for _, jump := range jumps {
			if !jump.OK || jump.JumpNodeID != pinnedJumpID || jump.JumpAddress == "" {
				continue
			}
			host, portText, err := net.SplitHostPort(jump.JumpAddress)
			port, portErr := strconv.Atoi(portText)
			if err != nil || portErr != nil {
				continue
			}
			label := jump.JumpNodeName
			if label == "" {
				label = jump.JumpNodeID
			}
			pinned := ProxyRouteDecision{
				Mode:               mode,
				Reason:             "pinned_jump",
				SelectedEndpointID: "jump:" + jump.JumpNodeID,
				SelectedName:       "跳板 " + label,
				Protocol:           "https",
				Host:               host,
				Port:               port,
				SelectedOK:         true,
				JumpNodeID:         jump.JumpNodeID,
			}
			if jump.NodeToJumpMs > 0 && jump.JumpToProxyMs > 0 {
				pinned.HasMetrics = true
				pinned.MetricKind = "dial"
				pinned.SelectedMs = jump.NodeToJumpMs + jump.JumpToProxyMs
				if hasDefault {
					pinned.DefaultOK = defaultProbe.OK
					pinned.DefaultMs = decision.DefaultMs
					if defaultProbe.OK && decision.DefaultMs > 0 {
						pinned.SavedMs = decision.DefaultMs - pinned.SelectedMs
					}
				}
			}
			pinned.Summary = formatProxyRouteSummary(pinned)
			return pinned
		}
	}
	if len(proxy.AlternateEndpoints) == 0 && len(jumps) == 0 {
		decision.Summary = formatProxyRouteSummary(decision)
		return decision
	}
	if !hasDefault {
		decision.Summary = formatProxyRouteSummary(decision)
		return decision
	}
	if !defaultProbe.OK {
		if winner, found := pickFastestFailoverCandidate(proxy, probes, jumps); found {
			winner.Mode = mode
			winner.DefaultOK = false
			winner.DefaultMs = decision.DefaultMs
			winner.Summary = formatProxyRouteSummary(winner)
			return winner
		}
		decision.Summary = formatProxyRouteSummary(decision)
		return decision
	}

	var best *ProxyRouteDecision
	for _, endpoint := range proxy.AlternateEndpoints {
		probe, exists := probes[endpoint.ID]
		if !exists || !probe.OK {
			continue
		}
		useDial := defaultProbe.DialMs > 0 && probe.DialMs > 0
		metricKind := "latency"
		defaultCost := defaultProbe.LatencyMs
		candCost := probe.LatencyMs
		if useDial {
			metricKind = "dial"
			defaultCost = defaultProbe.DialMs
			candCost = probe.DialMs
		}
		if defaultCost <= 0 || candCost*100 > defaultCost*routeHysteresisPercent || defaultCost-candCost < routeHysteresisMinGainMs {
			continue
		}
		caPEM := endpoint.CAPEM
		if caPEM == "" {
			caPEM = proxy.CAPEM
		}
		candidate := ProxyRouteDecision{
			Mode:               mode,
			Reason:             "auto_alternate",
			SelectedEndpointID: endpoint.ID,
			SelectedName:       endpointDisplayName(endpoint),
			Protocol:           endpoint.Protocol,
			Host:               endpoint.Host,
			Port:               endpoint.Port,
			CAPEM:              caPEM,
			HasMetrics:         true,
			MetricKind:         metricKind,
			SelectedMs:         candCost,
			DefaultMs:          defaultCost,
			SavedMs:            defaultCost - candCost,
			DefaultOK:          true,
			SelectedOK:         true,
		}
		if best == nil || isBetterRouteCandidate(candidate, *best) {
			copied := candidate
			best = &copied
		}
	}

	defaultJumpBaseKind, defaultJumpBaseCost := singleProbeMetric(defaultProbe)
	for _, jump := range jumps {
		if !jump.OK || jump.JumpNodeID == "" || jump.JumpAddress == "" || jump.NodeToJumpMs <= 0 || jump.JumpToProxyMs <= 0 {
			continue
		}
		jumpCost := jump.NodeToJumpMs + jump.JumpToProxyMs
		if defaultJumpBaseCost <= 0 || jumpCost*100 > defaultJumpBaseCost*routeHysteresisPercent || defaultJumpBaseCost-jumpCost < routeHysteresisMinGainMs {
			continue
		}
		host, portText, err := net.SplitHostPort(jump.JumpAddress)
		port, portErr := strconv.Atoi(portText)
		if err != nil || portErr != nil {
			continue
		}
		label := jump.JumpNodeName
		if label == "" {
			label = jump.JumpNodeID
		}
		candidate := ProxyRouteDecision{
			Mode:               mode,
			Reason:             "auto_jump",
			SelectedEndpointID: "jump:" + jump.JumpNodeID,
			SelectedName:       "跳板 " + label,
			Protocol:           "https",
			Host:               host,
			Port:               port,
			HasMetrics:         true,
			MetricKind:         defaultJumpBaseKind,
			SelectedMs:         jumpCost,
			DefaultMs:          defaultJumpBaseCost,
			SavedMs:            defaultJumpBaseCost - jumpCost,
			DefaultOK:          true,
			SelectedOK:         true,
			JumpNodeID:         jump.JumpNodeID,
		}
		if best == nil || isBetterRouteCandidate(candidate, *best) {
			copied := candidate
			best = &copied
		}
	}

	if best != nil {
		best.Summary = formatProxyRouteSummary(*best)
		return *best
	}
	decision.Summary = formatProxyRouteSummary(decision)
	return decision
}

func ProxyNodeRouteCost(proxy StructuredProxy, nodeID string) (int64, bool, bool) {
	decision := ResolveProxyRoute(proxy, nodeID, nil)
	if !decision.HasMetrics {
		return 0, false, false
	}
	return decision.SelectedMs, decision.SelectedOK, true
}

func pickFastestFailoverCandidate(proxy StructuredProxy, probes map[string]ProxyProbeResult, jumps []JumpRouteCandidate) (ProxyRouteDecision, bool) {
	var best *ProxyRouteDecision
	for _, endpoint := range proxy.AlternateEndpoints {
		probe, exists := probes[endpoint.ID]
		if !exists || !probe.OK {
			continue
		}
		kind, cost := singleProbeMetric(probe)
		caPEM := endpoint.CAPEM
		if caPEM == "" {
			caPEM = proxy.CAPEM
		}
		candidate := ProxyRouteDecision{
			Reason:             "auto_failover",
			SelectedEndpointID: endpoint.ID,
			SelectedName:       endpointDisplayName(endpoint),
			Protocol:           endpoint.Protocol,
			Host:               endpoint.Host,
			Port:               endpoint.Port,
			CAPEM:              caPEM,
			HasMetrics:         true,
			MetricKind:         kind,
			SelectedMs:         cost,
			SelectedOK:         true,
		}
		if best == nil || isBetterRouteCandidate(candidate, *best) {
			copied := candidate
			best = &copied
		}
	}
	for _, jump := range jumps {
		if !jump.OK || jump.JumpNodeID == "" || jump.JumpAddress == "" || jump.NodeToJumpMs <= 0 || jump.JumpToProxyMs <= 0 {
			continue
		}
		host, portText, err := net.SplitHostPort(jump.JumpAddress)
		port, portErr := strconv.Atoi(portText)
		if err != nil || portErr != nil {
			continue
		}
		label := jump.JumpNodeName
		if label == "" {
			label = jump.JumpNodeID
		}
		candidate := ProxyRouteDecision{
			Reason:             "auto_failover",
			SelectedEndpointID: "jump:" + jump.JumpNodeID,
			SelectedName:       "跳板 " + label,
			Protocol:           "https",
			Host:               host,
			Port:               port,
			HasMetrics:         true,
			MetricKind:         "dial",
			SelectedMs:         jump.NodeToJumpMs + jump.JumpToProxyMs,
			SelectedOK:         true,
			JumpNodeID:         jump.JumpNodeID,
		}
		if best == nil || isBetterRouteCandidate(candidate, *best) {
			copied := candidate
			best = &copied
		}
	}
	if best == nil {
		return ProxyRouteDecision{}, false
	}
	return *best, true
}

func isBetterRouteCandidate(a, b ProxyRouteDecision) bool {
	if a.SelectedMs != b.SelectedMs {
		return a.SelectedMs < b.SelectedMs
	}
	if a.SavedMs != b.SavedMs {
		return a.SavedMs > b.SavedMs
	}
	return a.SelectedEndpointID < b.SelectedEndpointID
}

func nodeEndpointProbeMap(proxy StructuredProxy, nodeID string) map[string]ProxyProbeResult {
	result := make(map[string]ProxyProbeResult)
	for endpointID, probe := range proxy.EndpointProbes[nodeID] {
		result[endpointID] = probe
	}
	if _, exists := result[DefaultProxyEndpointID]; !exists {
		if probe, ok := proxy.NodeProbes[nodeID]; ok {
			result[DefaultProxyEndpointID] = probe
		}
	}
	return result
}

func singleProbeMetric(probe ProxyProbeResult) (string, int64) {
	if probe.DialMs > 0 {
		return "dial", probe.DialMs
	}
	return "latency", probe.LatencyMs
}

func normalizeProxyRouteMode(mode string) string {
	if strings.TrimSpace(mode) == ProxyRouteDirectOnly {
		return ProxyRouteDirectOnly
	}
	return ProxyRouteAuto
}

func endpointDisplayName(endpoint ProxyEndpoint) string {
	if strings.TrimSpace(endpoint.Name) != "" {
		return strings.TrimSpace(endpoint.Name)
	}
	return net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port))
}

func formatProxyRouteSummary(decision ProxyRouteDecision) string {
	if decision.Reason == ProxyRouteDirectOnly {
		if !decision.HasMetrics {
			return "强制默认入口（待测速）"
		}
		if !decision.SelectedOK {
			return "强制默认入口（最近测通失败）"
		}
		return fmt.Sprintf("强制默认入口 · %d ms", decision.SelectedMs)
	}
	if decision.Reason == "pinned_jump" {
		if !decision.HasMetrics {
			return fmt.Sprintf("指定跳板 · %s（待测速）", decision.SelectedName)
		}
		if decision.SavedMs > 0 {
			return fmt.Sprintf("指定跳板 · %s %d ms（较默认省 %d ms）", decision.SelectedName, decision.SelectedMs, decision.SavedMs)
		}
		if decision.DefaultOK && decision.DefaultMs > 0 {
			return fmt.Sprintf("指定跳板 · %s %d ms（默认直连 %d ms）", decision.SelectedName, decision.SelectedMs, decision.DefaultMs)
		}
		return fmt.Sprintf("指定跳板 · %s %d ms", decision.SelectedName, decision.SelectedMs)
	}
	if decision.Reason == "auto_failover" {
		return fmt.Sprintf("自动容灾 · %s %d ms（默认入口不可达）", decision.SelectedName, decision.SelectedMs)
	}
	if decision.Reason == "auto_alternate" || decision.Reason == "auto_jump" {
		return fmt.Sprintf("自动选路 · %s %d ms（较默认省 %d ms）", decision.SelectedName, decision.SelectedMs, decision.SavedMs)
	}
	if !decision.HasMetrics {
		return "自动选路 · 默认入口（待测速）"
	}
	if !decision.SelectedOK {
		return "自动选路 · 默认入口（最近测通失败）"
	}
	return fmt.Sprintf("自动选路 · 默认入口 %d ms", decision.SelectedMs)
}
