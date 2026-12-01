package center

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"browser-platform/v3/internal/nodedns"
	"browser-platform/v3/internal/sqlstore"
)

const nodeDNSConfigSetting = "node_dns_config_json"

const (
	DirectModeManual         = "manual"
	DirectModeManagedCaddy   = "managed_caddy"
	DirectModeManagedBuiltin = "managed_builtin"
	DefaultManagedTLSPort    = 28443
)

type NodeDNSConfig struct {
	Enabled          bool   `json:"enabled"`
	Zone             string `json:"zone"`
	NSHost           string `json:"ns_host"`
	NSIPv4           string `json:"ns_ipv4,omitempty"`
	NSIPv6           string `json:"ns_ipv6,omitempty"`
	ACMEDirectoryURL string `json:"acme_directory_url,omitempty"`
	ACMEEmail        string `json:"acme_email,omitempty"`
}

type ManagedTLSConfig struct {
	Host         string `json:"host,omitempty"`
	DirectoryURL string `json:"directory_url,omitempty"`
	Email        string `json:"email,omitempty"`
}

func (s *Server) GetNodeDNSConfig() NodeDNSConfig {
	encoded, err := s.store.GetSetting(nodeDNSConfigSetting)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeDNSConfig{}
	}
	if err != nil {
		return NodeDNSConfig{}
	}
	var cfg NodeDNSConfig
	_ = json.Unmarshal([]byte(encoded), &cfg)
	return cfg
}

func (s *Server) SaveNodeDNSConfig(cfg NodeDNSConfig) error {
	cfg.Zone = strings.TrimSpace(cfg.Zone)
	cfg.NSHost = strings.TrimSpace(cfg.NSHost)
	cfg.NSIPv4 = strings.TrimSpace(cfg.NSIPv4)
	cfg.NSIPv6 = strings.TrimSpace(cfg.NSIPv6)
	cfg.ACMEDirectoryURL = strings.TrimSpace(cfg.ACMEDirectoryURL)
	cfg.ACMEEmail = strings.TrimSpace(cfg.ACMEEmail)
	if cfg.Enabled {
		zone, err := nodedns.NormalizeZone(cfg.Zone)
		if err != nil {
			return err
		}
		host, err := nodedns.NormalizeHost(cfg.NSHost)
		if err != nil {
			return err
		}
		cfg.Zone = zone
		cfg.NSHost = host
		cfg.NSIPv4, err = normalizePublicIP(cfg.NSIPv4, true)
		if err != nil {
			return err
		}
		cfg.NSIPv6, err = normalizePublicIP(cfg.NSIPv6, false)
		if err != nil {
			return err
		}
		cfg.ACMEDirectoryURL = strings.TrimSpace(cfg.ACMEDirectoryURL)
		if cfg.ACMEDirectoryURL != "" {
			directory, err := url.Parse(cfg.ACMEDirectoryURL)
			if err != nil || (!strings.EqualFold(directory.Scheme, "http") && !strings.EqualFold(directory.Scheme, "https")) || directory.Host == "" {
				return errors.New("invalid ACME directory URL")
			}
		}
		cfg.ACMEEmail = strings.TrimSpace(cfg.ACMEEmail)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := s.store.SetSetting(nodeDNSConfigSetting, string(encoded)); err != nil {
		return err
	}
	if err := s.reconcileAllNodeDNS(); err != nil {
		return err
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return err
	}
	for _, node := range nodes {
		settings, err := s.NodeDirectConfig(node.ID)
		if err != nil {
			return err
		}
		if settings.DirectMode != DirectModeManagedCaddy && settings.DirectMode != DirectModeManagedBuiltin {
			continue
		}
		if !s.HasNodeTunnel(node.ID) {
			continue
		}
		if err := s.syncNodeDefaultsAndDirect(node.ID, settings, nodeRemoteIP(node)); err != nil {
			return err
		}
	}
	return nil
}

func normalizePublicIP(raw string, ipv4 bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	address, err := netip.ParseAddr(raw)
	if err != nil || address.Is4() != ipv4 || !nodedns.IsPublicUnicast(address) {
		return "", errors.New("invalid public IP address")
	}
	return address.String(), nil
}

func (s *Server) EffectiveNodeDNSLabel(nodeID string, settings NodeDirectSettings) string {
	if settings.DNSLabel != "" {
		return settings.DNSLabel
	}
	return nodedns.DefaultNodeLabel(nodeID)
}

func (s *Server) ResolveNodeDirect(nodeID string, settings NodeDirectSettings, observedRemoteIP string) (directOrigin, fqdn string, ipv4, ipv6 netip.Addr, tlsCfg ManagedTLSConfig) {
	mode := settings.DirectMode
	if mode == "" {
		mode = DirectModeManual
	}
	if mode == DirectModeManual {
		return settings.DirectOrigin, "", netip.Addr{}, netip.Addr{}, ManagedTLSConfig{}
	}
	dnsCfg := s.GetNodeDNSConfig()
	if !dnsCfg.Enabled || dnsCfg.Zone == "" {
		return "", "", netip.Addr{}, netip.Addr{}, ManagedTLSConfig{}
	}
	label := s.EffectiveNodeDNSLabel(nodeID, settings)
	fqdn = label + "." + dnsCfg.Zone
	if settings.PublicIPv4 != "" {
		ipv4, _ = netip.ParseAddr(settings.PublicIPv4)
	}
	if settings.PublicIPv6 != "" {
		ipv6, _ = netip.ParseAddr(settings.PublicIPv6)
	}
	observed, err := netip.ParseAddr(strings.TrimSpace(observedRemoteIP))
	if err == nil && nodedns.IsPublicUnicast(observed) {
		observed = observed.Unmap()
		if observed.Is4() && !ipv4.IsValid() {
			ipv4 = observed
		}
		if observed.Is6() && !ipv6.IsValid() {
			ipv6 = observed
		}
	}
	directOrigin = "https://" + fqdn
	if mode == DirectModeManagedBuiltin {
		tlsCfg = ManagedTLSConfig{Host: fqdn, DirectoryURL: dnsCfg.ACMEDirectoryURL, Email: dnsCfg.ACMEEmail}
		port := settings.TLSPort
		if port == 0 {
			port = DefaultManagedTLSPort
		}
		if port != 443 {
			directOrigin += ":" + strconv.Itoa(port)
		}
	}
	return directOrigin, fqdn, ipv4, ipv6, tlsCfg
}

func (s *Server) syncNodeDNSRecord(nodeID, observedRemoteIP string) error {
	settings, err := s.NodeDirectConfig(nodeID)
	if err != nil {
		return err
	}
	label := s.EffectiveNodeDNSLabel(nodeID, settings)
	if settings.DirectMode != DirectModeManagedCaddy && settings.DirectMode != DirectModeManagedBuiltin {
		return s.dnsPublisher.DeleteNode(label)
	}
	_, _, ipv4, ipv6, _ := s.ResolveNodeDirect(nodeID, settings, observedRemoteIP)
	if !ipv4.IsValid() && !ipv6.IsValid() {
		return s.dnsPublisher.DeleteNode(label)
	}
	return s.dnsPublisher.UpsertNode(nodedns.NodeRecord{Label: label, IPv4: ipv4, IPv6: ipv6})
}

func (s *Server) reconcileAllNodeDNS() error {
	cfg := s.GetNodeDNSConfig()
	zone := nodedns.ZoneConfig{}
	if cfg.Enabled {
		zone = nodedns.ZoneConfig{Zone: cfg.Zone, NSHost: cfg.NSHost}
		if cfg.NSIPv4 != "" {
			zone.NSIPv4, _ = netip.ParseAddr(cfg.NSIPv4)
		}
		if cfg.NSIPv6 != "" {
			zone.NSIPv6, _ = netip.ParseAddr(cfg.NSIPv6)
		}
	}
	if err := s.dnsPublisher.SyncZone(zone); err != nil {
		return err
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		return err
	}
	for _, node := range nodes {
		settings, err := s.NodeDirectConfig(node.ID)
		if err != nil {
			return err
		}
		if err := s.dnsPublisher.DeleteNode(s.EffectiveNodeDNSLabel(node.ID, settings)); err != nil {
			return err
		}
	}
	for _, node := range nodes {
		settings, err := s.NodeDirectConfig(node.ID)
		if err != nil {
			return err
		}
		if settings.DirectMode != DirectModeManagedCaddy && settings.DirectMode != DirectModeManagedBuiltin {
			continue
		}
		directOrigin, _, _, _, _ := s.ResolveNodeDirect(node.ID, settings, nodeRemoteIP(node))
		if settings.DirectOrigin != directOrigin {
			settings.DirectOrigin = directOrigin
			if err := s.persistNodeDirectSettings(node.ID, settings); err != nil {
				return err
			}
		}
		if err := s.syncNodeDNSRecord(node.ID, nodeRemoteIP(node)); err != nil {
			return err
		}
	}
	return nil
}

func nodeRemoteIP(node sqlstore.CenterNodeRecord) string {
	var capabilities struct {
		RemoteIP string `json:"remote_ip"`
	}
	_ = json.Unmarshal([]byte(node.CapabilitiesJSON), &capabilities)
	return capabilities.RemoteIP
}

func (s *Server) handleNodeACMEDNS01(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, _, err := s.verifyNode(r, nodeID); err != nil {
		http.Error(w, "node certificate rejected", http.StatusUnauthorized)
		return
	}
	var request struct {
		Action string `json:"action"`
		FQDN   string `json:"fqdn"`
		Value  string `json:"value"`
	}
	if err := decodeJSON(w, r, &request, 4<<10); err != nil {
		http.Error(w, "invalid DNS-01 request", http.StatusBadRequest)
		return
	}
	dnsCfg := s.GetNodeDNSConfig()
	if !dnsCfg.Enabled || dnsCfg.Zone == "" {
		http.Error(w, "managed DNS is disabled", http.StatusForbidden)
		return
	}
	settings, err := s.NodeDirectConfig(nodeID)
	if err != nil {
		http.Error(w, "node settings unavailable", http.StatusInternalServerError)
		return
	}
	if settings.DirectMode != DirectModeManagedBuiltin {
		http.Error(w, "DNS-01 is not enabled for this node", http.StatusForbidden)
		return
	}
	label := s.EffectiveNodeDNSLabel(nodeID, settings)
	allowedFQDN := label + "." + dnsCfg.Zone
	request.FQDN = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(request.FQDN)), ".")
	if request.FQDN != allowedFQDN {
		http.Error(w, "DNS-01 name is outside this node", http.StatusForbidden)
		return
	}
	if !nodedns.ValidDNS01Value(request.Value) {
		http.Error(w, "invalid DNS-01 value", http.StatusBadRequest)
		return
	}
	if request.Action == "present" {
		err = s.dnsPublisher.SetACMETXT(label, request.Value, 5*time.Minute)
	}
	if request.Action == "cleanup" {
		err = s.dnsPublisher.ClearACMETXT(label, request.Value)
	}
	if request.Action != "present" && request.Action != "cleanup" {
		http.Error(w, "invalid DNS-01 action", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "DNS-01 update failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
