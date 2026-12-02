package nodedns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

type ZoneConfig struct {
	Zone   string
	NSHost string
	NSIPv4 netip.Addr
	NSIPv6 netip.Addr
	TTL    uint32
}

type NodeRecord struct {
	Label string
	IPv4  netip.Addr
	IPv6  netip.Addr
}

type Provider interface {
	Zone() ZoneConfig
	Serial() uint32
	LookupNode(label string) (NodeRecord, bool)
	LookupACMETXT(label string) []string
}

type Publisher interface {
	SyncZone(cfg ZoneConfig) error
	UpsertNode(rec NodeRecord) error
	DeleteNode(label string) error
	SetACMETXT(label, value string, ttl time.Duration) error
	ClearACMETXT(label, value string) error
}

func NormalizeZone(raw string) (string, error) {
	return normalizeDomain(raw)
}

func NormalizeHost(raw string) (string, error) {
	return normalizeDomain(raw)
}

func normalizeDomain(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimSuffix(value, ".")
	if len(value) == 0 || len(value) > 200 {
		return "", errInvalidDomain
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return "", errInvalidDomain
	}
	for _, label := range labels {
		if !validLabel(label) {
			return "", errInvalidDomain
		}
	}
	return value, nil
}

func NormalizeLabel(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "_acme-challenge" || !validLabel(value) {
		return "", errInvalidLabel
	}
	return value, nil
}

func validLabel(value string) bool {
	if len(value) == 0 || len(value) > 63 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for i := 0; i < len(value); i++ {
		char := value[i]
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func DefaultNodeLabel(nodeID string) string {
	var label strings.Builder
	label.Grow(8)
	for i := 0; i < len(nodeID) && label.Len() < 8; i++ {
		char := nodeID[i]
		if char >= 'A' && char <= 'Z' {
			char += 'a' - 'A'
		}
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' {
			label.WriteByte(char)
		}
	}
	if label.Len() == 0 {
		return "n-node"
	}
	return "n-" + label.String()
}

func IsPublicUnicast(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if !addr.Is4() {
		return true
	}
	for _, prefix := range publicIPv4Exclusions {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

var publicIPv4Exclusions = [...]netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
}

func ValidDNS01Value(value string) bool {
	if len(value) != 43 {
		return false
	}
	for i := 0; i < len(value); i++ {
		char := value[i]
		if char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

type txtEntry struct {
	value   string
	expires time.Time
}

type MemoryStore struct {
	mu     sync.RWMutex
	zone   ZoneConfig
	serial uint32
	nodes  map[string]NodeRecord
	txt    map[string][]txtEntry
	now    func() time.Time
}

func NewMemoryStore() *MemoryStore {
	return NewMemoryStoreWithClock(time.Now)
}

func NewMemoryStoreWithClock(now func() time.Time) *MemoryStore {
	return &MemoryStore{
		nodes: make(map[string]NodeRecord),
		txt:   make(map[string][]txtEntry),
		now:   now,
	}
}

func (s *MemoryStore) Zone() ZoneConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.zone
}

func (s *MemoryStore) Serial() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.serial
}

func (s *MemoryStore) LookupNode(label string) (NodeRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.nodes[label]
	return record, ok
}

func (s *MemoryStore) LookupACMETXT(label string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	values := make([]string, 0, len(s.txt[label]))
	for _, entry := range s.txt[label] {
		if entry.expires.After(now) {
			values = append(values, entry.value)
		}
	}
	sort.Strings(values)
	return values
}

func (s *MemoryStore) SyncZone(cfg ZoneConfig) error {
	if cfg.Zone == "" {
		s.mu.Lock()
		s.zone = ZoneConfig{}
		s.serial++
		s.mu.Unlock()
		return nil
	}
	zone, err := NormalizeZone(cfg.Zone)
	if err != nil {
		return err
	}
	host, err := NormalizeHost(cfg.NSHost)
	if err != nil {
		return err
	}
	if cfg.NSIPv4.IsValid() && (!cfg.NSIPv4.Is4() || !IsPublicUnicast(cfg.NSIPv4)) {
		return errInvalidAddress
	}
	if cfg.NSIPv6.IsValid() && (!cfg.NSIPv6.Is6() || !IsPublicUnicast(cfg.NSIPv6)) {
		return errInvalidAddress
	}
	if cfg.TTL == 0 {
		cfg.TTL = 60
	}
	cfg.Zone = zone
	cfg.NSHost = host
	s.mu.Lock()
	s.zone = cfg
	s.serial++
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) UpsertNode(rec NodeRecord) error {
	label, err := NormalizeLabel(rec.Label)
	if err != nil {
		return err
	}
	if rec.IPv4.IsValid() && (!rec.IPv4.Is4() || !IsPublicUnicast(rec.IPv4)) {
		return errInvalidAddress
	}
	if rec.IPv6.IsValid() && (!rec.IPv6.Is6() || !IsPublicUnicast(rec.IPv6)) {
		return errInvalidAddress
	}
	if !rec.IPv4.IsValid() && !rec.IPv6.IsValid() {
		return errNoNodeAddress
	}
	rec.Label = label
	s.mu.Lock()
	s.nodes[label] = rec
	s.serial++
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) DeleteNode(label string) error {
	normalized, err := NormalizeLabel(label)
	if err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.nodes, normalized)
	s.serial++
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) SetACMETXT(label, value string, ttl time.Duration) error {
	normalized, err := NormalizeLabel(label)
	if err != nil {
		return err
	}
	if !ValidDNS01Value(value) {
		return errInvalidDNS01Value
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	now := s.now()
	expires := now.Add(ttl)
	s.mu.Lock()
	entries := s.txt[normalized]
	active := entries[:0]
	for _, entry := range entries {
		if entry.expires.After(now) {
			active = append(active, entry)
		}
	}
	entries = active
	for i := range entries {
		if entries[i].value == value {
			entries[i].expires = expires
			s.txt[normalized] = entries
			s.mu.Unlock()
			return nil
		}
	}
	if len(entries) == 8 {
		oldest := 0
		for i := 1; i < len(entries); i++ {
			if entries[i].expires.Before(entries[oldest].expires) {
				oldest = i
			}
		}
		entries = append(entries[:oldest], entries[oldest+1:]...)
	}
	s.txt[normalized] = append(entries, txtEntry{value: value, expires: expires})
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) ClearACMETXT(label, value string) error {
	normalized, err := NormalizeLabel(label)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if value == "" {
		delete(s.txt, normalized)
		s.mu.Unlock()
		return nil
	}
	entries := s.txt[normalized]
	kept := entries[:0]
	for _, entry := range entries {
		if entry.value != value {
			kept = append(kept, entry)
		}
	}
	if len(kept) == 0 {
		delete(s.txt, normalized)
		s.mu.Unlock()
		return nil
	}
	s.txt[normalized] = kept
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) ListNodes() []NodeRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nodes := make([]NodeRecord, 0, len(s.nodes))
	for _, record := range s.nodes {
		nodes = append(nodes, record)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Label < nodes[j].Label })
	return nodes
}

var (
	errInvalidDomain     = errors.New("invalid DNS domain")
	errInvalidLabel      = errors.New("invalid DNS label")
	errInvalidAddress    = errors.New("invalid public IP address")
	errNoNodeAddress     = errors.New("node requires at least one public IP address")
	errInvalidDNS01Value = errors.New("invalid DNS-01 value")
)

type Server struct {
	provider    Provider
	maxTCPConns int
}

const (
	maxTCPConnections     = 128
	maxTCPRequestsPerConn = 32
)

func NewServer(provider Provider) *Server {
	return &Server{provider: provider}
}

func (s *Server) tcpConnectionLimit() int {
	if s.maxTCPConns <= 0 {
		return maxTCPConnections
	}
	return s.maxTCPConns
}

func (s *Server) Serve(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	return s.ServeConns(ctx, pc, ln)
}

func (s *Server) ServeConns(ctx context.Context, pc net.PacketConn, ln net.Listener) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	go func() { results <- s.serveUDP(runCtx, pc) }()
	go func() { results <- s.serveTCP(runCtx, ln) }()
	var firstErr error
	received := 0
	select {
	case <-ctx.Done():
	case firstErr = <-results:
		received = 1
	}
	cancel()
	pc.Close()
	ln.Close()
	for received < 2 {
		err := <-results
		received++
		if firstErr == nil && err != nil && ctx.Err() == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) error {
	buffer := make([]byte, 65535)
	for {
		n, remote, err := pc.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		response, ok := s.HandlePacket(buffer[:n], true)
		if !ok {
			continue
		}
		if _, err := pc.WriteTo(response, remote); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
	}
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) error {
	var connections sync.Mutex
	active := make(map[net.Conn]struct{})
	var handlers sync.WaitGroup
	defer func() {
		connections.Lock()
		for conn := range active {
			conn.Close()
		}
		connections.Unlock()
		handlers.Wait()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		connections.Lock()
		if len(active) >= s.tcpConnectionLimit() {
			connections.Unlock()
			conn.Close()
			continue
		}
		active[conn] = struct{}{}
		connections.Unlock()
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			defer conn.Close()
			s.handleTCPConn(ctx, conn)
			connections.Lock()
			delete(active, conn)
			connections.Unlock()
		}()
	}
}

func (s *Server) handleTCPConn(ctx context.Context, conn net.Conn) {
	var length [2]byte
	for range maxTCPRequestsPerConn {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(length[:]))
		if n > 4096 {
			return
		}
		query := make([]byte, n)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		response, ok := s.HandlePacket(query, false)
		if !ok {
			continue
		}
		frame := make([]byte, 2+len(response))
		binary.BigEndian.PutUint16(frame, uint16(len(response)))
		copy(frame[2:], response)
		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(conn, bytes.NewReader(frame)); err != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Server) HandlePacket(query []byte, udp bool) ([]byte, bool) {
	if len(query) < 12 || binary.BigEndian.Uint16(query[2:4])&0x8000 != 0 {
		return nil, false
	}
	header := make([]byte, 12)
	copy(header[:2], query[:2])
	queryFlags := binary.BigEndian.Uint16(query[2:4])
	flags := uint16(0x8000) | queryFlags&0x7800 | queryFlags&0x0100
	if queryFlags&0x7800 != 0 {
		return dnsResponse(header, flags|4, nil, nil, nil, nil), true
	}
	if binary.BigEndian.Uint16(query[4:6]) != 1 {
		return dnsResponse(header, flags|1, nil, nil, nil, nil), true
	}
	labels, consumed, ok := parseName(query, 12)
	questionEnd := 12 + consumed
	if !ok || questionEnd+4 > len(query) {
		return dnsResponse(header, flags|1, nil, nil, nil, nil), true
	}
	nameParts := make([]string, len(labels))
	for i, label := range labels {
		for j, char := range label {
			if char >= 'A' && char <= 'Z' {
				label[j] = char + 'a' - 'A'
			}
		}
		nameParts[i] = string(label)
	}
	name := strings.Join(nameParts, ".")
	questionEnd += 4
	question := append([]byte(nil), query[12:questionEnd]...)
	qtype := binary.BigEndian.Uint16(query[questionEnd-4 : questionEnd-2])
	qclass := binary.BigEndian.Uint16(query[questionEnd-2 : questionEnd])
	hadOPT, ok := parseQueryRecords(query, questionEnd)
	if !ok {
		return dnsResponse(header, flags|1, question, nil, nil, nil), true
	}
	return s.answer(header, flags, question, name, qtype, qclass, hadOPT, udp)
}

func (s *Server) answer(header []byte, flags uint16, question []byte, qname string, qtype, qclass uint16, hadOPT, udp bool) ([]byte, bool) {
	zone := s.provider.Zone()
	if zone.TTL == 0 {
		zone.TTL = 60
	}
	if zone.Zone == "" || qname != zone.Zone && !strings.HasSuffix(qname, "."+zone.Zone) {
		return finishResponse(header, flags|5, question, nil, nil, nil, hadOPT, udp), true
	}
	flags |= 0x0400
	if qclass != 1 && qclass != 255 {
		return finishResponse(header, flags|5, question, nil, nil, nil, hadOPT, udp), true
	}
	soa := soaRecord(zone, s.provider.Serial())
	if qname == zone.Zone {
		if qtype == 6 {
			return finishResponse(header, flags, question, [][]byte{soa}, nil, nil, hadOPT, udp), true
		}
		if qtype == 2 {
			answers := [][]byte{resourceRecord(zone.Zone, 2, zone.TTL, encodeName(zone.NSHost))}
			additional := make([][]byte, 0, 2)
			if zone.NSHost == zone.Zone || strings.HasSuffix(zone.NSHost, "."+zone.Zone) {
				if zone.NSIPv4.IsValid() && zone.NSIPv4.Is4() {
					address := zone.NSIPv4.As4()
					additional = append(additional, resourceRecord(zone.NSHost, 1, zone.TTL, address[:]))
				}
				if zone.NSIPv6.IsValid() && zone.NSIPv6.Is6() {
					address := zone.NSIPv6.As16()
					additional = append(additional, resourceRecord(zone.NSHost, 28, zone.TTL, address[:]))
				}
			}
			return finishResponse(header, flags, question, answers, nil, additional, hadOPT, udp), true
		}
		return finishResponse(header, flags, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
	}
	if qname == zone.NSHost && (zone.NSIPv4.IsValid() || zone.NSIPv6.IsValid()) {
		if qtype == 1 && zone.NSIPv4.IsValid() && zone.NSIPv4.Is4() {
			address := zone.NSIPv4.As4()
			return finishResponse(header, flags, question, [][]byte{resourceRecord(qname, 1, zone.TTL, address[:])}, nil, nil, hadOPT, udp), true
		}
		if qtype == 28 && zone.NSIPv6.IsValid() && zone.NSIPv6.Is6() {
			address := zone.NSIPv6.As16()
			return finishResponse(header, flags, question, [][]byte{resourceRecord(qname, 28, zone.TTL, address[:])}, nil, nil, hadOPT, udp), true
		}
		return finishResponse(header, flags, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
	}
	child := strings.TrimSuffix(qname, "."+zone.Zone)
	if strings.HasPrefix(child, "_acme-challenge.") {
		label := strings.TrimPrefix(child, "_acme-challenge.")
		if strings.Contains(label, ".") || !validLabel(label) {
			return finishResponse(header, flags|3, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
		}
		values := s.provider.LookupACMETXT(label)
		if len(values) == 0 {
			return finishResponse(header, flags|3, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
		}
		if qtype != 16 {
			return finishResponse(header, flags, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
		}
		answers := make([][]byte, 0, len(values))
		for _, value := range values {
			if len(value) > 255 {
				continue
			}
			data := append([]byte{byte(len(value))}, []byte(value)...)
			answers = append(answers, resourceRecord(qname, 16, 30, data))
		}
		if len(answers) == 0 {
			return finishResponse(header, flags, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
		}
		return finishResponse(header, flags, question, answers, nil, nil, hadOPT, udp), true
	}
	if strings.Contains(child, ".") || !validLabel(child) {
		return finishResponse(header, flags|3, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
	}
	record, found := s.provider.LookupNode(child)
	if !found {
		return finishResponse(header, flags|3, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
	}
	if qtype == 1 && record.IPv4.IsValid() && record.IPv4.Is4() {
		address := record.IPv4.As4()
		return finishResponse(header, flags, question, [][]byte{resourceRecord(qname, 1, zone.TTL, address[:])}, nil, nil, hadOPT, udp), true
	}
	if qtype == 28 && record.IPv6.IsValid() && record.IPv6.Is6() {
		address := record.IPv6.As16()
		return finishResponse(header, flags, question, [][]byte{resourceRecord(qname, 28, zone.TTL, address[:])}, nil, nil, hadOPT, udp), true
	}
	return finishResponse(header, flags, question, nil, [][]byte{soa}, nil, hadOPT, udp), true
}

func parseName(message []byte, offset int) ([][]byte, int, bool) {
	labels := make([][]byte, 0, 4)
	position := offset
	consumed := 0
	jumped := false
	visited := make(map[int]struct{})
	total := 1
	for {
		if position >= len(message) {
			return nil, 0, false
		}
		length := int(message[position])
		if length&0xc0 == 0xc0 {
			if position+1 >= len(message) {
				return nil, 0, false
			}
			pointer := (length&0x3f)<<8 | int(message[position+1])
			if pointer >= len(message) {
				return nil, 0, false
			}
			if _, ok := visited[pointer]; ok {
				return nil, 0, false
			}
			visited[pointer] = struct{}{}
			if !jumped {
				consumed += 2
			}
			jumped = true
			position = pointer
			continue
		}
		if length&0xc0 != 0 {
			return nil, 0, false
		}
		position++
		if !jumped {
			consumed++
		}
		if length == 0 {
			return labels, consumed, total <= 255
		}
		if position+length > len(message) {
			return nil, 0, false
		}
		total += length + 1
		if total > 255 {
			return nil, 0, false
		}
		labels = append(labels, append([]byte(nil), message[position:position+length]...))
		position += length
		if !jumped {
			consumed += length
		}
	}
}

func parseQueryRecords(message []byte, offset int) (bool, bool) {
	answerCount := int(binary.BigEndian.Uint16(message[6:8]))
	authorityCount := int(binary.BigEndian.Uint16(message[8:10]))
	additionalCount := int(binary.BigEndian.Uint16(message[10:12]))
	for i := 0; i < answerCount+authorityCount; i++ {
		var ok bool
		offset, _, _, ok = parseResourceRecord(message, offset)
		if !ok {
			return false, false
		}
	}
	hadOPT := false
	for i := 0; i < additionalCount; i++ {
		var ok bool
		var recordType uint16
		var rdata []byte
		offset, recordType, rdata, ok = parseResourceRecord(message, offset)
		if !ok {
			return false, false
		}
		if recordType != 41 {
			continue
		}
		hadOPT = true
		for len(rdata) > 0 {
			if len(rdata) < 4 {
				return false, false
			}
			length := int(binary.BigEndian.Uint16(rdata[2:4]))
			if len(rdata) < 4+length {
				return false, false
			}
			rdata = rdata[4+length:]
		}
	}
	return hadOPT, offset == len(message)
}

func parseResourceRecord(message []byte, offset int) (int, uint16, []byte, bool) {
	_, consumed, ok := parseName(message, offset)
	if !ok {
		return 0, 0, nil, false
	}
	offset += consumed
	if offset+10 > len(message) {
		return 0, 0, nil, false
	}
	recordType := binary.BigEndian.Uint16(message[offset : offset+2])
	rdataLength := int(binary.BigEndian.Uint16(message[offset+8 : offset+10]))
	rdataStart := offset + 10
	if rdataStart+rdataLength > len(message) {
		return 0, 0, nil, false
	}
	return rdataStart + rdataLength, recordType, message[rdataStart : rdataStart+rdataLength], true
}

func soaRecord(zone ZoneConfig, serial uint32) []byte {
	rdata := encodeName(zone.NSHost)
	rdata = append(rdata, encodeName("hostmaster."+zone.Zone)...)
	var fields [20]byte
	binary.BigEndian.PutUint32(fields[0:4], serial)
	binary.BigEndian.PutUint32(fields[4:8], 300)
	binary.BigEndian.PutUint32(fields[8:12], 60)
	binary.BigEndian.PutUint32(fields[12:16], 86400)
	binary.BigEndian.PutUint32(fields[16:20], 60)
	rdata = append(rdata, fields[:]...)
	return resourceRecord(zone.Zone, 6, zone.TTL, rdata)
}

func encodeName(name string) []byte {
	encoded := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		encoded = append(encoded, byte(len(label)))
		encoded = append(encoded, label...)
	}
	return append(encoded, 0)
}

func resourceRecord(name string, recordType uint16, ttl uint32, data []byte) []byte {
	encoded := encodeName(name)
	start := len(encoded)
	encoded = append(encoded, make([]byte, 10+len(data))...)
	binary.BigEndian.PutUint16(encoded[start:start+2], recordType)
	binary.BigEndian.PutUint16(encoded[start+2:start+4], 1)
	binary.BigEndian.PutUint32(encoded[start+4:start+8], ttl)
	binary.BigEndian.PutUint16(encoded[start+8:start+10], uint16(len(data)))
	copy(encoded[start+10:], data)
	return encoded
}

func dnsResponse(header []byte, flags uint16, question []byte, answers, authority, additional [][]byte) []byte {
	return finishResponse(header, flags, question, answers, authority, additional, false, false)
}

func finishResponse(header []byte, flags uint16, question []byte, answers, authority, additional [][]byte, hadOPT, udp bool) []byte {
	response := append([]byte(nil), header...)
	response = append(response, question...)
	answerStart := len(response)
	appendRecords := func(records [][]byte) {
		for _, record := range records {
			response = append(response, record...)
		}
	}
	appendRecords(answers)
	appendRecords(authority)
	appendRecords(additional)
	if hadOPT {
		response = append(response, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	}
	answerCount := len(answers)
	authorityCount := len(authority)
	additionalCount := len(additional)
	if hadOPT {
		additionalCount++
	}
	if udp {
		limit := 512
		if hadOPT {
			limit = 1232
		}
		if len(response) > limit {
			response = response[:answerStart]
			flags |= 0x0200
			answerCount = 0
			authorityCount = 0
			additionalCount = 0
			if hadOPT && len(response)+11 <= limit {
				response = append(response, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
				additionalCount = 1
			}
		}
	}
	binary.BigEndian.PutUint16(response[2:4], flags)
	questionCount := uint16(0)
	if len(question) > 0 {
		questionCount = 1
	}
	binary.BigEndian.PutUint16(response[4:6], questionCount)
	binary.BigEndian.PutUint16(response[6:8], uint16(answerCount))
	binary.BigEndian.PutUint16(response[8:10], uint16(authorityCount))
	binary.BigEndian.PutUint16(response[10:12], uint16(additionalCount))
	return response
}

var _ Provider = (*MemoryStore)(nil)
var _ Publisher = (*MemoryStore)(nil)
