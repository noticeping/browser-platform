package nodedns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeNames(t *testing.T) {
	zone, err := NormalizeZone("  ExAmPlE.CoM.  ")
	if err != nil || zone != "example.com" {
		t.Fatalf("NormalizeZone() = %q, %v", zone, err)
	}
	host, err := NormalizeHost(" NS1.Example.Com. ")
	if err != nil || host != "ns1.example.com" {
		t.Fatalf("NormalizeHost() = %q, %v", host, err)
	}
	label, err := NormalizeLabel("  AbCd-123  ")
	if err != nil || label != "abcd-123" {
		t.Fatalf("NormalizeLabel() = %q, %v", label, err)
	}

	for _, raw := range []string{"", "example", ".example.com", "example..com", "-bad.example", "bad-.example", "bad_name.example", strings.Repeat("a", 64) + ".com", strings.Repeat("a", 201) + ".com"} {
		if _, err := NormalizeZone(raw); err == nil {
			t.Errorf("NormalizeZone(%q) accepted", raw)
		}
	}
	for _, raw := range []string{"", "localhost", "bad_name.example", "-ns.example.com", "ns-.example.com", strings.Repeat("a", 64) + ".example.com"} {
		if _, err := NormalizeHost(raw); err == nil {
			t.Errorf("NormalizeHost(%q) accepted", raw)
		}
	}
	for _, raw := range []string{"", "_acme-challenge", "bad.label", "-bad", "bad-", "bad_name", strings.Repeat("a", 64)} {
		if _, err := NormalizeLabel(raw); err == nil {
			t.Errorf("NormalizeLabel(%q) accepted", raw)
		}
	}
}

func TestDefaultNodeLabel(t *testing.T) {
	if got := DefaultNodeLabel("UUID-AbCd-1234-xyz"); got != "n-uuidabcd" {
		t.Fatalf("DefaultNodeLabel() = %q", got)
	}
	if got := DefaultNodeLabel("---___"); got != "n-node" {
		t.Fatalf("empty DefaultNodeLabel() = %q", got)
	}
}

func TestIsPublicUnicast(t *testing.T) {
	for _, raw := range []string{
		"127.0.0.1",
		"10.1.2.3",
		"100.64.0.1",
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.1",
		"0.1.2.3",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
	} {
		if IsPublicUnicast(netip.MustParseAddr(raw)) {
			t.Errorf("IsPublicUnicast(%s) = true", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !IsPublicUnicast(netip.MustParseAddr(raw)) {
			t.Errorf("IsPublicUnicast(%s) = false", raw)
		}
	}
	if IsPublicUnicast(netip.Addr{}) {
		t.Fatal("invalid address is public")
	}
}

func TestValidDNS01Value(t *testing.T) {
	if !ValidDNS01Value(strings.Repeat("a", 43)) || !ValidDNS01Value(strings.Repeat("a", 21)+"_-"+strings.Repeat("Z", 20)) {
		t.Fatal("valid base64url DNS-01 value rejected")
	}
	for _, value := range []string{strings.Repeat("a", 42), strings.Repeat("a", 44), strings.Repeat("a", 42) + "+", strings.Repeat("a", 42) + "/"} {
		if ValidDNS01Value(value) {
			t.Errorf("ValidDNS01Value(%q) = true", value)
		}
	}
}

func TestMemoryStoreZoneNodesAndTXT(t *testing.T) {
	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithClock(func() time.Time { return now })
	if err := store.SyncZone(ZoneConfig{Zone: "Example.COM.", NSHost: "NS1.Example.com"}); err != nil {
		t.Fatal(err)
	}
	if got := store.Zone(); got.Zone != "example.com" || got.NSHost != "ns1.example.com" || got.TTL != 60 || store.Serial() != 1 {
		t.Fatalf("zone = %+v, serial = %d", got, store.Serial())
	}
	if err := store.SyncZone(ZoneConfig{Zone: "bad", NSHost: "ns1.example.com"}); err == nil {
		t.Fatal("invalid zone accepted")
	}
	if err := store.SyncZone(ZoneConfig{Zone: "example.com", NSHost: "ns1.example.com", NSIPv4: netip.MustParseAddr("2606:4700:4700::1111")}); err == nil {
		t.Fatal("IPv6 address accepted as NS IPv4")
	}
	if err := store.SyncZone(ZoneConfig{Zone: "example.com", NSHost: "ns1.example.com", NSIPv6: netip.MustParseAddr("192.0.2.1")}); err == nil {
		t.Fatal("documentation address accepted as NS IPv6")
	}
	if store.Serial() != 1 {
		t.Fatalf("invalid zone changed serial to %d", store.Serial())
	}

	if err := store.UpsertNode(NodeRecord{Label: "N-Bbbb", IPv4: netip.MustParseAddr("8.8.8.8")}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNode(NodeRecord{Label: "n-aaaa", IPv6: netip.MustParseAddr("2606:4700:4700::1111")}); err != nil {
		t.Fatal(err)
	}
	if got := store.ListNodes(); len(got) != 2 || got[0].Label != "n-aaaa" || got[1].Label != "n-bbbb" {
		t.Fatalf("ListNodes() = %+v", got)
	}
	if _, ok := store.LookupNode("n-bbbb"); !ok {
		t.Fatal("normalized node lookup failed")
	}
	if err := store.UpsertNode(NodeRecord{Label: "empty"}); err == nil {
		t.Fatal("node without an address accepted")
	}
	if err := store.UpsertNode(NodeRecord{Label: "private", IPv4: netip.MustParseAddr("192.168.1.2")}); err == nil {
		t.Fatal("private address accepted")
	}

	values := []string{strings.Repeat("b", 43), strings.Repeat("a", 43)}
	for _, value := range values {
		if err := store.SetACMETXT("N-Bbbb", value, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetACMETXT("n-bbbb", values[0], 0); err != nil {
		t.Fatal(err)
	}
	if got := store.LookupACMETXT("n-bbbb"); !reflect.DeepEqual(got, []string{values[1], values[0]}) {
		t.Fatalf("LookupACMETXT() = %v", got)
	}
	now = now.Add(2 * time.Minute)
	if got := store.LookupACMETXT("n-bbbb"); !reflect.DeepEqual(got, []string{values[0]}) {
		t.Fatalf("TXT default TTL values = %v", got)
	}
	if err := store.ClearACMETXT("n-bbbb", values[0]); err != nil {
		t.Fatal(err)
	}
	if got := store.LookupACMETXT("n-bbbb"); len(got) != 0 {
		t.Fatalf("TXT after clear = %v", got)
	}
	if err := store.SetACMETXT("n-bbbb", values[0], time.Hour); err != nil {
		t.Fatal(err)
	}
	now = now.Add(16 * time.Minute)
	if got := store.LookupACMETXT("n-bbbb"); len(got) != 0 {
		t.Fatalf("TXT cap expiration values = %v", got)
	}
	if err := store.SetACMETXT("n-bbbb", "bad", time.Minute); err == nil {
		t.Fatal("invalid DNS-01 value accepted")
	}

	oldSerial := store.Serial()
	if err := store.DeleteNode(" N-Bbbb "); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.LookupNode("n-bbbb"); ok || store.Serial() != oldSerial+1 {
		t.Fatalf("DeleteNode failed, serial = %d", store.Serial())
	}
	if err := store.SyncZone(ZoneConfig{}); err != nil {
		t.Fatal(err)
	}
	if store.Zone() != (ZoneConfig{}) {
		t.Fatalf("cleared zone = %+v", store.Zone())
	}
}

func TestMemoryStoreTXTLimitAndClearAll(t *testing.T) {
	now := time.Now()
	store := NewMemoryStoreWithClock(func() time.Time { return now })
	for i := 0; i < 8; i++ {
		value := strings.Repeat(string(rune('a'+i)), 43)
		if err := store.SetACMETXT("node", value, time.Duration(i+1)*time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetACMETXT("node", strings.Repeat("z", 43), time.Minute); err != nil {
		t.Fatal(err)
	}
	values := store.LookupACMETXT("node")
	if len(values) != 8 {
		t.Fatalf("TXT count = %d, values = %v", len(values), values)
	}
	if slicesContain(values, strings.Repeat("a", 43)) || !slicesContain(values, strings.Repeat("z", 43)) {
		t.Fatalf("oldest value was not evicted: %v", values)
	}
	if err := store.ClearACMETXT("node", ""); err != nil {
		t.Fatal(err)
	}
	if got := store.LookupACMETXT("node"); len(got) != 0 {
		t.Fatalf("TXT after clearing label = %v", got)
	}
}

func TestHandlePacketWireBehavior(t *testing.T) {
	store := newConfiguredStore(t, "example.com")
	if err := store.UpsertNode(NodeRecord{Label: "n-abcd1234", IPv4: netip.MustParseAddr("8.8.4.4"), IPv6: netip.MustParseAddr("2606:4700:4700::1001")}); err != nil {
		t.Fatal(err)
	}
	valueA := strings.Repeat("a", 43)
	valueB := strings.Repeat("b", 43)
	if err := store.SetACMETXT("n-abcd1234", valueA, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.SetACMETXT("n-abcd1234", valueB, time.Minute); err != nil {
		t.Fatal(err)
	}
	server := NewServer(store)

	t.Run("A and AAAA", func(t *testing.T) {
		for _, query := range []struct {
			qtype uint16
			want  string
		}{{1, "8.8.4.4"}, {28, "2606:4700:4700::1001"}} {
			response := handleQuery(t, server, "n-abcd1234.example.com", query.qtype, false, true)
			records := decodeResponse(t, response)
			if records.flags&0x8000 == 0 || records.flags&0x0400 == 0 || records.rcode() != 0 || len(records.answers) != 1 {
				t.Fatalf("header or answer = %+v", records)
			}
			if query.qtype == 1 && netip.AddrFrom4([4]byte(records.answers[0].data)) != netip.MustParseAddr(query.want) {
				t.Fatalf("A RDATA = %v", records.answers[0].data)
			}
			if query.qtype == 28 && netip.AddrFrom16([16]byte(records.answers[0].data)) != netip.MustParseAddr(query.want) {
				t.Fatalf("AAAA RDATA = %v", records.answers[0].data)
			}
			if records.answers[0].ttl != 120 {
				t.Fatalf("address TTL = %d", records.answers[0].ttl)
			}
		}
	})

	t.Run("apex NS with glue and SOA", func(t *testing.T) {
		response := handleQuery(t, server, "example.com", 2, false, true)
		records := decodeResponse(t, response)
		if len(records.answers) != 1 || records.answers[0].typ != 2 || len(records.additional) != 2 || records.additional[0].typ != 1 || records.additional[1].typ != 28 {
			t.Fatalf("NS response = %+v", records)
		}
		if got := decodeNameRData(t, records.answers[0].data); got != "ns1.example.com" {
			t.Fatalf("NS target = %q", got)
		}
		nsA := decodeResponse(t, handleQuery(t, server, "ns1.example.com", 1, false, true))
		if len(nsA.answers) != 1 || netip.AddrFrom4([4]byte(nsA.answers[0].data)) != netip.MustParseAddr("8.8.8.8") {
			t.Fatalf("in-zone NS A = %+v", nsA)
		}
		nsAAAA := decodeResponse(t, handleQuery(t, server, "ns1.example.com", 28, false, true))
		if len(nsAAAA.answers) != 1 || netip.AddrFrom16([16]byte(nsAAAA.answers[0].data)) != netip.MustParseAddr("2606:4700:4700::1111") {
			t.Fatalf("in-zone NS AAAA = %+v", nsAAAA)
		}
		response = handleQuery(t, server, "example.com", 6, false, true)
		records = decodeResponse(t, response)
		if len(records.answers) != 1 || records.answers[0].typ != 6 || len(records.authority) != 0 {
			t.Fatalf("SOA response = %+v", records)
		}
		mname, used, ok := parseName(records.answers[0].data, 0)
		if !ok || strings.Join(byteLabelsToStrings(mname), ".") != "ns1.example.com" || len(records.answers[0].data) < used+20 {
			t.Fatalf("SOA RDATA = %v", records.answers[0].data)
		}
		_, rnameLength, ok := parseName(records.answers[0].data, used)
		if !ok || len(records.answers[0].data) < used+rnameLength+20 {
			t.Fatalf("SOA RNAME = %v", records.answers[0].data[used:])
		}
		timers := records.answers[0].data[used+rnameLength:]
		if binary.BigEndian.Uint32(timers[0:4]) != store.Serial() || binary.BigEndian.Uint32(timers[4:8]) != 300 || binary.BigEndian.Uint32(timers[8:12]) != 60 || binary.BigEndian.Uint32(timers[12:16]) != 86400 || binary.BigEndian.Uint32(timers[16:20]) != 60 {
			t.Fatalf("SOA timers = %v", timers)
		}
	})

	t.Run("CAA NODATA with SOA", func(t *testing.T) {
		response := handleQuery(t, server, "n-abcd1234.example.com", 257, false, true)
		records := decodeResponse(t, response)
		if records.rcode() != 0 || records.flags&0x0400 == 0 || len(records.answers) != 0 || len(records.authority) != 1 || records.authority[0].typ != 6 {
			t.Fatalf("CAA response = %+v", records)
		}
	})

	t.Run("TXT mixed case and multiple values", func(t *testing.T) {
		name := "_AcMe-ChAlLeNgE.n-AbCd1234.N.ExAmPlE.CoM"
		mixedCaseStore := newConfiguredStore(t, "n.example.com")
		if err := mixedCaseStore.SetACMETXT("n-abcd1234", valueA, time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := mixedCaseStore.SetACMETXT("n-abcd1234", valueB, time.Minute); err != nil {
			t.Fatal(err)
		}
		mixedCaseServer := NewServer(mixedCaseStore)
		query := makeQuery(0x1234, 0, name, 16, 1, false)
		response, ok := mixedCaseServer.HandlePacket(query, false)
		if !ok {
			t.Fatal("valid query was ignored")
		}
		questionEnd := 12 + len(encodeName(name)) + 4
		if !reflect.DeepEqual(response[12:questionEnd], query[12:questionEnd]) {
			t.Fatalf("question bytes changed: %v != %v", response[12:questionEnd], query[12:questionEnd])
		}
		records := decodeResponse(t, response)
		if len(records.answers) != 2 || records.answers[0].typ != 16 || records.answers[1].typ != 16 {
			t.Fatalf("TXT response = %+v", records)
		}
		got := []string{string(records.answers[0].data[1:]), string(records.answers[1].data[1:])}
		if !reflect.DeepEqual(got, []string{valueA, valueB}) {
			t.Fatalf("TXT values = %v", got)
		}
	})

	t.Run("EDNS OPT echo", func(t *testing.T) {
		response := handleQuery(t, server, "n-abcd1234.example.com", 1, true, true)
		records := decodeResponse(t, response)
		if len(records.additional) != 1 || records.additional[0].typ != 41 || records.additional[0].class != 1232 || records.additional[0].ttl != 0 || len(records.additional[0].data) != 0 {
			t.Fatalf("OPT response = %+v", records.additional)
		}
	})

	t.Run("REFUSED and NXDOMAIN", func(t *testing.T) {
		response := handleQuery(t, server, "outside.test", 1, false, true)
		records := decodeResponse(t, response)
		if records.rcode() != 5 || records.flags&0x0400 != 0 || records.flags&0x0080 != 0 {
			t.Fatalf("out-of-zone response flags = %#04x", records.flags)
		}
		response = handleQuery(t, server, "missing.example.com", 1, false, true)
		records = decodeResponse(t, response)
		if records.rcode() != 3 || records.flags&0x0400 == 0 || len(records.authority) != 1 || records.authority[0].typ != 6 {
			t.Fatalf("unknown node response = %+v", records)
		}
	})

	t.Run("opcode, class and malformed packets", func(t *testing.T) {
		query := makeQuery(2, 0x0800, "example.com", 1, 1, false)
		response, ok := server.HandlePacket(query, false)
		if !ok || binary.BigEndian.Uint16(response[2:4])&15 != 4 || binary.BigEndian.Uint16(response[4:6]) != 0 {
			t.Fatalf("NOTIMP response = %v, %v", response, ok)
		}
		response = handleQuery(t, server, "example.com", 1, false, true, 3)
		records := decodeResponse(t, response)
		if records.rcode() != 5 || records.flags&0x0400 == 0 {
			t.Fatalf("class response flags = %#04x", records.flags)
		}
		for length := 0; length < len(query); length++ {
			truncated, handled := server.HandlePacket(query[:length], false)
			if length < 12 && handled {
				t.Fatalf("short packet length %d handled", length)
			}
			if length >= 12 && (!handled || len(truncated) < 12) {
				t.Fatalf("malformed packet length %d response = %v, %v", length, truncated, handled)
			}
		}
		malformedName := makeQuery(4, 0, "example.com", 1, 1, false)
		malformedName[12] = 0x40
		if response, ok := server.HandlePacket(malformedName, false); !ok || binary.BigEndian.Uint16(response[2:4])&15 != 1 {
			t.Fatalf("malformed label response = %v, %v", response, ok)
		}
		wrongQuestionCount := makeQuery(5, 0, "example.com", 1, 1, false)
		binary.BigEndian.PutUint16(wrongQuestionCount[4:6], 2)
		if response, ok := server.HandlePacket(wrongQuestionCount, false); !ok || binary.BigEndian.Uint16(response[2:4])&15 != 1 {
			t.Fatalf("question count response = %v, %v", response, ok)
		}
		responseQuery := append([]byte(nil), makeQuery(3, 0x8000, "example.com", 1, 1, false)...)
		if _, handled := server.HandlePacket(responseQuery, false); handled {
			t.Fatal("response packet was handled")
		}
	})

	t.Run("TXT expiry, clear and node delete", func(t *testing.T) {
		now := time.Now()
		clockStore := newConfiguredStoreWithClock(t, "example.com", func() time.Time { return now })
		if err := clockStore.SetACMETXT("n-abcd1234", valueA, time.Minute); err != nil {
			t.Fatal(err)
		}
		clockServer := NewServer(clockStore)
		queryTXT := func() decodedResponseData {
			return decodeResponse(t, handleQuery(t, clockServer, "_acme-challenge.n-abcd1234.example.com", 16, false, true))
		}
		if len(queryTXT().answers) != 1 {
			t.Fatal("TXT answer missing before expiry")
		}
		now = now.Add(2 * time.Minute)
		if got := queryTXT(); got.rcode() != 3 || len(got.authority) != 1 {
			t.Fatalf("expired TXT response = %+v", got)
		}
		if err := clockStore.SetACMETXT("n-abcd1234", valueA, time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := clockStore.ClearACMETXT("n-abcd1234", valueA); err != nil {
			t.Fatal(err)
		}
		if queryTXT().rcode() != 3 {
			t.Fatal("cleared TXT value still answered")
		}
		if err := clockStore.UpsertNode(NodeRecord{Label: "n-abcd1234", IPv4: netip.MustParseAddr("8.8.4.4")}); err != nil {
			t.Fatal(err)
		}
		if err := clockStore.DeleteNode("n-abcd1234"); err != nil {
			t.Fatal(err)
		}
		if got := decodeResponse(t, handleQuery(t, NewServer(clockStore), "n-abcd1234.example.com", 1, false, true)); got.rcode() != 3 {
			t.Fatalf("deleted node response = %+v", got)
		}
	})

	t.Run("UDP truncation", func(t *testing.T) {
		for i := 0; i < 8; i++ {
			value := strings.Repeat(string(rune('c'+i)), 43)
			if err := store.SetACMETXT("n-abcd1234", value, time.Minute); err != nil {
				t.Fatal(err)
			}
		}
		response := handleQuery(t, server, "_acme-challenge.n-abcd1234.example.com", 16, false, true)
		records := decodeResponse(t, response)
		if records.flags&0x0200 == 0 || len(records.answers) != 0 {
			t.Fatalf("oversize UDP response was not truncated: flags=%#04x answers=%d", records.flags, len(records.answers))
		}
	})
}

func TestLoopbackServerAndGoResolverUDPAndTCP(t *testing.T) {
	zone := strings.Repeat("z", 63) + "." + strings.Repeat("y", 63) + "." + strings.Repeat("x", 20) + ".com"
	label := strings.Repeat("n", 63)
	store := newConfiguredStore(t, zone)
	if err := store.UpsertNode(NodeRecord{Label: label, IPv4: netip.MustParseAddr("8.8.8.8"), IPv6: netip.MustParseAddr("2606:4700:4700::1111")}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		value := strings.Repeat(string(rune('a'+i)), 43)
		if err := store.SetACMETXT(label, value, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		packetConn.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverErr := make(chan error, 1)
	go func() { serverErr <- NewServer(store).ServeConns(ctx, packetConn, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-serverErr; err != nil {
			t.Errorf("ServeConns() = %v", err)
		}
	})

	var udpCalls atomic.Int32
	var tcpCalls atomic.Int32
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if strings.HasPrefix(network, "tcp") {
				tcpCalls.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
			}
			udpCalls.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "udp", packetConn.LocalAddr().String())
		},
	}
	lookupCtx, lookupCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer lookupCancel()
	ips, err := resolver.LookupIP(lookupCtx, "ip", label+"."+zone+".")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 {
		t.Fatalf("LookupIP() = %v", ips)
	}
	ipAddresses := []string{ips[0].String(), ips[1].String()}
	if !slicesContain(ipAddresses, "8.8.8.8") || !slicesContain(ipAddresses, "2606:4700:4700::1111") {
		t.Fatalf("LookupIP() = %v", ips)
	}
	txt, err := resolver.LookupTXT(lookupCtx, "_acme-challenge."+label+"."+zone+".")
	if err != nil {
		t.Fatal(err)
	}
	wantTXT := make([]string, 8)
	for i := range wantTXT {
		wantTXT[i] = strings.Repeat(string(rune('a'+i)), 43)
	}
	if !reflect.DeepEqual(txt, wantTXT) || udpCalls.Load() == 0 || tcpCalls.Load() == 0 {
		t.Fatalf("LookupTXT() returned %d values, UDP calls=%d TCP calls=%d", len(txt), udpCalls.Load(), tcpCalls.Load())
	}
}

func TestTCPConnectionLimitClosesAdditionalConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracked := &countingTCPListener{Listener: listener}
	server := NewServer(newConfiguredStore(t, "example.com"))
	if server.tcpConnectionLimit() != maxTCPConnections {
		t.Fatalf("default TCP connection limit = %d, want %d", server.tcpConnectionLimit(), maxTCPConnections)
	}
	server.maxTCPConns = 16
	connectionLimit := server.tcpConnectionLimit()
	ctx, cancel := context.WithCancel(context.Background())
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.serveTCP(ctx, tracked) }()
	clients := make([]net.Conn, 0, connectionLimit+1)
	defer func() {
		cancel()
		listener.Close()
		for _, client := range clients {
			client.Close()
		}
		if err := <-serverErr; err != nil {
			t.Errorf("serveTCP() = %v", err)
		}
	}()

	for index := 0; index < connectionLimit; index++ {
		client, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial TCP client %d: %v", index, err)
		}
		clients = append(clients, client)
	}
	deadline := time.Now().Add(3 * time.Second)
	for int(tracked.accepted.Load()) < connectionLimit && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if tracked.accepted.Load() != int32(connectionLimit) {
		t.Fatalf("accepted TCP connections = %d", tracked.accepted.Load())
	}
	extra, err := net.DialTimeout("tcp", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	clients = append(clients, extra)
	deadline = time.Now().Add(3 * time.Second)
	for int(tracked.accepted.Load()) < connectionLimit+1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if tracked.accepted.Load() != int32(connectionLimit+1) {
		t.Fatalf("accepted TCP connections after overflow = %d", tracked.accepted.Load())
	}
	if err := extra.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	_, err = extra.Read(response[:])
	if err == nil {
		t.Fatal("connection above the TCP limit remained open")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("connection above the TCP limit was not closed before the read timeout: %v", err)
	}
}

func TestUDPTransientWriteErrorDoesNotStopServing(t *testing.T) {
	serverPacketConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	packetConn := &failFirstWritePacketConn{PacketConn: serverPacketConn}
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		serverPacketConn.Close()
		t.Fatal(err)
	}
	server := NewServer(newConfiguredStore(t, "example.com"))
	ctx, cancel := context.WithCancel(context.Background())
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.serveUDP(ctx, packetConn) }()
	defer func() {
		cancel()
		serverPacketConn.Close()
		client.Close()
		if err := <-serverErr; err != nil {
			t.Errorf("serveUDP() = %v", err)
		}
	}()

	firstQuery := makeQuery(1, 0, "unknown.example.com", 1, 1, false)
	if _, err := client.WriteTo(firstQuery, serverPacketConn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for packetConn.writes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if packetConn.writes.Load() != 1 {
		t.Fatalf("first UDP response write count = %d", packetConn.writes.Load())
	}
	if _, err := client.WriteTo(makeQuery(2, 0, "unknown.example.com", 1, 1, false), serverPacketConn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 512)
	n, _, err := client.ReadFrom(response)
	if err != nil {
		t.Fatalf("read response after transient write error: %v", err)
	}
	if binary.BigEndian.Uint16(response[:n]) != 2 || packetConn.writes.Load() != 2 {
		t.Fatalf("UDP response id/write count = %d/%d", binary.BigEndian.Uint16(response[:n]), packetConn.writes.Load())
	}
}

type countingTCPListener struct {
	net.Listener
	accepted atomic.Int32
}

func (listener *countingTCPListener) Accept() (net.Conn, error) {
	connection, err := listener.Listener.Accept()
	if err == nil {
		listener.accepted.Add(1)
	}
	return connection, err
}

type failFirstWritePacketConn struct {
	net.PacketConn
	writes atomic.Int32
}

func (conn *failFirstWritePacketConn) WriteTo(packet []byte, address net.Addr) (int, error) {
	if conn.writes.Add(1) == 1 {
		return 0, errors.New("transient UDP write error")
	}
	return conn.PacketConn.WriteTo(packet, address)
}

type decodedRR struct {
	name  string
	typ   uint16
	class uint16
	ttl   uint32
	data  []byte
}

type decodedResponseData struct {
	flags      uint16
	answers    []decodedRR
	authority  []decodedRR
	additional []decodedRR
}

func (r decodedResponseData) rcode() uint16 { return r.flags & 15 }

func decodeResponse(t *testing.T, message []byte) decodedResponseData {
	t.Helper()
	if len(message) < 12 {
		t.Fatalf("short DNS response: %v", message)
	}
	counts := [4]int{}
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(message[4+i*2 : 6+i*2]))
	}
	offset := 12
	for i := 0; i < counts[0]; i++ {
		_, consumed, ok := parseName(message, offset)
		if !ok || offset+consumed+4 > len(message) {
			t.Fatalf("invalid response question at %d", offset)
		}
		offset += consumed + 4
	}
	sections := make([][]decodedRR, 3)
	for section := range sections {
		for i := 0; i < counts[section+1]; i++ {
			labels, consumed, ok := parseName(message, offset)
			if !ok {
				t.Fatalf("invalid owner name at %d", offset)
			}
			name := strings.Join(byteLabelsToStrings(labels), ".")
			start := offset + consumed
			if start+10 > len(message) {
				t.Fatalf("short RR header at %d", start)
			}
			typ := binary.BigEndian.Uint16(message[start : start+2])
			class := binary.BigEndian.Uint16(message[start+2 : start+4])
			ttl := binary.BigEndian.Uint32(message[start+4 : start+8])
			length := int(binary.BigEndian.Uint16(message[start+8 : start+10]))
			dataStart := start + 10
			if dataStart+length > len(message) {
				t.Fatalf("short RR data at %d", dataStart)
			}
			sections[section] = append(sections[section], decodedRR{name: name, typ: typ, class: class, ttl: ttl, data: append([]byte(nil), message[dataStart:dataStart+length]...)})
			offset = dataStart + length
		}
	}
	return decodedResponseData{flags: binary.BigEndian.Uint16(message[2:4]), answers: sections[0], authority: sections[1], additional: sections[2]}
}

func byteLabelsToStrings(labels [][]byte) []string {
	values := make([]string, len(labels))
	for i := range labels {
		values[i] = string(labels[i])
	}
	return values
}

func decodeNameRData(t *testing.T, data []byte) string {
	t.Helper()
	labels, consumed, ok := parseName(data, 0)
	if !ok || consumed != len(data) {
		t.Fatalf("invalid name RDATA: %v", data)
	}
	return strings.Join(byteLabelsToStrings(labels), ".")
}

func newConfiguredStore(t *testing.T, zone string) *MemoryStore {
	t.Helper()
	return newConfiguredStoreWithClock(t, zone, time.Now)
}

func newConfiguredStoreWithClock(t *testing.T, zone string, now func() time.Time) *MemoryStore {
	t.Helper()
	store := NewMemoryStoreWithClock(now)
	if err := store.SyncZone(ZoneConfig{Zone: zone, NSHost: "ns1." + zone, NSIPv4: netip.MustParseAddr("8.8.8.8"), NSIPv6: netip.MustParseAddr("2606:4700:4700::1111"), TTL: 120}); err != nil {
		t.Fatal(err)
	}
	return store
}

func handleQuery(t *testing.T, server *Server, name string, qtype uint16, opt, udp bool, classes ...uint16) []byte {
	t.Helper()
	class := uint16(1)
	if len(classes) > 0 {
		class = classes[0]
	}
	response, ok := server.HandlePacket(makeQuery(0x1234, 0, name, qtype, class, opt), udp)
	if !ok {
		t.Fatal("valid DNS query was ignored")
	}
	return response
}

func makeQuery(id, flags uint16, name string, qtype, qclass uint16, opt bool) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], flags)
	binary.BigEndian.PutUint16(message[4:6], 1)
	if opt {
		binary.BigEndian.PutUint16(message[10:12], 1)
	}
	message = append(message, encodeName(name)...)
	var fields [4]byte
	binary.BigEndian.PutUint16(fields[0:2], qtype)
	binary.BigEndian.PutUint16(fields[2:4], qclass)
	message = append(message, fields[:]...)
	if opt {
		message = append(message, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	}
	return message
}

func slicesContain(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
