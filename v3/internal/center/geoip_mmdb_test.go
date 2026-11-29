package center

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mmdbTestString(value string) []byte {
	out := []byte{0x40 | byte(len(value))}
	return append(out, value...)
}

func mmdbTestUint(value uint16) []byte {
	return []byte{0xa2, byte(value >> 8), byte(value)}
}

func mmdbTestMap(fields ...[]byte) []byte {
	out := []byte{0xe0 | byte(len(fields)/2)}
	for _, field := range fields {
		out = append(out, field...)
	}
	return out
}

func mmdbTestCountry(code, fallback string, pointer bool) []byte {
	codeValue := []byte{0}
	if code != "" {
		codeValue = mmdbTestString(code)
	}
	if pointer {
		codeValue = []byte{0x20, 0}
	}
	fields := [][]byte{}
	if code != "" || pointer {
		fields = append(fields, mmdbTestString("country"), mmdbTestMap(mmdbTestString("iso_code"), codeValue))
	}
	if fallback != "" {
		fields = append(fields, mmdbTestString("registered_country"), mmdbTestMap(mmdbTestString("iso_code"), mmdbTestString(fallback)))
	}
	data := mmdbTestMap(fields...)
	if pointer {
		target := len(data)
		pointerAt := 1 + len(mmdbTestString("country")) + 1 + len(mmdbTestString("iso_code"))
		data[pointerAt] = 0x20 | byte(target>>8)
		data[pointerAt+1] = byte(target)
		data = append(data, mmdbTestString(code)...)
	}
	return data
}

func mmdbTestFixture(recordSize, ipVersion uint16, path []byte, country []byte) []byte {
	nodeCount := uint32(len(path))
	width := int(recordSize) * 2 / 8
	tree := make([]byte, int(nodeCount)*width)
	for index, branch := range path {
		left, right := nodeCount, nodeCount
		if index+1 < len(path) {
			if branch == 0 {
				left = uint32(index + 1)
			}
			if branch == 1 {
				right = uint32(index + 1)
			}
		}
		if index+1 == len(path) {
			if branch == 0 {
				left = nodeCount + 16
			}
			if branch == 1 {
				right = nodeCount + 16
			}
		}
		start := index * width
		switch recordSize {
		case 24:
			tree[start], tree[start+1], tree[start+2] = byte(left>>16), byte(left>>8), byte(left)
			tree[start+3], tree[start+4], tree[start+5] = byte(right>>16), byte(right>>8), byte(right)
		case 28:
			tree[start] = byte(left >> 20)
			tree[start+1] = byte(left >> 12)
			tree[start+2] = byte(left >> 4)
			tree[start+3] = byte(left<<4) & 0xf0
			tree[start+3] |= byte(right >> 24)
			tree[start+4], tree[start+5], tree[start+6] = byte(right>>16), byte(right>>8), byte(right)
		case 32:
			binary.BigEndian.PutUint32(tree[start:start+4], left)
			binary.BigEndian.PutUint32(tree[start+4:start+8], right)
		}
	}
	dataSection := make([]byte, 16, 16+len(country))
	dataSection = append(dataSection, country...)
	metadata := mmdbTestMap(mmdbTestString("node_count"), mmdbTestUint(uint16(nodeCount)),
		mmdbTestString("record_size"), mmdbTestUint(recordSize), mmdbTestString("ip_version"), mmdbTestUint(ipVersion))
	result := append(tree, dataSection...)
	result = append(result, mmdbMetadataMarker...)
	return append(result, metadata...)
}

func mmdbTestBits(ip net.IP, ipv4InIPv6 bool) []byte {
	address := ip.To4()
	if ipv4InIPv6 {
		address = append(make([]byte, 12), address...)
	}
	if address == nil {
		address = ip.To16()
	}
	bits := make([]byte, len(address)*8)
	for index := range bits {
		bits[index] = address[index/8] >> (7 - uint(index%8)) & 1
	}
	return bits
}

func TestMMDBCountryLookupRecordSizesAndAddressFamilies(t *testing.T) {
	ipv4 := net.ParseIP("8.8.8.8")
	ipv6 := net.ParseIP("2001:db8::1")
	for _, recordSize := range []uint16{24, 28, 32} {
		for _, test := range []struct {
			name     string
			ip       net.IP
			version  uint16
			mappedV4 bool
			want     string
		}{
			{"ipv4", ipv4, 4, false, "US"},
			{"ipv6", ipv6, 6, false, "DE"},
			{"ipv4-in-ipv6-tree", ipv4, 6, true, "US"},
		} {
			t.Run(test.name+"-"+string(rune('0'+recordSize/4)), func(t *testing.T) {
				reader := openMMDB(mmdbTestFixture(recordSize, test.version,
					mmdbTestBits(test.ip, test.mappedV4), mmdbTestCountry(test.want, "", false)))
				if reader == nil || reader.LookupCountry(test.ip) != test.want {
					t.Fatalf("country lookup = %v, want %q", reader, test.want)
				}
			})
		}
	}
}

func TestMMDBFallbackPointerMalformedCodeAndHotReload(t *testing.T) {
	ip := net.ParseIP("8.8.8.8")
	pathBits := mmdbTestBits(ip, false)
	for _, test := range []struct {
		name, primary, fallback, want string
		pointer                       bool
	}{
		{"pointer", "US", "", "US", true},
		{"registered-fallback", "", "DE", "DE", false},
		{"invalid-code", "Us", "DE", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := openMMDB(mmdbTestFixture(24, 4, pathBits, mmdbTestCountry(test.primary, test.fallback, test.pointer)))
			if reader == nil || reader.LookupCountry(ip) != test.want {
				t.Fatalf("country lookup = %#v, want %q", reader, test.want)
			}
		})
	}
	if openMMDB([]byte("broken")) != nil || openMMDB([]byte(mmdbMetadataMarker)) != nil {
		t.Fatal("corrupt database was accepted")
	}
	database := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(database, mmdbTestFixture(24, 4, pathBits, mmdbTestCountry("US", "", false)), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{Dir: t.TempDir(), PanelOrigin: "http://127.0.0.1:17990", AdminPassword: "geoip-test-password",
		RecoveryPassphrase: "geoip test recovery passphrase 123"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	t.Setenv("BP_GEOIP_MMDB", database)
	if got := server.Country(ip.String()); got != "US" {
		t.Fatalf("initial country = %q", got)
	}
	updated := mmdbTestFixture(24, 4, pathBits, mmdbTestCountry("DE", "", false))
	if err := os.WriteFile(database, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	changed := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(database, changed, changed); err != nil {
		t.Fatal(err)
	}
	if got := server.Country(ip.String()); got != "DE" {
		t.Fatalf("reloaded country = %q", got)
	}
	if err := os.WriteFile(database, []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := server.Country(ip.String()); got != "" {
		t.Fatalf("invalid database country = %q", got)
	}
	enabled, source, _ := server.GeoIPStatus()
	if enabled || source != "" {
		t.Fatalf("invalid database status = %v %q", enabled, source)
	}
}
