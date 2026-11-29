package center

import (
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"
)

const maxMMDBSize = 128 << 20
const maxMMDBDepth = 16

var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")
var errMMDB = os.ErrInvalid

type GeoIP struct{ reader *mmdbReader }

type mmdbReader struct {
	data             []byte
	nodeCount        uint32
	recordSize       uint16
	ipVersion        uint16
	treeSize         int
	dataSectionStart int
}

type geoIPCacheEntry struct {
	path string
	size int64
	mod  int64
	geo  *GeoIP
}

var geoIPCacheMu sync.Mutex
var geoIPCache geoIPCacheEntry

func OpenGeoIP(path string) (*GeoIP, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errMMDB
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxMMDBSize {
		return nil, errMMDB
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	reader := openMMDB(data)
	if reader == nil {
		return nil, errMMDB
	}
	return &GeoIP{reader: reader}, nil
}

func (s *Server) Country(ip string) string {
	address := net.ParseIP(strings.TrimSpace(ip))
	if address == nil {
		return ""
	}
	path := strings.TrimSpace(os.Getenv("BP_GEOIP_MMDB"))
	if path == "" {
		path = filepath.Join(s.cfg.Dir, "dbip-country-lite.mmdb")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxMMDBSize {
		return ""
	}
	geoIPCacheMu.Lock()
	defer geoIPCacheMu.Unlock()
	if geoIPCache.path != path || geoIPCache.size != info.Size() || geoIPCache.mod != info.ModTime().UnixNano() {
		geo, openErr := OpenGeoIP(path)
		if openErr != nil {
			geoIPCache = geoIPCacheEntry{}
			return ""
		}
		geoIPCache = geoIPCacheEntry{path: path, size: info.Size(), mod: info.ModTime().UnixNano(), geo: geo}
	}
	return geoIPCache.geo.Country(address)
}

func (g *GeoIP) Country(ip net.IP) string {
	if g == nil || g.reader == nil {
		return ""
	}
	return g.reader.LookupCountry(ip)
}

func openMMDB(data []byte) *mmdbReader {
	if len(data) == 0 || len(data) > maxMMDBSize {
		return nil
	}
	start := len(data) - (128 << 10)
	if start < 0 {
		start = 0
	}
	marker := -1
	for index := len(data) - len(mmdbMetadataMarker); index >= start; index-- {
		if string(data[index:index+len(mmdbMetadataMarker)]) == string(mmdbMetadataMarker) {
			marker = index
			break
		}
	}
	if marker < 0 {
		return nil
	}
	metadataStart := marker + len(mmdbMetadataMarker)
	dummy := &mmdbReader{data: data, dataSectionStart: metadataStart}
	metadata, next, err := dummy.decode(metadataStart, 0)
	if err != nil || next > len(data) {
		return nil
	}
	fields, ok := metadata.(map[string]interface{})
	if !ok {
		return nil
	}
	nodeCount, nodeOK := mmdbUint(fields["node_count"])
	recordSize, recordOK := mmdbUint(fields["record_size"])
	ipVersion, ipOK := mmdbUint(fields["ip_version"])
	if !nodeOK || nodeCount == 0 || nodeCount > math.MaxUint32 || !recordOK ||
		(recordSize != 24 && recordSize != 28 && recordSize != 32) || !ipOK || (ipVersion != 4 && ipVersion != 6) {
		return nil
	}
	treeSize := int(nodeCount) * (int(recordSize) * 2 / 8)
	dataSectionStart := treeSize + 16
	if dataSectionStart > marker {
		return nil
	}
	return &mmdbReader{data: data, nodeCount: uint32(nodeCount), recordSize: uint16(recordSize),
		ipVersion: uint16(ipVersion), treeSize: treeSize, dataSectionStart: dataSectionStart}
}

func mmdbUint(value interface{}) (uint64, bool) {
	switch number := value.(type) {
	case uint16:
		return uint64(number), true
	case uint32:
		return uint64(number), true
	case uint64:
		return number, true
	}
	return 0, false
}

func (r *mmdbReader) lookupAddress(ip net.IP) []byte {
	if r.ipVersion == 4 {
		return ip.To4()
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		address := make([]byte, 12, 16)
		return append(address, ipv4...)
	}
	return ip.To16()
}

func (r *mmdbReader) LookupCountry(ip net.IP) string {
	if r == nil || ip == nil {
		return ""
	}
	address := r.lookupAddress(ip)
	if address == nil {
		return ""
	}
	node := uint32(0)
	for bit := 0; bit < len(address)*8; bit++ {
		if node >= r.nodeCount {
			break
		}
		branch := address[bit/8] >> (7 - uint(bit%8)) & 1
		child, ok := r.child(node, branch)
		if !ok {
			return ""
		}
		node = child
	}
	if node <= r.nodeCount {
		return ""
	}
	dataOffset := int(node-r.nodeCount) - 16
	if dataOffset < 0 {
		return ""
	}
	value, _, err := r.decode(r.dataSectionStart+dataOffset, 0)
	if err != nil {
		return ""
	}
	country, ok := value.(map[string]interface{})
	if !ok {
		return ""
	}
	entry, ok := country["country"].(map[string]interface{})
	if ok {
		if raw, exists := entry["iso_code"]; exists {
			return validCountryCode(raw)
		}
	}
	return countryCode(country["registered_country"])
}

func countryCode(value interface{}) string {
	entry, ok := value.(map[string]interface{})
	if !ok {
		return ""
	}
	return validCountryCode(entry["iso_code"])
}

func validCountryCode(value interface{}) string {
	code, ok := value.(string)
	if !ok || len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return ""
	}
	return code
}

func (r *mmdbReader) child(node uint32, branch byte) (uint32, bool) {
	width := int(r.recordSize) * 2 / 8
	start := int(node) * width
	if start+width > r.treeSize {
		return 0, false
	}
	data := r.data[start : start+width]
	switch r.recordSize {
	case 24:
		if branch == 0 {
			return uint32(data[0])<<16 | uint32(data[1])<<8 | uint32(data[2]), true
		}
		return uint32(data[3])<<16 | uint32(data[4])<<8 | uint32(data[5]), true
	case 28:
		if branch == 0 {
			return uint32(data[0])<<20 | uint32(data[1])<<12 | uint32(data[2])<<4 | uint32(data[3]>>4), true
		}
		return uint32(data[3]&15)<<24 | uint32(data[4])<<16 | uint32(data[5])<<8 | uint32(data[6]), true
	case 32:
		if branch == 0 {
			return binary.BigEndian.Uint32(data[:4]), true
		}
		return binary.BigEndian.Uint32(data[4:]), true
	}
	return 0, false
}

func (r *mmdbReader) decode(position, depth int) (interface{}, int, error) {
	if depth >= maxMMDBDepth || position < 0 || position >= len(r.data) {
		return nil, position, errMMDB
	}
	control := r.data[position]
	position++
	kind, size := control>>5, int(control&31)
	if kind == 1 {
		pointerCode := int((control >> 3) & 3)
		pointerSize := pointerCode + 1
		offset := uint32(control & 7)
		if position+pointerSize > len(r.data) {
			return nil, position, errMMDB
		}
		switch pointerCode {
		case 0:
			offset = offset<<8 | uint32(r.data[position])
		case 1:
			offset = (offset<<16 | uint32(binary.BigEndian.Uint16(r.data[position:position+2]))) + 2048
		case 2:
			offset = (offset<<24 | uint32(r.data[position])<<16 | uint32(r.data[position+1])<<8 | uint32(r.data[position+2])) + 526336
		case 3:
			offset = binary.BigEndian.Uint32(r.data[position : position+4])
		}
		position += pointerSize
		value, _, err := r.decode(r.dataSectionStart+int(offset), depth+1)
		return value, position, err
	}
	if kind == 0 {
		if position >= len(r.data) {
			return nil, position, errMMDB
		}
		kind = r.data[position] + 7
		position++
	}
	if size == 29 {
		if position >= len(r.data) {
			return nil, position, errMMDB
		}
		size = int(r.data[position]) + 29
		position++
	}
	if size == 30 {
		if position+2 > len(r.data) {
			return nil, position, errMMDB
		}
		size = int(binary.BigEndian.Uint16(r.data[position:position+2])) + 285
		position += 2
	}
	if size == 31 {
		if position+3 > len(r.data) {
			return nil, position, errMMDB
		}
		size = (int(r.data[position])<<16 | int(r.data[position+1])<<8 | int(r.data[position+2])) + 65821
		position += 3
	}
	if size < 0 || position+size > len(r.data) && kind != 7 && kind != 11 && kind != 12 && kind != 13 && kind != 14 {
		return nil, position, errMMDB
	}
	switch kind {
	case 2:
		end := position + size
		if !utf8.Valid(r.data[position:end]) {
			return nil, position, errMMDB
		}
		return string(r.data[position:end]), end, nil
	case 3:
		if size != 8 {
			return nil, position, errMMDB
		}
		end := position + size
		return math.Float64frombits(binary.BigEndian.Uint64(r.data[position:end])), end, nil
	case 4:
		end := position + size
		return append([]byte(nil), r.data[position:end]...), end, nil
	case 5:
		end := position + size
		return mmdbUintValue(r.data[position:end]), end, nil
	case 6:
		end := position + size
		return uint32(mmdbUintValue(r.data[position:end])), end, nil
	case 7, 11, 12:
		if kind == 7 {
			values := make(map[string]interface{}, size)
			for index := 0; index < size; index++ {
				key, next, err := r.decode(position, depth+1)
				if err != nil {
					return nil, position, err
				}
				name, ok := key.(string)
				if !ok || next > len(r.data) {
					return nil, position, errMMDB
				}
				value, nextValue, err := r.decode(next, depth+1)
				if err != nil || nextValue > len(r.data) {
					return nil, position, errMMDB
				}
				values[name] = value
				position = nextValue
			}
			return values, position, nil
		}
		items := make([]interface{}, 0, size)
		for index := 0; index < size; index++ {
			value, next, err := r.decode(position, depth+1)
			if err != nil || next > len(r.data) {
				return nil, position, errMMDB
			}
			items = append(items, value)
			position = next
		}
		return items, position, nil
	case 8:
		if size != 4 {
			return nil, position, errMMDB
		}
		return int32(binary.BigEndian.Uint32(r.data[position : position+size])), position + size, nil
	case 9:
		return uint64(mmdbUintValue(r.data[position : position+size])), position + size, nil
	case 10:
		return new(big.Int).SetBytes(r.data[position : position+size]), position + size, nil
	case 13:
		return nil, position, nil
	case 14:
		return size != 0, position, nil
	case 15:
		if size != 4 {
			return nil, position, errMMDB
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(r.data[position : position+size]))), position + size, nil
	}
	return nil, position, errors.New("unsupported MMDB data type")
}

func mmdbUintValue(data []byte) uint64 {
	var value uint64
	for _, item := range data {
		value = value<<8 | uint64(item)
	}
	return value
}
