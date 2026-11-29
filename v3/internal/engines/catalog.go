package engines

type CatalogEntry struct {
	Engine      string `json:"engine"`
	Label       string `json:"label"`
	Upstream    string `json:"upstream"`
	Version     string `json:"version"`
	GOOS        string `json:"goos"`
	GOARCH      string `json:"goarch"`
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	ApproxBytes int64  `json:"approx_bytes"`
	EntryRel    string `json:"entry_rel"`
}

var catalog = []CatalogEntry{
	{
		Engine: "chromix", Label: "Chromix (Chromium 防指纹内核)", Upstream: "xiaozhou26/Chromix", Version: "157.0.8103.78",
		GOOS: "linux", GOARCH: "amd64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-linux-x64.zip",
		SHA256: "d87a3260d0395bc3388c49f5d07a09bb239cc43a1a6462e6a37f8c15859aaf9b", ApproxBytes: 259300000, EntryRel: "chrome",
	},
	{
		Engine: "chromix", Label: "Chromix (Chromium 防指纹内核)", Upstream: "xiaozhou26/Chromix", Version: "157.0.8103.78",
		GOOS: "linux", GOARCH: "arm64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-linux-arm64.zip",
		SHA256: "418b30380eacdd32b013147b6eecf0ca89901b3182feb9648cbea723f2b68ccf", ApproxBytes: 254400000, EntryRel: "chrome",
	},
	{
		Engine: "camoufox", Label: "Camoufox (Firefox 隐私内核)", Upstream: "daijro/camoufox", Version: "159.0-beta.43",
		GOOS: "linux", GOARCH: "amd64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-lin.x86_64.zip",
		SHA256: "9315ff337b730b697a17298b37575945036a2607b888759e900bc31f7f910cb2", ApproxBytes: 1313000000, EntryRel: "camoufox",
	},
	{
		Engine: "camoufox", Label: "Camoufox (Firefox 隐私内核)", Upstream: "daijro/camoufox", Version: "159.0-beta.43",
		GOOS: "linux", GOARCH: "arm64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-lin.arm64.zip",
		SHA256: "4b57cba5ae88388c2440200daf2257be240cf1eac2c2b3adff1e2ecda1900c16", ApproxBytes: 1305600000, EntryRel: "camoufox",
	},
}

func CatalogForPlatform(goos, goarch string) []CatalogEntry {
	if goos == "" {
		goos = "linux"
	}
	if goarch == "" {
		goarch = "amd64"
	}
	entries := make([]CatalogEntry, 0, 2)
	for _, engine := range []string{"chromix", "camoufox"} {
		entry, found := LookupCatalog(engine, goos, goarch)
		if found {
			entries = append(entries, entry)
		}
	}
	return entries
}

func LookupCatalog(engine, goos, goarch string) (CatalogEntry, bool) {
	for _, entry := range catalog {
		if entry.Engine == engine && entry.GOOS == goos && entry.GOARCH == goarch {
			return entry, true
		}
	}
	return CatalogEntry{}, false
}

func EntryBinaryRel(engine string) string {
	if engine == "chromix" {
		return "chrome"
	}
	if engine == "camoufox" {
		return "camoufox"
	}
	return ""
}
