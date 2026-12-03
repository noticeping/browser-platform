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
	{
		Engine: "chromix", Label: "Chromix (Chromium 防指纹内核)", Upstream: "xiaozhou26/Chromix", Version: "157.0.8103.78",
		GOOS: "darwin", GOARCH: "arm64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-mac-arm64.zip",
		SHA256: "10ba5c73f41b0bed6cdde8f4e0fab8c1515a3b67a18d884b05c78d6f6379d708", ApproxBytes: 215468069, EntryRel: "Chromium.app/Contents/MacOS/Chromium",
	},
	{
		Engine: "chromix", Label: "Chromix (Chromium 防指纹内核)", Upstream: "xiaozhou26/Chromix", Version: "157.0.8103.78",
		GOOS: "darwin", GOARCH: "amd64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-mac-x64.zip",
		SHA256: "119413321239914378c673003540df34e05dd58ded38bcc2c4874511ee2671a9", ApproxBytes: 226041478, EntryRel: "Chromium.app/Contents/MacOS/Chromium",
	},
	{
		Engine: "chromix", Label: "Chromix (Chromium 防指纹内核)", Upstream: "xiaozhou26/Chromix", Version: "157.0.8103.78",
		GOOS: "windows", GOARCH: "amd64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-win-x64.zip",
		SHA256: "ba5be91a09df9648f665ae9a6b680b512568543b3e46518aff46e0b5cab98557", ApproxBytes: 216671038, EntryRel: "chrome.exe",
	},
	{
		Engine: "chromix", Label: "Chromix (Chromium 防指纹内核)", Upstream: "xiaozhou26/Chromix", Version: "157.0.8103.78",
		GOOS: "windows", GOARCH: "arm64", URL: "https://github.com/xiaozhou26/Chromix/releases/download/v157.0.8103.78/chromix-win-arm64.zip",
		SHA256: "3b8b93a5eae82e863a56ceb5ee9b29a106e520d58d0809fdb63fa167edd64149", ApproxBytes: 211808347, EntryRel: "chrome.exe",
	},
	{
		Engine: "camoufox", Label: "Camoufox (Firefox 隐私内核)", Upstream: "daijro/camoufox", Version: "159.0-beta.43",
		GOOS: "darwin", GOARCH: "arm64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-mac.arm64.zip",
		SHA256: "7a9e73d261912566ba29170fdaf9d8d98be6b15e228727b3f72ad7a69ef89bdc", ApproxBytes: 1303552990, EntryRel: "Camoufox.app/Contents/MacOS/camoufox",
	},
	{
		Engine: "camoufox", Label: "Camoufox (Firefox 隐私内核)", Upstream: "daijro/camoufox", Version: "159.0-beta.43",
		GOOS: "darwin", GOARCH: "amd64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-mac.x86_64.zip",
		SHA256: "388ef3c7c36b53f5ec3fdf1ccc60efd1cea1d8b16656ac1e8025fe421256b695", ApproxBytes: 1311552357, EntryRel: "Camoufox.app/Contents/MacOS/camoufox",
	},
	{
		Engine: "camoufox", Label: "Camoufox (Firefox 隐私内核)", Upstream: "daijro/camoufox", Version: "159.0-beta.43",
		GOOS: "windows", GOARCH: "amd64", URL: "https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/camoufox-159.0-beta.43-win.x86_64.zip",
		SHA256: "e9bba4a1057dec1ecb84c40d860529b67ecd18a70a3ad47ad4055522f3b092b4", ApproxBytes: 1327924520, EntryRel: "camoufox.exe",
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
	return EntryBinaryRelForOS(engine, "linux")
}

func EntryBinaryRelForOS(engine, goos string) string {
	if goos == "" {
		goos = "linux"
	}
	if entry, found := LookupCatalog(engine, goos, "amd64"); found {
		return entry.EntryRel
	}
	if engine == "chromix" {
		return "chrome"
	}
	if engine == "camoufox" {
		return "camoufox"
	}
	return ""
}
