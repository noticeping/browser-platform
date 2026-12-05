package selfupdate

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed release_sizes.json
var embeddedReleaseSizesJSON []byte

type ImageArchSizes struct {
	AMD64 int64 `json:"amd64"`
	ARM64 int64 `json:"arm64"`
}

type PackageSizes struct {
	Version  string                    `json:"version"`
	Archives map[string]int64          `json:"archives"`
	Images   map[string]ImageArchSizes `json:"images"`
}

var defaultPackageSizes = loadEmbeddedPackageSizes()

func loadEmbeddedPackageSizes() PackageSizes {
	var parsed PackageSizes
	_ = json.Unmarshal(embeddedReleaseSizesJSON, &parsed)
	if parsed.Archives == nil {
		parsed.Archives = make(map[string]int64)
	}
	if parsed.Images == nil {
		parsed.Images = make(map[string]ImageArchSizes)
	}
	return parsed
}

func DefaultPackageSizes() PackageSizes {
	return clonePackageSizes(defaultPackageSizes)
}

func EffectivePackageSizes(info ReleaseInfo) PackageSizes {
	merged := DefaultPackageSizes()
	if info.PackageSizes != nil {
		if version := strings.TrimSpace(info.PackageSizes.Version); version != "" {
			merged.Version = version
		}
		for name, size := range info.PackageSizes.Archives {
			if size > 0 {
				merged.Archives[name] = size
			}
		}
		for name, archSizes := range info.PackageSizes.Images {
			existing := merged.Images[name]
			if archSizes.AMD64 > 0 {
				existing.AMD64 = archSizes.AMD64
			}
			if archSizes.ARM64 > 0 {
				existing.ARM64 = archSizes.ARM64
			}
			merged.Images[name] = existing
		}
	}
	for name, asset := range info.Assets {
		if asset.SizeBytes > 0 {
			merged.Archives[name] = asset.SizeBytes
		}
	}
	if merged.Version == "" {
		merged.Version = strings.TrimSpace(info.Tag)
	}
	return merged
}

func clonePackageSizes(src PackageSizes) PackageSizes {
	out := PackageSizes{
		Version:  src.Version,
		Archives: make(map[string]int64, len(src.Archives)),
		Images:   make(map[string]ImageArchSizes, len(src.Images)),
	}
	for name, size := range src.Archives {
		out.Archives[name] = size
	}
	for name, archSizes := range src.Images {
		out.Images[name] = archSizes
	}
	return out
}
