//go:build release_webui

// Package webui serves the embedded Svelte 5 SPA bundle compiled with -tags release_webui.
package webui

import (
	"bytes"
	"embed"
	"errors"
	"io/fs"
)

//go:embed all:dist
var embeddedDist embed.FS

func init() {
	idx, err := embeddedDist.ReadFile("dist/index.html")
	if err != nil {
		panic("release_webui build missing embedded dist/index.html: " + err.Error())
	}
	if len(idx) == 0 || bytes.Contains(idx, []byte("LITEHTTPD_ADMIN_PLACEHOLDER_UI")) {
		panic("release_webui build refuses placeholder UI in dist/index.html")
	}
}

// IsReleaseUI reports whether the real production Svelte 5 bundle is embedded.
func IsReleaseUI() bool {
	return true
}

// FS returns an fs.FS rooted at the compiled dist/ directory.
func FS() (fs.FS, error) {
	sub, err := fs.Sub(embeddedDist, "dist")
	if err != nil {
		return nil, errors.New("failed to open embedded dist: " + err.Error())
	}
	return sub, nil
}
