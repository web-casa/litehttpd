//go:build release_webui

package webui

import (
	"io/fs"
	"testing"
)

func TestReleaseWebUIEmbedded(t *testing.T) {
	if !IsReleaseUI() {
		t.Fatal("expected IsReleaseUI() == true under -tags release_webui")
	}
	fsys, err := FS()
	if err != nil {
		t.Fatalf("FS() failed: %v", err)
	}
	idx, err := fs.ReadFile(fsys, "index.html")
	if err != nil || len(idx) == 0 {
		t.Fatalf("expected non-empty embedded index.html, len=%d err=%v", len(idx), err)
	}
}
