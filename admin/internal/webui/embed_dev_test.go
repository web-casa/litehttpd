//go:build !release_webui

package webui

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestDevWebUI(t *testing.T) {
	if IsReleaseUI() {
		t.Fatal("expected IsReleaseUI() == false without release_webui build tag")
	}
	uiFS, err := FS()
	if err != nil {
		t.Fatalf("FS() failed: %v", err)
	}
	if terr := fstest.TestFS(uiFS, "index.html"); terr != nil {
		t.Fatalf("fstest.TestFS failed: %v", terr)
	}
	idx, err := fs.ReadFile(uiFS, "index.html")
	if err != nil || len(idx) == 0 {
		t.Fatalf("expected dev index.html, got len=%d err=%v", len(idx), err)
	}
	dir, err := uiFS.Open(".")
	if err != nil {
		t.Fatalf("Open(.) failed: %v", err)
	}
	info, err := dir.Stat()
	if err != nil || !info.IsDir() || info.Name() != "." || info.Size() != 0 || info.Mode()&fs.ModeDir == 0 {
		t.Fatalf("unexpected root dir info: %+v err=%v", info, err)
	}
	buf := make([]byte, 4)
	if _, rerr := dir.Read(buf); rerr == nil {
		t.Fatal("expected EOF reading dir")
	}
	_ = dir.Close()
	if _, merr := uiFS.Open("missing.js"); merr == nil {
		t.Fatal("expected missing file error")
	}
}
