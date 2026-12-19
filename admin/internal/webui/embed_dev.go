//go:build !release_webui

// Package webui serves the embedded Svelte 5 SPA bundle (or a dev placeholder).
package webui

import (
	"bytes"
	"io"
	"io/fs"
	"syscall"
	"time"
)

const placeholderHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>litehttpd-admin (dev)</title></head>
<body>
<!-- LITEHTTPD_ADMIN_PLACEHOLDER_UI -->
<main>
<h1>litehttpd-admin</h1>
<p>Development placeholder UI. Build with <code>-tags release_webui</code> and the verified Svelte 5 dist tarball for production.</p>
</main>
</body>
</html>
`

// IsReleaseUI reports whether the real production Svelte 5 bundle is embedded.
func IsReleaseUI() bool {
	return false
}

// FS returns an fs.FS rooted at the web UI assets directory.
func FS() (fs.FS, error) {
	return devPlaceholderFS{}, nil
}

type devPlaceholderFS struct{}

func (devPlaceholderFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	switch name {
	case ".":
		return &memDir{}, nil
	case "index.html":
		return &memFile{name: "index.html", Reader: bytes.NewReader([]byte(placeholderHTML)), size: int64(len(placeholderHTML))}, nil
	default:
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
}

func (devPlaceholderFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	switch name {
	case ".":
		return memDirInfo{}, nil
	case "index.html":
		return memFileInfo{name: "index.html", size: int64(len(placeholderHTML))}, nil
	default:
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
}

func (devPlaceholderFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	switch name {
	case ".":
		return []fs.DirEntry{fs.FileInfoToDirEntry(memFileInfo{name: "index.html", size: int64(len(placeholderHTML))})}, nil
	case "index.html":
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: syscall.ENOTDIR}
	default:
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
}

type memDir struct {
	readDirDone bool
}

func (*memDir) Stat() (fs.FileInfo, error) { return memDirInfo{}, nil }
func (*memDir) Read([]byte) (int, error)   { return 0, io.EOF }
func (*memDir) Close() error               { return nil }

func (d *memDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.readDirDone {
		if n <= 0 {
			return nil, nil
		}
		return nil, io.EOF
	}
	d.readDirDone = true
	return []fs.DirEntry{fs.FileInfoToDirEntry(memFileInfo{name: "index.html", size: int64(len(placeholderHTML))})}, nil
}

type memDirInfo struct{}

func (memDirInfo) Name() string       { return "." }
func (memDirInfo) Size() int64        { return 0 }
func (memDirInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (memDirInfo) ModTime() time.Time { return time.Time{} }
func (memDirInfo) IsDir() bool        { return true }
func (memDirInfo) Sys() any           { return nil }

type memFile struct {
	name string
	*bytes.Reader
	size int64
}

func (f *memFile) Stat() (fs.FileInfo, error) { return memFileInfo{name: f.name, size: f.size}, nil }
func (f *memFile) Close() error               { return nil }

type memFileInfo struct {
	name string
	size int64
}

func (i memFileInfo) Name() string       { return i.name }
func (i memFileInfo) Size() int64        { return i.size }
func (i memFileInfo) Mode() fs.FileMode  { return 0o444 }
func (i memFileInfo) ModTime() time.Time { return time.Time{} }
func (i memFileInfo) IsDir() bool        { return false }
func (i memFileInfo) Sys() any           { return nil }

var (
	_ fs.ReadDirFS   = devPlaceholderFS{}
	_ fs.StatFS      = devPlaceholderFS{}
	_ fs.ReadDirFile = (*memDir)(nil)
	_ io.Reader      = (*memFile)(nil)
)
