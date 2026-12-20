//go:build unix

package diag

import (
	"fmt"
	"os"
	"syscall"
)

func openRegularCertFile(cleanPath string) (*os.File, error) {
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cert_path %q is not a regular file", cleanPath)
	}
	fd, err := syscall.Open(cleanPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), cleanPath)
	finfo, ferr := f.Stat()
	if ferr != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on stat failure
		return nil, ferr
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close() //nolint:errcheck // best-effort close on non-regular file
		return nil, fmt.Errorf("cert_path %q is not a regular file", cleanPath)
	}
	return f, nil
}
