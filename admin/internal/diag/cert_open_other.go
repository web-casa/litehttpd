//go:build !unix

package diag

import (
	"fmt"
	"os"
)

func openRegularCertFile(cleanPath string) (*os.File, error) {
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cert_path %q is not a regular file", cleanPath)
	}
	f, err := os.Open(cleanPath) //nolint:gosec // G304: caller validates cert_path confinement and non-symlink regular file
	if err != nil {
		return nil, err
	}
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
