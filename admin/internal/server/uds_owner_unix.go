//go:build unix

package server

import (
	"fmt"
	"os"
	"syscall"
)

func fileOwnerUID(info os.FileInfo) (uint32, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, fmt.Errorf("unable to inspect owner UID for %s", info.Name())
	}
	return st.Uid, nil
}
