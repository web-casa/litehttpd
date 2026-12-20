//go:build linux

package discover

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

func verifyUnixPeerUID(uc *net.UnixConn, allowed ...uint32) (uint32, error) {
	rc, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var ctlErr error
	if err := rc.Control(func(fd uintptr) {
		cred, gerr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if gerr != nil {
			ctlErr = gerr
			return
		}
		uid = cred.Uid
	}); err != nil {
		return 0, err
	}
	if ctlErr != nil {
		return 0, fmt.Errorf("SO_PEERCRED: %w", ctlErr)
	}
	for _, want := range allowed {
		if uid == want {
			return uid, nil
		}
	}
	return uid, fmt.Errorf("untrusted peer UID %d on container runtime socket", uid)
}

func socketOwnerUID(info os.FileInfo) (uint32, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, fmt.Errorf("unable to inspect socket owner UID for %s", info.Name())
	}
	return st.Uid, nil
}
