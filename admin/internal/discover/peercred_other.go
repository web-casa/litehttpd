//go:build !linux

package discover

import (
	"errors"
	"net"
	"os"
)

func verifyUnixPeerUID(_ *net.UnixConn, _ ...uint32) (uint32, error) {
	return 0, errors.New("UDS SO_PEERCRED peer verification is unsupported on this OS")
}

func socketOwnerUID(_ os.FileInfo) (uint32, error) {
	return 0, errors.New("unix socket owner UID inspection is unsupported on this OS")
}
