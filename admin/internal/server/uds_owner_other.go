//go:build !unix

package server

import (
	"errors"
	"os"
)

func fileOwnerUID(_ os.FileInfo) (uint32, error) {
	return 0, errors.New("UDS directory owner UID inspection is unsupported on this OS")
}
