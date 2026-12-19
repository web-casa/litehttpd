//go:build !linux

package server

import (
	"context"
	"errors"
	"net"
)

func wrapPeerCredListener(_ net.Listener, _ []uint32) (net.Listener, error) {
	return nil, errors.New("UDS SO_PEERCRED peer verification is unsupported on this OS")
}

func withPeerUIDConnContext(ctx context.Context, _ net.Conn) context.Context {
	return ctx
}

func peerUIDFromContext(_ context.Context) (uint32, bool) {
	return 0, false
}
