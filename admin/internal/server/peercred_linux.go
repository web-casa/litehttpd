//go:build linux

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
)

type peerUIDKey struct{}

type peerCredConn struct {
	net.Conn
	uid uint32
}

type peerCredListener struct {
	net.Listener
	allowedUIDs map[uint32]bool
}

func wrapPeerCredListener(ln net.Listener, allowed []uint32) (net.Listener, error) {
	m := make(map[uint32]bool, len(allowed))
	for _, uid := range allowed {
		m[uid] = true
	}
	return &peerCredListener{Listener: ln, allowedUIDs: m}, nil
}

func withPeerUIDConnContext(ctx context.Context, c net.Conn) context.Context {
	if pc, ok := c.(*peerCredConn); ok {
		return context.WithValue(ctx, peerUIDKey{}, pc.uid)
	}
	return ctx
}

func peerUIDFromContext(ctx context.Context) (uint32, bool) {
	uid, ok := ctx.Value(peerUIDKey{}).(uint32)
	return uid, ok
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close() //nolint:errcheck // best-effort close of rejected peer connection
			return nil, errors.New("unexpected non-unix connection on UDS listener")
		}
		uid, err := getPeerUID(uc)
		if err != nil || !l.allowedUIDs[uid] {
			_ = conn.Close() //nolint:errcheck // best-effort close of rejected peer connection
			continue
		}
		return &peerCredConn{Conn: uc, uid: uid}, nil
	}
}

func getPeerUID(uc *net.UnixConn) (uint32, error) {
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
	return uid, nil
}
