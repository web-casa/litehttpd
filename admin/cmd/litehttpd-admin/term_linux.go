//go:build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unsafe"
)

func readPasswordNoEcho(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := os.Stdin.Fd()
	var oldState syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&oldState)))
	isTTY := errno == 0

	var sigCh chan os.Signal
	restore := func() {
		if isTTY {
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&oldState))) //nolint:errcheck // best-effort terminal state restore
		}
	}

	if isTTY {
		newState := oldState
		newState.Lflag &^= syscall.ECHO
		if _, _, setErr := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&newState))); setErr == 0 {
			sigCh = make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
			go func() {
				if _, ok := <-sigCh; ok {
					restore()
					fmt.Fprintln(os.Stderr)
					os.Exit(130)
				}
			}()
			defer func() {
				signal.Stop(sigCh)
				close(sigCh)
				restore()
				fmt.Fprintln(os.Stderr)
			}()
		} else {
			isTTY = false
		}
	}

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read password: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}
