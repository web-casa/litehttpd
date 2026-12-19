//go:build linux

package shm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// BumpPolicyEpoch atomically increments CL9 policy_epoch (offset 576) inside an
// existing MAP_SHARED LHTM v1 page advertising LHT_METRICS_FEAT_CL9.
//
// unsafe.Pointer is strictly isolated to this single aligned uint64 atomic add.
func BumpPolicyEpoch(shmPath string) (uint64, error) {
	fd, err := syscall.Open(shmPath, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return 0, ErrShmUnavailable
		}
		return 0, fmt.Errorf("%w: %w", ErrShmUnavailable, err)
	}
	defer func() { _ = syscall.Close(fd) }() //nolint:errcheck // best-effort fd close

	var st syscall.Stat_t
	if ferr := syscall.Fstat(fd, &st); ferr != nil {
		return 0, fmt.Errorf("%w: %w", ErrShmUnavailable, ferr)
	}
	if (st.Mode&syscall.S_IFMT) != syscall.S_IFREG || st.Size != MetricsStructSize || st.Nlink != 1 {
		return 0, ErrShmInvalid
	}

	page, err := syscall.Mmap(fd, 0, MetricsStructSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return 0, fmt.Errorf("mmap %s: %w", shmPath, err)
	}
	defer func() {
		_ = syscall.Munmap(page) //nolint:errcheck // best-effort munmap
	}()

	magic := binary.LittleEndian.Uint32(page[0:4])
	version := binary.LittleEndian.Uint32(page[4:8])
	structSize := binary.LittleEndian.Uint32(page[8:12])
	if magic != MetricsMagic || version != MetricsVersion || structSize != MetricsStructSize {
		return 0, ErrShmInvalid
	}
	flags := binary.LittleEndian.Uint32(page[24:28])
	if flags&FeatCL9 == 0 {
		return 0, ErrCL9Unsupported
	}

	// page is page-aligned from mmap(2); offset 576 is 8-byte aligned.
	epochPtr := (*uint64)(unsafe.Pointer(&page[OffsetCL9PolicyEpoch]))
	newEpoch := atomic.AddUint64(epochPtr, 1)
	return newEpoch, nil
}
