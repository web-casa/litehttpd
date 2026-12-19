//go:build !linux

package shm

// BumpPolicyEpoch returns ErrShmUnavailable on non-Linux hosts.
func BumpPolicyEpoch(_ string) (uint64, error) {
	return 0, ErrShmUnavailable
}
