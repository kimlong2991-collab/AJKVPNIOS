//go:build !darwin || !cgo

package ajkcore

// TunFd: only on iOS / macOS.
func TunFd() int { return -1 }
