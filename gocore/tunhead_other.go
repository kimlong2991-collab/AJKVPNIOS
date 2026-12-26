//go:build !darwin

package ajkcore

import "syscall"

const (
	tunHeadLen = 0
	tunINET6   = syscall.AF_INET6
)
