package ajkcore

import "syscall"

const (
	tunHeadLen = 4 // utun: the address family comes before each packet
	tunINET6   = syscall.AF_INET6
)
