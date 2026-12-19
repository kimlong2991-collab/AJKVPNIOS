package ajkcore

import "syscall"

// <sys/socket.h>: SO_NET_SERVICE_TYPE, NET_SERVICE_TYPE_VO (interactive: small steady packets, lowest delay)
const (
	soNetServiceType = 0x1116
	netServiceVO     = 4
)

func setRealtimeClass(fd uintptr) {
	_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soNetServiceType, netServiceVO)
}
