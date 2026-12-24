package ajkcore

import "syscall"

// <sys/socket.h>: SO_NET_SERVICE_TYPE, NET_SERVICE_TYPE_VO (interactive: small steady packets, lowest delay)
const (
	soNetServiceType = 0x1116
	netServiceVO     = 4
	tcpRxtConnDrop   = 0x80 // <netinet/tcp.h>: TCP_RXT_CONNDROPTIME, seconds of unanswered retransmission before giving up
)

// setDropTime: a connection whose data is not answered any more is closed after sec (the system's own limit is minutes).
func setDropTime(fd uintptr, sec int) {
	_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpRxtConnDrop, sec)
}

func setRealtimeClass(fd uintptr) {
	_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soNetServiceType, netServiceVO)
}
