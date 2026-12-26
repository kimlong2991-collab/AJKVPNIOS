//go:build darwin && cgo

package ajkcore

/*
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <string.h>
#include <stdint.h>

// <sys/kern_control.h> is not in the iOS SDK: the two structs and CTLIOCGINFO as the kernel defines them
struct ajk_ctl_info { uint32_t ctl_id; char ctl_name[96]; };
struct ajk_sockaddr_ctl { uint8_t sc_len; uint8_t sc_family; uint16_t ss_sysaddr; uint32_t sc_id; uint32_t sc_unit; uint32_t sc_reserved[5]; };
#define AJK_AF_SYSTEM 32
#define AJK_CTLIOCGINFO 0xc0644e03UL

static int ajk_tun_fd(void) {
	struct ajk_ctl_info info;
	memset(&info, 0, sizeof info);
	strncpy(info.ctl_name, "com.apple.net.utun_control", sizeof info.ctl_name - 1);
	for (int fd = 0; fd < 1024; fd++) {
		struct ajk_sockaddr_ctl addr;
		socklen_t len = sizeof addr;
		memset(&addr, 0, sizeof addr);
		if (getpeername(fd, (struct sockaddr *)&addr, &len) != 0 || addr.sc_family != AJK_AF_SYSTEM) continue;
		if (info.ctl_id == 0 && ioctl(fd, AJK_CTLIOCGINFO, &info) != 0) continue;
		if (addr.sc_id == info.ctl_id) return fd;
	}
	return -1;
}
*/
import "C"

// TunFd is the utun file descriptor of this Network Extension (-1 when not found): AjakTun reads and writes it directly (Engine.StartTun).
func TunFd() int { return int(C.ajk_tun_fd()) }
