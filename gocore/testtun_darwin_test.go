package ajkcore

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"unsafe"
)

const tcpKeepCount = 0x102 // TCP_KEEPCNT

// testTun: a utun device like the one iOS gives the extension.
func testTun(t testing.TB) int {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	fd, err := syscall.Socket(32, syscall.SOCK_DGRAM, 2) // AF_SYSTEM, SYSPROTO_CONTROL
	if err != nil {
		t.Fatal(err)
	}
	var info [100]byte // struct ctl_info
	copy(info[4:], "com.apple.net.utun_control")
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0xc0644e03, uintptr(unsafe.Pointer(&info))); e != 0 {
		t.Fatal("CTLIOCGINFO", e)
	}
	addr := [32]byte{32, 32, 2, 0} // struct sockaddr_ctl, unit 0 = the next free one
	copy(addr[4:8], info[:4])
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&addr)), 32); e != 0 {
		t.Fatal("connect", e)
	}
	var name [32]byte
	n := uint32(len(name))
	if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), 2, 2, uintptr(unsafe.Pointer(&name)), uintptr(unsafe.Pointer(&n)), 0); e != 0 || n < 2 {
		t.Fatal("UTUN_OPT_IFNAME", e)
	}
	dev := string(name[:n-1])
	for _, c := range [][]string{
		{"ifconfig", dev, "inet", "198.18.0.2", "198.18.0.1", "mtu", "1420", "up"},
		{"route", "-n", "add", "-net", "198.18.0.0/16", "-interface", dev},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			t.Fatal(c, string(out))
		}
	}
	return fd
}
