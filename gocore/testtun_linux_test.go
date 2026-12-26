package ajkcore

import (
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const tcpKeepCount = syscall.TCP_KEEPCNT

func testTun(t testing.TB) int {
	t.Helper()
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		if os.Getenv("AJK_NEED_TUN") != "" {
			t.Fatal(err)
		}
		t.Skip("no TUN here: ", err)
	}
	type ifreq struct {
		name [16]byte
		v    [24]byte
	}
	call := func(fd int, req uintptr, v ...byte) error {
		var r ifreq
		copy(r.name[:], "ajk0")
		copy(r.v[:], v)
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&r))); e != 0 {
			return e
		}
		return nil
	}
	flags := syscall.IFF_TUN | syscall.IFF_NO_PI
	for i := 0; ; i++ {
		if err = call(fd, syscall.TUNSETIFF, byte(flags), byte(flags>>8)); err == nil {
			break
		}
		if i < 20 && err == syscall.EBUSY { // the last test's device
			time.Sleep(50 * time.Millisecond)
			continue
		}
		syscall.Close(fd)
		if os.Getenv("AJK_NEED_TUN") != "" {
			t.Fatal(err)
		}
		t.Skip("no TUN here: ", err)
	}
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(s)
	for _, c := range []struct {
		req uintptr
		v   []byte
	}{
		{syscall.SIOCSIFADDR, []byte{syscall.AF_INET, 0, 0, 0, 198, 18, 0, 2}},
		{syscall.SIOCSIFNETMASK, []byte{syscall.AF_INET, 0, 0, 0, 255, 255, 0, 0}},
		{syscall.SIOCSIFMTU, []byte{tunMTU & 255, tunMTU >> 8, 0, 0}},
		{syscall.SIOCSIFFLAGS, []byte{syscall.IFF_UP | syscall.IFF_RUNNING, 0}},
	} {
		if err := call(s, c.req, c.v...); err != nil {
			t.Fatal(err)
		}
	}
	return fd
}
