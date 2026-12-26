package ajkcore

import (
	"os"
	"sync"
	"syscall"
	"time"
)

// tunDev is the VPN interface itself (utun on iOS): AjakTun reads and writes the raw IP packets directly. No SOCKS5, no local ports, no
// second TCP stack in C, no copies through Swift's packetFlow.
type tunDev struct {
	mu     sync.RWMutex // a write never meets a closed (or already re-used) descriptor
	f      *os.File
	fd     int
	closed bool
	head   int // bytes before each packet: the address family on iOS / macOS
}

const (
	tunHead  = 4  // room before every packet that is built here
	tunBatch = 64 // packets read in a row before the ACKs go out
)

// openTun works on a copy of fd: iOS keeps its own.
func openTun(fd int, head int) (*tunDev, error) {
	syscall.ForkLock.RLock()
	n, err := syscall.Dup(fd)
	if err == nil {
		syscall.CloseOnExec(n)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	if err := syscall.SetNonblock(n, true); err != nil {
		syscall.Close(n)
		return nil, err
	}
	return &tunDev{f: os.NewFile(uintptr(n), "tun"), fd: n, head: head}, nil
}

// run reads packets until the device is closed. batch is called after every group of packets that came together.
func (d *tunDev) run(input func([]byte), batch func()) {
	rc, err := d.f.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 65536)
	over := false
	for !over {
		err := rc.Read(func(fd uintptr) bool {
			got := 0
			for got < tunBatch {
				n, err := syscall.Read(int(fd), buf)
				if err == syscall.EINTR {
					continue
				}
				if err == syscall.EAGAIN {
					break
				}
				if err != nil || n <= 0 { // the interface is gone
					over = true
					return true
				}
				got++
				if n > d.head {
					input(buf[d.head:n])
				}
			}
			return got > 0 // false: sleep until there is something
		})
		if err != nil {
			return
		}
		batch()
	}
}

// write sends one packet; p has tunHead free bytes in front of it.
func (d *tunDev) write(p []byte) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return
	}
	if d.head == 4 {
		p[0], p[1], p[2], p[3] = 0, 0, 0, tunFamily(p[4]>>4)
	} else {
		p = p[tunHead:]
	}
	for i := 0; i < 8; i++ {
		_, err := syscall.Write(d.fd, p)
		switch err {
		case syscall.EINTR:
		case syscall.ENOBUFS, syscall.ENOSPC, syscall.EAGAIN: // iOS has not taken the last ones yet
			time.Sleep(200 * time.Microsecond)
		default:
			return
		}
	} // still full: lost like in any network, TCP sends it again
}

func tunFamily(version byte) byte {
	if version == 6 {
		return tunINET6
	}
	return syscall.AF_INET
}

func (d *tunDev) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		d.f.Close() // ends run too
	}
}
