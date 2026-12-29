//go:build linux && !386

package main

import (
	"net"
	"syscall"
	"unsafe"
)

// Use the kernel's TCP_INFO prefix. RawConn.Control holds the file descriptor
// open through getsockopt without duplicating it or changing blocking mode.
func sampleTCP(conn net.Conn) tcpSample {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return tcpSample{}
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return tcpSample{}
	}
	var result tcpSample
	err = raw.Control(func(fd uintptr) {
		var info syscall.TCPInfo
		n := uint32(unsafe.Sizeof(info))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&n)), 0)
		if errno == 0 && n == uint32(unsafe.Sizeof(info)) {
			result = tcpSample{ok: 1, rtt: info.Rtt, rto: info.Rto, retrans: info.Total_retrans}
		}
	})
	if err != nil {
		return tcpSample{}
	}
	return result
}
