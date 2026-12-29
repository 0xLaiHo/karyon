//go:build !linux || 386

package main

import "net"

func sampleTCP(net.Conn) tcpSample { return tcpSample{} }
