package tun2socks

import (
	"io"
	"net"
)

type Dialer interface {
	DialTCP(addr string) (io.ReadWriteCloser, error)
	DialUDP(addr string) (io.ReadWriteCloser, error)
}

type Printer interface {
	Printf(format string, args ...interface{})
}

func bridge(a io.ReadWriteCloser, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	a.Close()
	b.Close()
	<-done
}

type addrStringer interface {
	String() string
}

func joinHostPort(ip addrStringer, port uint16) string {
	return net.JoinHostPort(ip.String(), itoa(int(port)))
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [6]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
