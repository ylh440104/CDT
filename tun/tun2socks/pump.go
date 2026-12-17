package tun2socks

import (
	"os"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
)

func Pump(f *os.File, ep *channel.Endpoint, mtu int) {
	go inbound(f, ep, mtu)
	go outbound(f, ep)
}

func inbound(f *os.File, ep *channel.Endpoint, mtu int) {
	buf := make([]byte, mtu+128)
	for {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		if n < 20 {
			continue
		}
		p := make([]byte, n)
		copy(p, buf[:n])
		var proto tcpip.NetworkProtocolNumber
		switch p[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(p),
		})
		ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func outbound(f *os.File, ep *channel.Endpoint) {
	for {
		pkt := ep.Read()
		if pkt == nil {
			return
		}
		buf := make([]byte, pkt.Size())
		n := 0
		for _, s := range pkt.AsSlices() {
			n += copy(buf[n:], s)
		}
		pkt.DecRef()
		if n == 0 {
			continue
		}
		if _, err := f.Write(buf[:n]); err != nil {
			return
		}
	}
}
