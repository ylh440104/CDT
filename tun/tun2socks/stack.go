package tun2socks

import (
	"fmt"
	"net"
	"strconv"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv6"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/udp"
	"github.com/metacubex/gvisor/pkg/waiter"
)

const nicID = 1

type Options struct {
	MTU     int
	Gateway string
	Dialer  Dialer
}

type Stack struct {
	s   *stack.Stack
	ep  *channel.Endpoint
	mtu int
}

func New(opts Options) (*Stack, error) {
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	ip := net.ParseIP(opts.Gateway).To4()
	if ip == nil {
		return nil, errAddr
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, uint32(mtu), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, fmt.Errorf("%v", err)
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte{ip[0], ip[1], ip[2], ip[3]}),
			PrefixLen: 32,
		},
	}
	if err := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("%v", err)
	}
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
	})
	t := &Stack{s: s, ep: ep, mtu: mtu}
	t.setupTCP(opts.Dialer)
	t.setupUDP(opts.Dialer)
	return t, nil
}

func (t *Stack) setupTCP(d Dialer) {
	fwd := tcp.NewForwarder(t.s, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dst := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		conn := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer conn.Close()
			up, derr := d.DialTCP(dst)
			if derr != nil {
				return
			}
			bridge(conn, up)
		}()
	})
	t.s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
}

func (t *Stack) setupUDP(d Dialer) {
	fwd := udp.NewForwarder(t.s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		dst := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return true
		}
		conn := gonet.NewUDPConn(&wq, ep)
		go func() {
			defer conn.Close()
			up, derr := d.DialUDP(dst)
			if derr != nil {
				return
			}
			bridge(conn, up)
		}()
		return true
	})
	t.s.SetTransportProtocolHandler(udp.ProtocolNumber, fwd.HandlePacket)
}

func (t *Stack) Endpoint() *channel.Endpoint {
	return t.ep
}

func (t *Stack) MTU() int {
	return t.mtu
}
