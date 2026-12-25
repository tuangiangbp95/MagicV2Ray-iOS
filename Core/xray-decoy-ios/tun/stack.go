package tun

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID         = tcpip.NICID(1)
	channelDepth  = 512
	udpIdleExpiry = 90 * time.Second
)

// PacketSink receives outbound IP packets produced by the gVisor stack so the
// Swift NEPacketTunnelProvider can write them to packetFlow.writePackets.
type PacketSink interface {
	WritePacket(pkt []byte, proto int32)
}

// Stack bridges raw L3 IPv4/IPv6 packets from NEPacketTunnelFlow into Xray-core.
type Stack struct {
	ep     *channel.Endpoint
	ip     *stack.Stack
	xray   *core.Instance
	sink   PacketSink
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	TxBytes atomic.Int64
	RxBytes atomic.Int64
}

func New(mtu int, xrayInst *core.Instance, sink PacketSink) (*Stack, error) {
	if mtu < 1280 {
		mtu = 1350
	}
	ep := channel.New(channelDepth, uint32(mtu), "")

	ipStack := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	if err := ipStack.CreateNIC(nicID, ep); err != nil {
		ep.Close()
		ipStack.Close()
		return nil, fmt.Errorf("tun: CreateNIC: %v", err)
	}

	// Enable promiscuous + spoofing so gVisor accepts any destination IP from TUN.
	if err := ipStack.SetPromiscuousMode(nicID, true); err != nil {
		ep.Close()
		ipStack.Close()
		return nil, fmt.Errorf("tun: SetPromiscuousMode: %v", err)
	}
	if err := ipStack.SetSpoofing(nicID, true); err != nil {
		ep.Close()
		ipStack.Close()
		return nil, fmt.Errorf("tun: SetSpoofing: %v", err)
	}

	ipStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := &Stack{
		ep:     ep,
		ip:     ipStack,
		xray:   xrayInst,
		sink:   sink,
		ctx:    ctx,
		cancel: cancel,
	}

	tcpFwd := tcp.NewForwarder(ipStack, 0, 1024, s.handleTCP)
	ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(ipStack, s.handleUDP)
	ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	s.wg.Add(1)
	go s.pumpOutbound()

	return s, nil
}

// PushPacket injects one raw IP packet read from NEPacketTunnelFlow into gVisor.
func (s *Stack) PushPacket(raw []byte) {
	if len(raw) < 20 {
		return
	}
	s.TxBytes.Add(int64(len(raw)))
	var proto tcpip.NetworkProtocolNumber
	switch raw[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	s.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
}

func (s *Stack) pumpOutbound() {
	defer s.wg.Done()
	for {
		pkt := s.ep.ReadContext(s.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		data := v.AsSlice()
		if len(data) > 0 && s.sink != nil {
			s.RxBytes.Add(int64(len(data)))
			var af int32 = 2 // AF_INET
			if pkt.NetworkProtocolNumber == ipv6.ProtocolNumber {
				af = 30 // AF_INET6 on Darwin
			}
			// Copy before passing across gomobile boundary.
			cp := make([]byte, len(data))
			copy(cp, data)
			s.sink.WritePacket(cp, af)
		}
		v.Release()
		pkt.DecRef()
	}
}

func (s *Stack) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	localConn := gonet.NewTCPConn(&wq, ep)
	src := xnet.TCPDestination(xnet.IPAddress(id.RemoteAddress.AsSlice()), xnet.Port(id.RemotePort))
	dst := xnet.TCPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort))

	go func() {
		defer localConn.Close()
		dialCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
		defer cancel()
		dialCtx = session.ContextWithInbound(dialCtx, &session.Inbound{
			Name:   "tun",
			Tag:    "tun-in",
			Source: src,
		})
		remoteConn, derr := core.Dial(dialCtx, s.xray, dst)
		if derr != nil {
			return
		}
		defer remoteConn.Close()
		relayBidirectional(localConn, remoteConn)
	}()
}

func (s *Stack) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	localConn := gonet.NewUDPConn(&wq, ep)
	src := xnet.UDPDestination(xnet.IPAddress(id.RemoteAddress.AsSlice()), xnet.Port(id.RemotePort))
	dst := xnet.UDPDestination(xnet.IPAddress(id.LocalAddress.AsSlice()), xnet.Port(id.LocalPort))

	go func() {
		defer localConn.Close()
		dialCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		defer cancel()
		dialCtx = session.ContextWithInbound(dialCtx, &session.Inbound{
			Name:   "tun",
			Tag:    "tun-in",
			Source: src,
		})
		remoteConn, derr := core.Dial(dialCtx, s.xray, dst)
		if derr != nil {
			return
		}
		defer remoteConn.Close()
		relayUDP(localConn, remoteConn)
	}()
	return true
}

func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func relayUDP(local *gonet.UDPConn, remote net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			_ = remote.SetReadDeadline(time.Now().Add(udpIdleExpiry))
			n, err := remote.Read(buf)
			if n > 0 {
				_, _ = local.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 4096)
	for {
		_ = local.SetReadDeadline(time.Now().Add(udpIdleExpiry))
		n, err := local.Read(buf)
		if n > 0 {
			_, _ = remote.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	<-done
}

func (s *Stack) Close() {
	s.cancel()
	s.ep.Close()
	s.ip.Close()
	s.wg.Wait()
}
