package outline

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.getoutline.org/sdk/transport"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

type DialerOptions struct {
	Ipc      string
	Prefixes []netip.Prefix
	Mtu      int
	Dns      []netip.Addr
}

func NewStreamDialer(opts DialerOptions) (*StreamDialer, error) {
	if len(opts.Prefixes) == 0 {
		return nil, fmt.Errorf("at least one tunnel address is required")
	}
	if opts.Mtu == 0 {
		opts.Mtu = 1408
	}
	var localAddresses []netip.Addr
	for _, prefix := range opts.Prefixes {
		if !prefix.IsValid() {
			return nil, fmt.Errorf("invalid tunnel prefix %q", prefix)
		}
		localAddresses = append(localAddresses, prefix.Addr())
	}
	for _, dns := range opts.Dns {
		if !dns.IsValid() {
			return nil, fmt.Errorf("invalid DNS address %q", dns)
		}
	}

	tun, tnet, err := netstack.CreateNetTUN(localAddresses, opts.Dns, opts.Mtu)
	if err != nil {
		return nil, fmt.Errorf("failed to create network tun: %v", err)
	}

	awgLogger := device.Logger{
		Verbosef: func(format string, args ...any) {
		},
		Errorf: func(format string, args ...any) {
		},
	}

	dev := device.NewDevice(tun, conn.NewDefaultBind(), &awgLogger)
	if err := dev.IpcSet(opts.Ipc); err != nil {
		dev.Close()
		return nil, fmt.Errorf("failed to configure device: %w", err)
	}

	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("failed to start awg device: %w", err)
	}

	return &StreamDialer{
		tnet:   tnet,
		device: dev,
	}, nil
}

var _ transport.StreamDialer = (*StreamDialer)(nil)

type StreamDialer struct {
	tnet      *netstack.Net
	device    *device.Device
	closeOnce sync.Once
}

// Close releases the WireGuard device and its userspace network stack.
func (d *StreamDialer) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		if d.device != nil {
			d.device.Close()
		} else if d.tnet != nil {
			_ = d.tnet.Close()
		}
	})
	return nil
}

func (d *StreamDialer) DialStream(ctx context.Context, raddr string) (transport.StreamConn, error) {
	if d == nil || d.tnet == nil {
		return nil, net.ErrClosed
	}
	host, port, err := net.SplitHostPort(raddr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse raddr: %v", err)
	}
	if l := len(host); l > 0 && host[l-1] == '.' {
		host = host[:l-1]
		raddr = net.JoinHostPort(host, port)
	}

	conn, err := d.tnet.DialContext(ctx, "tcp", raddr)
	if err != nil {
		return nil, err
	}

	return conn.(*gonet.TCPConn), nil
}
