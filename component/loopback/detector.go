package loopback

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"

	"github.com/metacubex/mihomo/common/callback"
	"github.com/metacubex/mihomo/common/xsync"
	"github.com/metacubex/mihomo/component/iface"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
)

var disableLoopBackDetector, _ = strconv.ParseBool(os.Getenv("DISABLE_LOOPBACK_DETECTOR"))

func init() {
	if features.CMFA {
		disableLoopBackDetector = true
	}
}

var ErrReject = errors.New("reject loopback connection")

type Detector struct {
	connMap       xsync.Map[netip.AddrPort, struct{}]
	packetConnMap xsync.Map[uint16, struct{}]
}

func NewDetector() *Detector {
	if disableLoopBackDetector {
		return nil
	}
	return &Detector{}
}

func (l *Detector) NewConn(conn C.Conn) C.Conn {
	if l == nil {
		return conn
	}
	metadata := C.Metadata{}
	if metadata.SetRemoteAddr(conn.LocalAddr()) != nil {
		return conn
	}
	connAddr := metadata.AddrPort()
	if !connAddr.IsValid() {
		return conn
	}
	l.connMap.Store(connAddr, struct{}{})
	return callback.NewCloseCallbackConn(conn, func() {
		l.connMap.Delete(connAddr)
	})
}

func (l *Detector) NewPacketConn(conn C.PacketConn) C.PacketConn {
	if l == nil {
		return conn
	}
	metadata := C.Metadata{}
	if metadata.SetRemoteAddr(conn.LocalAddr()) != nil {
		return conn
	}
	connAddr := metadata.AddrPort()
	if !connAddr.IsValid() {
		return conn
	}
	port := connAddr.Port()
	l.packetConnMap.Store(port, struct{}{})
	return callback.NewCloseCallbackPacketConn(conn, func() {
		l.packetConnMap.Delete(port)
	})
}

func (l *Detector) CheckConn(metadata *C.Metadata) error {
	if l == nil {
		return nil
	}
	connAddr := metadata.SourceAddrPort()
	if !connAddr.IsValid() {
		return nil
	}
	if _, ok := l.connMap.Load(connAddr); ok {
		return fmt.Errorf("%w to: %s", ErrReject, metadata.RemoteAddress())
	}
	return nil
}

// CheckPacketConn checks the source against previously registered UDP sockets.
func (l *Detector) CheckPacketConn(metadata *C.Metadata) error {
	return l.CheckPacketConnPort(metadata, 0)
}

// CheckPacketConnPort checks a newly allocated UDP port against the local
// source. With no allocated port (zero), it checks the registered sockets.
func (l *Detector) CheckPacketConnPort(metadata *C.Metadata, allocatedPort uint16) error {
	if l == nil {
		return nil
	}
	source := metadata.SourceAddrPort()
	if !source.IsValid() {
		return nil
	}
	if allocatedPort != 0 && allocatedPort != source.Port() {
		return nil
	}

	isLocalIP, err := iface.IsLocalIp(source.Addr())
	if err != nil {
		return err
	}
	if !isLocalIP && !source.Addr().IsLoopback() {
		return nil
	}

	if allocatedPort == 0 {
		if _, registered := l.packetConnMap.Load(source.Port()); !registered {
			return nil
		}
	}
	return fmt.Errorf("%w to: %s", ErrReject, metadata.RemoteAddress())
}
