// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package udp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	quic "github.com/quic-go/quic-go"
)

// QUIC datagram relay (RFC 9221) for udp proxies. Every datagram carries a
// compact binary header so multiple proxies can share one quic connection:
//
//	[0]      version (dgramFrameVersion)
//	[1]      len(proxyName)
//	[2:2+n]  proxyName
//	[+0]     len(addr)
//	[+1:+1+a] addr — the udp user address "ip:port" (direction-independent:
//	          frps->frpc it identifies the sender, frpc->frps the reply target)
//	[rest]   raw udp payload
//
// Unlike msg.UDPPacket over the work connection, payloads are neither
// JSON-wrapped nor base64-encoded, and delivery is unreliable and unordered:
// a lost datagram is simply lost, which is exactly what the tunneled
// protocols (DTLS, WireGuard, RTP) expect from a udp path.
const dgramFrameVersion = 0xF1

// dgramFrameBudget caps the whole encoded frame. quic-go's SendDatagram
// rejects a frame larger than min(peer MaxDatagramFrameSize, currentMTUEstimate)
// with a DatagramTooLargeError (mapped to ErrDatagramTooLarge -> reliable-stream
// fallback). The residual risk is a narrow accept-then-drop race: SendDatagram
// accepts against the current estimate, the estimate then drops before packing
// (path migration / PMTUD reset) and the frame is silently lost; for tunneled
// DTLS that is recovered by DTLS retransmit, so non-fatal. The budget stays
// under the packet size QUIC is known to use to keep that race rare; anything
// that still does not fit — rejected here or via DatagramTooLargeError — falls
// back to the reliable stream.
//
// The reserve covers the real per-packet overhead of a datagram-only QUIC
// packet: ~1 (first byte) + 8 (DCID) + 4 (pkt#) + 1 (DATAGRAM type) + 2 (length)
// + 16 (AEAD tag) ~= 32 bytes, plus a small margin for a co-packed ACK. The old
// 100-byte reserve carried ~70 bytes of pure headroom and left full-size IPv6
// DTLS records (1280 IPv6-min + 38 DTLS + ~33 frp header ~= 1351 bytes) above
// the budget, forcing them onto the reliable stream. At initialPacketSize 1420
// (wire 1448 <= the measured 1476 CN<->VPS path MTU), reserve 45 -> budget 1375:
// IPv6's 1351 rides the datagram path with ~24 bytes to spare, and the on-wire
// QUIC packet (1351 + ~32 overhead ~= 1383) still fits the 1420 initial packet
// size with ~37 bytes of margin.
//
// The default matches quic-go's 1280-byte default initial packet size.
// When transport.quic.initialPacketSize is configured (see
// pkg/config/v1.QUICOptions), SetDatagramBudgetForInitialPacketSize
// raises the budget to match. Keep tunnel-side MTUs sized so encoded
// frames (payload + 38 DTLS + ~33 frame header) stay under the budget.
var dgramFrameBudget = 1280 - 45

// SetDatagramBudgetForInitialPacketSize derives the datagram frame budget
// from the configured QUIC initial packet size. Call once at startup,
// before any QUIC connection is established; size 0 keeps the default.
func SetDatagramBudgetForInitialPacketSize(size int) {
	if size > 0 {
		dgramFrameBudget = size - 45
	}
}

// ClampQUICInitialPacketSize maps the configured value onto quic-go's
// accepted range; 0 means "use the library default".
func ClampQUICInitialPacketSize(size int) uint16 {
	if size <= 0 {
		return 0
	}
	return uint16(min(max(size, 1200), 1452))
}

// BrutalBandwidthBytes converts the configured Mbps rate to the bytes/s
// value the quic-go fork's Config.BrutalBandwidth expects; 0 stays 0
// (loss-based congestion control).
func BrutalBandwidthBytes(mbps int) uint64 {
	if mbps <= 0 {
		return 0
	}
	return uint64(mbps) * 1_000_000 / 8
}

// ErrDatagramTooLarge is returned by Send when the frame exceeds what the
// QUIC connection can currently carry; callers should fall back to the
// reliable work-connection stream for that packet.
var ErrDatagramTooLarge = errors.New("udp datagram too large for quic path")

type dgramHandler func(remoteAddr *net.UDPAddr, payload []byte)

// DatagramMux fans incoming QUIC datagrams of one connection out to the
// registered proxies, and encodes outgoing ones.
type DatagramMux struct {
	qc *quic.Conn

	mu       sync.RWMutex
	handlers map[string]dgramHandler

	// non-nil while the connection is the primary path of a bond
	bond atomic.Pointer[Bond]
}

var (
	dgramMusMu sync.Mutex
	dgramMuxes = map[*quic.Conn]*DatagramMux{}
)

// DatagramMuxFor returns the mux of a quic connection, creating it and
// starting its receive loop on first use. The mux removes itself when the
// connection dies.
func DatagramMuxFor(qc *quic.Conn) *DatagramMux {
	dgramMusMu.Lock()
	defer dgramMusMu.Unlock()
	if m, ok := dgramMuxes[qc]; ok {
		return m
	}
	m := &DatagramMux{
		qc:       qc,
		handlers: make(map[string]dgramHandler),
	}
	dgramMuxes[qc] = m
	go m.receiveLoop()
	return m
}

func (m *DatagramMux) receiveLoop() {
	defer func() {
		dgramMusMu.Lock()
		delete(dgramMuxes, m.qc)
		dgramMusMu.Unlock()
	}()
	ctx := m.qc.Context()
	for {
		data, err := m.qc.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if len(data) == 0 {
			continue
		}
		if data[0] == dgramFrameVersion {
			m.dispatch(data)
			continue
		}
		// bond frames (data/ping) on the primary path
		if b := m.bond.Load(); b != nil {
			if p := b.primary; p != nil {
				b.handle(p, data)
			}
		}
	}
}

// dispatch hands one 0xF1 frame to its proxy's handler.
func (m *DatagramMux) dispatch(data []byte) {
	name, addr, payload, err := decodeDgramFrame(data)
	if err != nil {
		return
	}
	m.mu.RLock()
	h := m.handlers[name]
	m.mu.RUnlock()
	if h != nil {
		h(addr, payload)
	}
}

// Register installs the receive handler for a proxy, replacing any previous
// one (a new work connection re-registers with its fresh channels).
func (m *DatagramMux) Register(name string, h dgramHandler) {
	m.mu.Lock()
	m.handlers[name] = h
	m.mu.Unlock()
}

func (m *DatagramMux) Unregister(name string) {
	m.mu.Lock()
	delete(m.handlers, name)
	m.mu.Unlock()
}

// Send relays one udp packet as an unreliable QUIC datagram. Returns
// ErrDatagramTooLarge when it doesn't fit the connection's current datagram
// budget (caller falls back to the stream).
func (m *DatagramMux) Send(name string, remoteAddr *net.UDPAddr, payload []byte) error {
	if b := m.bond.Load(); b != nil {
		if handled, err := b.trySend(name, remoteAddr, payload); handled {
			return err
		}
	}
	frame, err := encodeDgramFrame(name, remoteAddr, payload)
	if err != nil {
		return err
	}
	err = m.qc.SendDatagram(frame)
	if err != nil {
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			return ErrDatagramTooLarge
		}
		return err
	}
	return nil
}

func encodeDgramFrame(name string, remoteAddr *net.UDPAddr, payload []byte) ([]byte, error) {
	return buildDgramFrame(0, name, remoteAddr, payload)
}

// buildDgramFrame encodes a 0xF1 frame after headroom bytes reserved for an
// outer header (the bond's 0xF2 header); the budget covers the whole frame.
func buildDgramFrame(headroom int, name string, remoteAddr *net.UDPAddr, payload []byte) ([]byte, error) {
	if remoteAddr == nil {
		return nil, errors.New("udp datagram without remote address")
	}
	addr := remoteAddr.String()
	if len(name) > 255 || len(addr) > 255 {
		return nil, fmt.Errorf("udp datagram header field too long: name %d, addr %d", len(name), len(addr))
	}
	// Enforce the budget before building the frame: MTU-sized payloads
	// commonly exceed it and fall back to the stream, so don't pay an
	// allocation and copy just to throw the frame away.
	frameLen := headroom + 3 + len(name) + len(addr) + len(payload)
	if frameLen > dgramFrameBudget {
		return nil, ErrDatagramTooLarge
	}
	frame := make([]byte, headroom, frameLen)
	frame = append(frame, dgramFrameVersion, byte(len(name)))
	frame = append(frame, name...)
	frame = append(frame, byte(len(addr)))
	frame = append(frame, addr...)
	frame = append(frame, payload...)
	return frame, nil
}

func decodeDgramFrame(data []byte) (name string, remoteAddr *net.UDPAddr, payload []byte, err error) {
	if len(data) < 3 || data[0] != dgramFrameVersion {
		err = errors.New("malformed udp datagram frame")
		return
	}
	nameLen := int(data[1])
	if len(data) < 2+nameLen+1 {
		err = errors.New("malformed udp datagram frame: name")
		return
	}
	name = string(data[2 : 2+nameLen])
	addrLen := int(data[2+nameLen])
	addrStart := 2 + nameLen + 1
	if len(data) < addrStart+addrLen {
		err = errors.New("malformed udp datagram frame: addr")
		return
	}
	// The address comes off the wire; accept only numeric "ip:port".
	// net.ResolveUDPAddr would resolve hostnames, letting a peer stall the
	// connection's shared receive loop on DNS lookups.
	ap, perr := netip.ParseAddrPort(string(data[addrStart : addrStart+addrLen]))
	if perr != nil {
		err = errors.New("malformed udp datagram frame: addr not numeric ip:port")
		return
	}
	remoteAddr = net.UDPAddrFromAddrPort(ap)
	payload = data[addrStart+addrLen:]
	return
}
