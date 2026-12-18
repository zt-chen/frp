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
	"cmp"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
)

// Multipath bonding of the QUIC datagram lane.
//
// A bond groups the client's primary QUIC connection (the one carrying the
// control stream and all work connections) with extra QUIC connections the
// client dials to other server addresses — typically the same frps reached
// over a different uplink. Datagrams of udp proxies with quicDatagrams are
// then spread over every live path, so one tunneled flow can use the sum of
// the uplinks, and the receiver restores the original order.
//
// Two frame types join the 0xF1 data frame on the datagram lane:
//
//	data  [0]=0xF2 [1:5]=seq (u32, big endian) [5:]=a complete 0xF1 frame
//	ping  [0]=0xF3 [1]=flags [2:6]=committed [6:10]=counter [10:14]=echo
//	      [14:18]=fbRx (optional: peers before the rate control send 14 bytes)
//
// seq numbers every bonded datagram of the bond in send order. A ping goes
// out on every path every bondPingInterval and carries:
//   - committed: every seq below it was handed to some path's send queue
//     before this ping, so — paths being FIFO — any of them sent on this
//     path has already arrived or is lost. The receiver uses it to stop
//     waiting for gaps without a timeout.
//   - counter/echo: the sender's ping number and the newest peer ping number
//     seen on this path. An echo proves the path works in both directions;
//     a path is only used for sending while it has a recent echo.
//   - flags: bit 0 = the sender wants bonding. The client is authoritative:
//     the server bonds its sends only while the client's flag is set.
//   - fbRx: how many data frames had arrived on this path when the echoed
//     ping arrived; drives the per-path rate control (bond_rate.go).
//
// Nothing is sent as 0xF2 before the peer has echoed a ping, so a peer
// without bonding support keeps getting plain 0xF1 frames. With bonding
// switched off the send path is the unbonded one, frame for frame.
const (
	bondDataVersion   = 0xF2
	bondPingVersion   = 0xF3
	bondDataHeaderLen = 5
	bondPingLen       = 14
	bondPingLenFb     = 18

	bondFlagWantBond = 0x01

	bondPingInterval  = 100 * time.Millisecond
	bondPathDeadAfter = 1500 * time.Millisecond
	// A path whose send queue holds fewer datagrams than this is preferred
	// in RTT order; the queue only grows while congestion control or pacing
	// holds the path back, so this spills to the next path once the faster
	// one is saturated, without adding much queueing delay.
	bondSpillQueueLen = 8
	bondReorderWindow = 8192
	// The reorder wait is only a fallback: a gap is normally given up as
	// soon as every live path has delivered something sent after it (data,
	// or a ping's committed mark at least every bondPingInterval). The
	// timer covers lost pings and dying paths, so it is generous: firing
	// early hands packets still in flight on the slower path over as late
	// arrivals. Adaptive wait = 2 x the RTT spread of the live paths (the
	// forward delay difference grows with queueing) + one ping interval +
	// a jitter margin.
	bondReorderMargin  = 25 * time.Millisecond
	bondMinReorderWait = 100 * time.Millisecond
	bondMaxReorderWait = time.Second
	bondPingRing       = 64
	// Frames wait in the bond's send queue for a path with budget at most
	// this long (then they are dropped, like at any bottleneck queue), and
	// the queue holds at most this many.
	bondQueueMaxDelay = 60 * time.Millisecond
	bondQueueMaxLen   = 4096
)

// BondRole says which end of the bond this is.
type BondRole int

const (
	// BondRoleClient: the local switch drives both directions (the client
	// tells the server through the ping flag).
	BondRoleClient BondRole = iota
	// BondRoleServer: bonds its sends only while both its own switch and
	// the client's flag are on.
	BondRoleServer
)

type BondOptions struct {
	Role BondRole
	// Enabled is the initial state of the local switch.
	Enabled bool
	// ReorderTimeout caps how long the receiver holds packets behind a
	// gap. 0 derives it from the paths' RTT spread.
	ReorderTimeout time.Duration
}

var errBondClosed = errors.New("bond closed")

// Bond is the multipath datagram lane of one primary QUIC connection.
type Bond struct {
	mux  *DatagramMux
	role BondRole

	enabled   atomic.Bool
	peerWants atomic.Bool
	fixedWait time.Duration

	pathsMu sync.RWMutex
	paths   []*bondPath
	primary *bondPath
	closed  bool

	q          *sendQueue
	nextSeq    uint32 // owned by sendLoop
	committed  atomic.Uint32
	queueDrops atomic.Uint64
	unbonded   atomic.Uint64 // queued frames sent plain: no path was usable

	rx *reorderer

	closeOnce sync.Once
	done      chan struct{}
}

type pingRecord struct {
	counter uint32
	at      int64
	txPkts  uint32 // data frames sent on the path before this ping
	txBytes uint64
}

type bondPath struct {
	bond    *Bond
	qc      *quic.Conn
	label   string
	primary bool
	addedAt time.Time

	srtt atomic.Int64 // ns, refreshed by the ping loop

	pingMu      sync.Mutex
	pingCounter uint32
	pingRing    [bondPingRing]pingRecord

	// newest peer ping counter (high 32 bits) and rxData when it arrived
	peerFb        atomic.Uint64
	lastConfirmed atomic.Int64 // unix ns: send time of the newest ping of ours the peer echoed
	lastRx        atomic.Int64 // unix ns: last frame of any kind received on this path

	txPackets, txBytes atomic.Uint64 // bonded data frames only
	rxPackets, rxBytes atomic.Uint64 // every frame
	rxData             atomic.Uint32 // bonded data frames

	rate pathRate
}

// BondFor returns the bond rooted at primary, creating it on first use.
func BondFor(primary *quic.Conn, opts BondOptions) *Bond {
	m := DatagramMuxFor(primary)
	if b := m.bond.Load(); b != nil {
		return b
	}
	b := &Bond{
		mux:       m,
		role:      opts.Role,
		fixedWait: opts.ReorderTimeout,
		q:         newSendQueue(),
		done:      make(chan struct{}),
	}
	b.enabled.Store(opts.Enabled)
	b.rx = newReorderer(b)
	b.primary = b.newPath(primary, primary.RemoteAddr().String(), true)
	b.paths = []*bondPath{b.primary}
	if !m.bond.CompareAndSwap(nil, b) {
		return m.bond.Load()
	}
	go b.primary.pingLoop()
	go b.sendLoop()
	go func() {
		select {
		case <-primary.Context().Done():
		case <-b.done:
		}
		b.Close()
	}()
	return b
}

// ExistingBond returns the bond rooted at primary, or nil.
func ExistingBond(primary *quic.Conn) *Bond {
	dgramMusMu.Lock()
	m := dgramMuxes[primary]
	dgramMusMu.Unlock()
	if m == nil {
		return nil
	}
	return m.bond.Load()
}

func (b *Bond) newPath(qc *quic.Conn, label string, primary bool) *bondPath {
	p := &bondPath{bond: b, qc: qc, label: label, primary: primary, addedAt: time.Now()}
	p.srtt.Store(int64(qc.ConnectionStats().SmoothedRTT))
	return p
}

// AddPath joins another QUIC connection to the bond. The bond owns it from
// now on: it is closed with the bond, and leaves the bond when it dies.
func (b *Bond) AddPath(qc *quic.Conn, label string) error {
	if !qc.ConnectionState().SupportsDatagrams {
		return errors.New("bond path does not support quic datagrams")
	}
	p := b.newPath(qc, label, false)
	b.pathsMu.Lock()
	if b.closed {
		b.pathsMu.Unlock()
		_ = qc.CloseWithError(0, "bond closed")
		return errBondClosed
	}
	b.paths = append(b.paths, p)
	b.pathsMu.Unlock()

	go p.receiveLoop()
	go p.pingLoop()
	go func() {
		select {
		case <-qc.Context().Done():
		case <-b.done:
		}
		b.removePath(p)
	}()
	return nil
}

func (b *Bond) removePath(p *bondPath) {
	b.pathsMu.Lock()
	b.paths = slices.DeleteFunc(b.paths, func(x *bondPath) bool { return x == p })
	b.pathsMu.Unlock()
	b.rx.forgetPath(p)
}

// PrimaryFailed reports that nothing has arrived on the primary path for
// longer than after, while another path has been joined for that long and
// is alive. The client uses it to move its session off a dead uplink
// without waiting for the QUIC idle timeout.
func (b *Bond) PrimaryFailed(after time.Duration) bool {
	now := time.Now()
	if b.primary == nil || !b.primary.connAlive() {
		return false
	}
	if now.UnixNano()-b.primary.lastRx.Load() <= int64(after) {
		return false
	}
	b.pathsMu.RLock()
	defer b.pathsMu.RUnlock()
	for _, p := range b.paths {
		if !p.primary && p.rxAlive(now.UnixNano()) && now.Sub(p.addedAt) > after {
			return true
		}
	}
	return false
}

// Close tears the bond down and closes every non-primary path.
func (b *Bond) Close() {
	b.closeOnce.Do(func() {
		close(b.done)
		b.pathsMu.Lock()
		b.closed = true
		paths := slices.Clone(b.paths)
		b.pathsMu.Unlock()
		for _, p := range paths {
			if !p.primary {
				_ = p.qc.CloseWithError(0, "bond closed")
			}
		}
		b.rx.close()
		b.mux.bond.CompareAndSwap(b, nil)
	})
}

// Done is closed when the bond is torn down.
func (b *Bond) Done() <-chan struct{} { return b.done }

// SetEnabled flips the local switch at runtime.
func (b *Bond) SetEnabled(v bool) { b.enabled.Store(v) }

func (b *Bond) Enabled() bool { return b.enabled.Load() }

// effective reports whether this end bonds its sends right now.
func (b *Bond) effective() bool {
	if !b.enabled.Load() {
		return false
	}
	if b.role == BondRoleServer {
		return b.peerWants.Load()
	}
	return true
}

func (p *bondPath) connAlive() bool { return p.qc.Context().Err() == nil }

func (p *bondPath) txAlive(now int64) bool {
	return p.connAlive() && now-p.lastConfirmed.Load() < int64(bondPathDeadAfter)
}

func (p *bondPath) rxAlive(now int64) bool {
	return p.connAlive() && now-p.lastRx.Load() < int64(bondPathDeadAfter)
}

// sendCandidates returns the paths usable for sending, fastest first.
func (b *Bond) sendCandidates() []*bondPath {
	now := time.Now().UnixNano()
	b.pathsMu.RLock()
	out := make([]*bondPath, 0, len(b.paths))
	for _, p := range b.paths {
		if p.txAlive(now) {
			out = append(out, p)
		}
	}
	b.pathsMu.RUnlock()
	slices.SortStableFunc(out, func(x, y *bondPath) int {
		return cmp.Compare(x.srtt.Load(), y.srtt.Load())
	})
	return out
}

func (b *Bond) rxLivePaths() []*bondPath {
	now := time.Now().UnixNano()
	b.pathsMu.RLock()
	defer b.pathsMu.RUnlock()
	out := make([]*bondPath, 0, len(b.paths))
	for _, p := range b.paths {
		if p.rxAlive(now) {
			out = append(out, p)
		}
	}
	return out
}

// sendOrder ranks paths (sorted fastest first) for one datagram: paths with
// room below the spill mark in RTT order, then the rest by queue length.
func sendOrder(paths []*bondPath) []*bondPath {
	type ranked struct {
		p *bondPath
		q int
	}
	fast := make([]*bondPath, 0, len(paths))
	var slow []ranked
	for _, p := range paths {
		q := p.qc.DatagramSendQueueLen()
		if q < bondSpillQueueLen {
			fast = append(fast, p)
		} else {
			slow = append(slow, ranked{p, q})
		}
	}
	slices.SortStableFunc(slow, func(a, b ranked) int { return cmp.Compare(a.q, b.q) })
	for _, r := range slow {
		fast = append(fast, r.p)
	}
	return fast
}

// bondFullWait is how long the sender sleeps when every path's queue is
// full before looking again; the queues hold several ms of traffic.
const bondFullWait = 300 * time.Microsecond

// trySend queues one udp packet on the bond. handled=false means the bond
// is not in use right now and the caller sends it the unbonded way.
func (b *Bond) trySend(name string, addr *net.UDPAddr, payload []byte) (handled bool, err error) {
	if !b.effective() || len(b.sendCandidates()) == 0 {
		return false, nil
	}
	frame, err := buildDgramFrame(bondDataHeaderLen, name, addr, payload)
	if err != nil {
		return true, err
	}
	frame[0] = bondDataVersion
	if !b.q.push(frame, time.Now().UnixNano()) {
		b.queueDrops.Add(1)
	}
	return true, nil
}

// sendLoop hands queued frames to paths: the fastest path with budget and
// room first. Sequence numbers are assigned here, in send order.
func (b *Bond) sendLoop() {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		item, ok := b.q.peek()
		if !ok {
			select {
			case <-b.q.notify:
				continue
			case <-b.done:
				return
			}
		}
		now := time.Now().UnixNano()
		if now-item.at > int64(bondQueueMaxDelay) {
			b.q.pop()
			b.queueDrops.Add(1)
			continue
		}
		paths := b.sendCandidates()
		if len(paths) == 0 {
			// Nothing usable (the peer stopped echoing, or the switch went
			// off and the server side stopped bonding): send the inner
			// plain frame on the primary, as the unbonded path would.
			b.q.pop()
			if b.mux.qc.TrySendDatagram(item.frame[bondDataHeaderLen:]) == nil {
				b.unbonded.Add(1)
			} else {
				b.queueDrops.Add(1)
			}
			continue
		}
		sent, wait := b.dispatch(item.frame, paths, now)
		if sent {
			b.q.pop()
			continue
		}
		wait = min(max(wait, 50*time.Microsecond), 2*time.Millisecond)
		timer.Reset(wait)
		select {
		case <-timer.C:
		case <-b.done:
			return
		}
	}
}

// dispatch tries to send frame on one of paths. sent=true also when the
// frame had to be dropped (too large for every path); otherwise wait says
// when a path may take it.
func (b *Bond) dispatch(frame []byte, paths []*bondPath, now int64) (sent bool, wait time.Duration) {
	wait = bondFullWait
	tooLarge := 0
	order := sendOrder(paths)
	// Pass 1 fills each path only up to its soft tier, so a moderate load
	// spreads over the paths below their caps; pass 2 uses the full caps.
	for pass := 0; pass < 2; pass++ {
		soft := pass == 0
		for _, p := range order {
			if soft {
				if !p.rate.takeSoft(len(frame), now) {
					continue
				}
			} else if !p.rate.take(len(frame), now) {
				wait = min(wait, p.rate.waitFor(len(frame), now))
				continue
			}
			binary.BigEndian.PutUint32(frame[1:5], b.nextSeq)
			err := p.qc.TrySendDatagram(frame)
			if err == nil {
				b.nextSeq++
				// Published after the frame is queued: a ping that reads
				// committed must only cover frames already in a path's FIFO.
				b.committed.Store(b.nextSeq)
				p.txPackets.Add(1)
				p.txBytes.Add(uint64(len(frame)))
				return true, 0
			}
			p.rate.refund(len(frame), soft)
			var tl *quic.DatagramTooLargeError
			if errors.As(err, &tl) && !soft {
				tooLarge++
			}
			// queue full, or the connection is gone (it leaves the
			// candidates once its echoes stop)
		}
	}
	if tooLarge == len(paths) {
		b.queueDrops.Add(1)
		return true, 0
	}
	return false, wait
}

func (p *bondPath) pingLoop() {
	t := time.NewTicker(bondPingInterval)
	defer t.Stop()
	ctx := p.qc.Context()
	for {
		srtt := p.qc.ConnectionStats().SmoothedRTT
		p.srtt.Store(int64(srtt))
		p.rate.checkStale(time.Now().UnixNano(), uint32(p.txPackets.Load()), srtt)
		p.sendPing()
		select {
		case <-ctx.Done():
			return
		case <-p.bond.done:
			return
		case <-t.C:
		}
	}
}

func (p *bondPath) sendPing() {
	now := time.Now().UnixNano()
	p.pingMu.Lock()
	p.pingCounter++
	if p.pingCounter == 0 { // 0 means "no echo"
		p.pingCounter = 1
	}
	c := p.pingCounter
	p.pingRing[c%bondPingRing] = pingRecord{
		counter: c, at: now,
		txPkts: uint32(p.txPackets.Load()), txBytes: p.txBytes.Load(),
	}
	p.pingMu.Unlock()

	var flags byte
	if p.bond.enabled.Load() {
		flags |= bondFlagWantBond
	}
	fb := p.peerFb.Load()
	frame := make([]byte, bondPingLenFb)
	frame[0] = bondPingVersion
	frame[1] = flags
	binary.BigEndian.PutUint32(frame[2:6], p.bond.committed.Load())
	binary.BigEndian.PutUint32(frame[6:10], c)
	binary.BigEndian.PutUint32(frame[10:14], uint32(fb>>32))
	binary.BigEndian.PutUint32(frame[14:18], uint32(fb))
	// Never blocks: a ping must not stall on a dead path, nor be dropped
	// on a merely busy one (that would look like a dead path to the peer).
	_ = p.qc.SendDatagramOverflow(frame)
}

func (p *bondPath) echoRecord(echo uint32) (pingRecord, bool) {
	p.pingMu.Lock()
	defer p.pingMu.Unlock()
	r := p.pingRing[echo%bondPingRing]
	return r, r.counter == echo && r.at > 0
}

func (p *bondPath) receiveLoop() {
	ctx := p.qc.Context()
	for {
		data, err := p.qc.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		p.bond.handle(p, data)
	}
}

// handle processes one datagram received on path p.
func (b *Bond) handle(p *bondPath, data []byte) {
	if len(data) == 0 {
		return
	}
	now := time.Now().UnixNano()
	p.lastRx.Store(now)
	p.rxPackets.Add(1)
	p.rxBytes.Add(uint64(len(data)))
	switch data[0] {
	case dgramFrameVersion:
		b.mux.dispatch(data)
	case bondDataVersion:
		if len(data) < bondDataHeaderLen {
			return
		}
		seq := binary.BigEndian.Uint32(data[1:5])
		p.rxData.Add(1)
		b.rx.onData(p, seq, data[bondDataHeaderLen:])
	case bondPingVersion:
		if len(data) < bondPingLen {
			return
		}
		flags := data[1]
		committed := binary.BigEndian.Uint32(data[2:6])
		counter := binary.BigEndian.Uint32(data[6:10])
		echo := binary.BigEndian.Uint32(data[10:14])
		if b.role == BondRoleServer {
			b.peerWants.Store(flags&bondFlagWantBond != 0)
		}
		// every data frame sent before this ping has been handled by now:
		// the path is FIFO and this loop sequential
		p.peerFb.Store(uint64(counter)<<32 | uint64(p.rxData.Load()))
		if echo != 0 {
			if rec, ok := p.echoRecord(echo); ok {
				for {
					cur := p.lastConfirmed.Load()
					if rec.at <= cur || p.lastConfirmed.CompareAndSwap(cur, rec.at) {
						break
					}
				}
				if len(data) >= bondPingLenFb {
					fbRx := binary.BigEndian.Uint32(data[14:18])
					p.rate.onFeedback(rec.at, rec.txPkts, rec.txBytes, fbRx, now, time.Duration(p.srtt.Load()))
				}
			}
		}
		b.rx.onPassed(p, committed)
	}
}

// reorderWait is how long the receiver holds packets behind a gap.
func (b *Bond) reorderWait() time.Duration {
	if b.fixedWait > 0 {
		return b.fixedWait
	}
	live := b.rxLivePaths()
	if len(live) < 2 {
		return bondMinReorderWait
	}
	lo, hi := live[0].srtt.Load(), live[0].srtt.Load()
	for _, p := range live[1:] {
		lo = min(lo, p.srtt.Load())
		hi = max(hi, p.srtt.Load())
	}
	w := 2*time.Duration(hi-lo) + bondPingInterval + bondReorderMargin
	return min(max(w, bondMinReorderWait), bondMaxReorderWait)
}

// BondPathStatus describes one path of a bond.
type BondPathStatus struct {
	Label     string  `json:"label"`
	Primary   bool    `json:"primary"`
	TxAlive   bool    `json:"txAlive"`
	RxAlive   bool    `json:"rxAlive"`
	SRTTMs    float64 `json:"srttMs"`
	Queue     int     `json:"queue"`
	TxPackets uint64  `json:"txPackets"`
	TxBytes   uint64  `json:"txBytes"`
	RxPackets uint64  `json:"rxPackets"`
	RxBytes   uint64  `json:"rxBytes"`
	// rate control: CapMbps 0 = uncapped; loss and delivery of the last
	// feedback interval of this end's sends on the path
	CapMbps       float64 `json:"capMbps"`
	LossPct       float64 `json:"lossPct"`
	DeliveredMbps float64 `json:"deliveredMbps"`
	Cuts          uint64  `json:"cuts"`
}

// BondStatus is a snapshot of a bond for the admin API.
type BondStatus struct {
	Enabled       bool             `json:"enabled"`
	Bonding       bool             `json:"bonding"`
	PeerWantsBond bool             `json:"peerWantsBond"`
	ReorderWaitMs float64          `json:"reorderWaitMs"`
	Delivered     uint64           `json:"delivered"`
	Lost          uint64           `json:"lost"`
	Late          uint64           `json:"late"`
	Duplicate     uint64           `json:"duplicate"`
	Timeouts      uint64           `json:"timeouts"`
	SendQueue     int              `json:"sendQueue"`
	QueueDrops    uint64           `json:"queueDrops"`
	Unbonded      uint64           `json:"unbonded"`
	Paths         []BondPathStatus `json:"paths"`
}

func (b *Bond) Status() BondStatus {
	now := time.Now().UnixNano()
	st := BondStatus{
		Enabled:       b.enabled.Load(),
		PeerWantsBond: b.peerWants.Load(),
		ReorderWaitMs: float64(b.reorderWait()) / float64(time.Millisecond),
		Delivered:     b.rx.delivered.Load(),
		Lost:          b.rx.lost.Load(),
		Late:          b.rx.late.Load(),
		Duplicate:     b.rx.dup.Load(),
		Timeouts:      b.rx.timeouts.Load(),
		SendQueue:     b.q.len(),
		QueueDrops:    b.queueDrops.Load(),
		Unbonded:      b.unbonded.Load(),
	}
	st.Bonding = b.effective() && len(b.sendCandidates()) > 0
	b.pathsMu.RLock()
	for _, p := range b.paths {
		rs := p.rate.status()
		st.Paths = append(st.Paths, BondPathStatus{
			CapMbps:       rs.capBps * 8 / 1e6,
			LossPct:       rs.loss * 100,
			DeliveredMbps: rs.delivered * 8 / 1e6,
			Cuts:          rs.cuts,
			Label:         p.label,
			Primary:       p.primary,
			TxAlive:       p.txAlive(now),
			RxAlive:       p.rxAlive(now),
			SRTTMs:        float64(p.srtt.Load()) / float64(time.Millisecond),
			Queue:         p.qc.DatagramSendQueueLen(),
			TxPackets:     p.txPackets.Load(),
			TxBytes:       p.txBytes.Load(),
			RxPackets:     p.rxPackets.Load(),
			RxBytes:       p.rxBytes.Load(),
		})
	}
	b.pathsMu.RUnlock()
	return st
}

// reorderer restores send order of bonded datagrams. A gap (missing seq)
// holds back everything after it until one of:
//   - the packet arrives;
//   - every live path has delivered something sent after it (paths are
//     FIFO, so it is lost) — learnt from later data and from ping
//     "committed" marks;
//   - the reorder wait expires.
type reorderer struct {
	bond *Bond

	mu      sync.Mutex
	next    uint32
	slots   []rxSlot
	pending int
	passed  map[*bondPath]uint32 // every seq below this, if sent on the path, has arrived or is lost
	timer   *time.Timer
	timerAt time.Time
	closed  bool

	delivered, lost, late, dup, timeouts atomic.Uint64
}

type rxSlot struct {
	used bool
	seq  uint32
	at   time.Time
	data []byte
}

func newReorderer(b *Bond) *reorderer {
	return &reorderer{
		bond:   b,
		slots:  make([]rxSlot, bondReorderWindow),
		passed: make(map[*bondPath]uint32),
	}
}

// seqAfter reports a > b in serial-number arithmetic.
func seqAfter(a, b uint32) bool { return int32(a-b) > 0 }

func (r *reorderer) notePassed(p *bondPath, v uint32) {
	if cur, ok := r.passed[p]; !ok || seqAfter(v, cur) {
		r.passed[p] = v
	}
}

func (r *reorderer) deliver(data []byte) {
	r.delivered.Add(1)
	r.bond.mux.dispatch(data)
}

func (r *reorderer) onData(p *bondPath, seq uint32, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.notePassed(p, seq+1)
	d := int32(seq - r.next)
	if d < 0 {
		// Arrived after its gap was given up: still worth delivering,
		// the tunneled protocol copes with reordering better than loss.
		r.late.Add(1)
		r.deliver(data)
		return
	}
	if d >= bondReorderWindow {
		r.advanceTo(seq - bondReorderWindow + 1)
	}
	if seq == r.next {
		r.deliver(data)
		r.next++
	} else {
		s := &r.slots[seq%bondReorderWindow]
		if s.used && s.seq == seq {
			r.dup.Add(1)
			return
		}
		*s = rxSlot{used: true, seq: seq, at: time.Now(), data: data}
		r.pending++
	}
	r.progress()
}

func (r *reorderer) onPassed(p *bondPath, committed uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.notePassed(p, committed)
	r.progress()
}

func (r *reorderer) forgetPath(p *bondPath) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.passed, p)
	if !r.closed {
		r.progress()
	}
}

// advanceTo moves next forward to target, delivering what is buffered on
// the way and counting the rest as lost.
func (r *reorderer) advanceTo(target uint32) {
	for seqAfter(target, r.next) {
		s := &r.slots[r.next%bondReorderWindow]
		if s.used && s.seq == r.next {
			r.deliver(s.data)
			*s = rxSlot{}
			r.pending--
		} else {
			r.lost.Add(1)
		}
		r.next++
	}
}

// gapResolved: every live path has passed seq g, so it is not coming.
func (r *reorderer) gapResolved(g uint32, live []*bondPath) bool {
	if len(live) == 0 {
		return false
	}
	for _, p := range live {
		v, ok := r.passed[p]
		if !ok || !seqAfter(v, g) {
			return false
		}
	}
	return true
}

func (r *reorderer) progress() {
	var live []*bondPath
	liveLoaded := false
	for r.pending > 0 {
		s := &r.slots[r.next%bondReorderWindow]
		if s.used && s.seq == r.next {
			r.deliver(s.data)
			*s = rxSlot{}
			r.pending--
			r.next++
			continue
		}
		if !liveLoaded {
			live = r.bond.rxLivePaths()
			liveLoaded = true
		}
		if r.gapResolved(r.next, live) {
			r.lost.Add(1)
			r.next++
			continue
		}
		break
	}
	r.armTimer()
}

// firstBuffered returns the oldest-seq buffered slot (pending > 0).
func (r *reorderer) firstBuffered() *rxSlot {
	for i := uint32(0); i < bondReorderWindow; i++ {
		s := &r.slots[(r.next+i)%bondReorderWindow]
		if s.used && s.seq == r.next+i {
			return s
		}
	}
	return nil
}

func (r *reorderer) armTimer() {
	if r.pending == 0 {
		if r.timer != nil && !r.timerAt.IsZero() {
			r.timer.Stop()
			r.timerAt = time.Time{}
		}
		return
	}
	s := r.firstBuffered()
	if s == nil {
		return
	}
	at := s.at.Add(r.bond.reorderWait())
	if at.Equal(r.timerAt) {
		return
	}
	r.timerAt = at
	d := max(time.Until(at), 0)
	if r.timer == nil {
		r.timer = time.AfterFunc(d, r.onTimer)
	} else {
		r.timer.Reset(d)
	}
}

func (r *reorderer) onTimer() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.timerAt = time.Time{}
	if r.closed || r.pending == 0 {
		return
	}
	s := r.firstBuffered()
	if s == nil {
		return
	}
	if time.Now().Before(s.at.Add(r.bond.reorderWait())) {
		// woken early (the wait shrank or a stale reset): re-arm
		r.armTimer()
		return
	}
	r.timeouts.Add(1)
	r.advanceTo(s.seq)
	r.progress()
}

func (r *reorderer) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	for i := range r.slots {
		r.slots[i] = rxSlot{}
	}
	r.pending = 0
}
