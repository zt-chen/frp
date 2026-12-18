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
//
// Nothing is sent as 0xF2 before the peer has echoed a ping, so a peer
// without bonding support keeps getting plain 0xF1 frames. With bonding
// switched off the send path is the unbonded one, frame for frame.
const (
	bondDataVersion   = 0xF2
	bondPingVersion   = 0xF3
	bondDataHeaderLen = 5
	bondPingLen       = 14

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

	sendMu    sync.Mutex
	nextSeq   uint32 // guarded by sendMu
	committed atomic.Uint32

	rx *reorderer

	closeOnce sync.Once
	done      chan struct{}
}

type pingRecord struct {
	counter uint32
	at      int64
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

	lastPeerCounter atomic.Uint32
	lastConfirmed   atomic.Int64 // unix ns: send time of the newest ping of ours the peer echoed
	lastRx          atomic.Int64 // unix ns: last frame of any kind received on this path

	txPackets, txBytes atomic.Uint64
	rxPackets, rxBytes atomic.Uint64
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

// bondFullWait is how long a sender sleeps when every path's queue is full
// before looking again; the queues hold several ms of traffic.
const bondFullWait = 300 * time.Microsecond

// trySend sends one udp packet over the bond. handled=false means the bond
// is not in use right now and the caller sends it the unbonded way.
func (b *Bond) trySend(name string, addr *net.UDPAddr, payload []byte) (handled bool, err error) {
	if !b.effective() {
		return false, nil
	}
	paths := b.sendCandidates()
	if len(paths) == 0 {
		return false, nil
	}
	frame, err := buildDgramFrame(bondDataHeaderLen, name, addr, payload)
	if err != nil {
		return true, err
	}
	frame[0] = bondDataVersion

	b.sendMu.Lock()
	defer b.sendMu.Unlock()
	seq := b.nextSeq
	b.nextSeq++
	// Publish after the frame is queued: a ping that reads committed must
	// only cover frames already in some path's FIFO queue.
	defer b.committed.Store(b.nextSeq)
	binary.BigEndian.PutUint32(frame[1:5], seq)

	for {
		for _, p := range sendOrder(paths) {
			err := p.qc.TrySendDatagram(frame)
			if err == nil {
				p.txPackets.Add(1)
				p.txBytes.Add(uint64(len(frame)))
				return true, nil
			}
			var tooLarge *quic.DatagramTooLargeError
			if errors.As(err, &tooLarge) {
				return true, ErrDatagramTooLarge
			}
			if !errors.Is(err, quic.ErrDatagramQueueFull) {
				// the path's connection is gone
				paths = slices.DeleteFunc(paths, func(x *bondPath) bool { return x == p })
			}
		}
		// Every queue is full (or every path just died): wait for room,
		// re-reading liveness so a dead path, whose queue never drains,
		// drops out of the schedule.
		select {
		case <-b.done:
			return true, errBondClosed
		case <-time.After(bondFullWait):
		}
		if paths = b.sendCandidates(); len(paths) == 0 {
			// Nothing usable left: send it the unbonded way. The seq
			// becomes a gap the receiver skips.
			return false, nil
		}
	}
}

func (p *bondPath) pingLoop() {
	t := time.NewTicker(bondPingInterval)
	defer t.Stop()
	ctx := p.qc.Context()
	for {
		p.srtt.Store(int64(p.qc.ConnectionStats().SmoothedRTT))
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
	p.pingRing[c%bondPingRing] = pingRecord{counter: c, at: now}
	p.pingMu.Unlock()

	var flags byte
	if p.bond.enabled.Load() {
		flags |= bondFlagWantBond
	}
	frame := make([]byte, bondPingLen)
	frame[0] = bondPingVersion
	frame[1] = flags
	binary.BigEndian.PutUint32(frame[2:6], p.bond.committed.Load())
	binary.BigEndian.PutUint32(frame[6:10], c)
	binary.BigEndian.PutUint32(frame[10:14], p.lastPeerCounter.Load())
	// Never blocks: a ping must not stall on a dead path, nor be dropped
	// on a merely busy one (that would look like a dead path to the peer).
	_ = p.qc.SendDatagramOverflow(frame)
}

func (p *bondPath) echoSentAt(echo uint32) int64 {
	p.pingMu.Lock()
	defer p.pingMu.Unlock()
	r := p.pingRing[echo%bondPingRing]
	if r.counter != echo {
		return 0
	}
	return r.at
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
	p.lastRx.Store(time.Now().UnixNano())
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
		p.lastPeerCounter.Store(counter)
		if echo != 0 {
			if at := p.echoSentAt(echo); at > 0 {
				for {
					cur := p.lastConfirmed.Load()
					if at <= cur || p.lastConfirmed.CompareAndSwap(cur, at) {
						break
					}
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
	}
	st.Bonding = b.effective() && len(b.sendCandidates()) > 0
	b.pathsMu.RLock()
	for _, p := range b.paths {
		st.Paths = append(st.Paths, BondPathStatus{
			Label:     p.label,
			Primary:   p.primary,
			TxAlive:   p.txAlive(now),
			RxAlive:   p.rxAlive(now),
			SRTTMs:    float64(p.srtt.Load()) / float64(time.Millisecond),
			Queue:     p.qc.DatagramSendQueueLen(),
			TxPackets: p.txPackets.Load(),
			TxBytes:   p.txBytes.Load(),
			RxPackets: p.rxPackets.Load(),
			RxBytes:   p.rxBytes.Load(),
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
