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
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/transport"
)

// lineSim relays UDP between a QUIC client and server like one uplink:
// fixed one-way delay, a rate limit with a bounded queue (tail drop), random
// loss, and a switch that blackholes the line.
type lineSim struct {
	t       *testing.T
	front   *net.UDPConn // the client talks to this
	back    *net.UDPConn // connected to the server
	client  atomic.Pointer[net.UDPAddr]
	delay   time.Duration
	rateBps float64
	loss    float64
	cut     atomic.Bool
	// queue depth in ns before tail drop; tiny = a policer (default 60 ms)
	queueNs atomic.Int64
	closed  chan struct{}
}

type simPkt struct {
	data []byte
	at   time.Time
}

func newLineSim(t *testing.T, server *net.UDPAddr, delay time.Duration, mbps, loss float64) *lineSim {
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	back, err := net.DialUDP("udp", nil, server)
	require.NoError(t, err)
	l := &lineSim{t: t, front: front, back: back, delay: delay, rateBps: mbps * 1e6, loss: loss, closed: make(chan struct{})}
	l.queueNs.Store(int64(60 * time.Millisecond))
	up := l.pipe(func(b []byte) { _, _ = l.back.Write(b) })
	down := l.pipe(func(b []byte) {
		if c := l.client.Load(); c != nil {
			_, _ = l.front.WriteToUDP(b, c)
		}
	})
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			l.client.Store(addr)
			up(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			down(buf[:n])
		}
	}()
	t.Cleanup(func() {
		close(l.closed)
		front.Close()
		back.Close()
	})
	return l
}

func (l *lineSim) addr() string { return l.front.LocalAddr().String() }

// pipe returns an enqueue func for one direction of the line.
func (l *lineSim) pipe(out func([]byte)) func([]byte) {
	ch := make(chan simPkt, 4096)
	var mu sync.Mutex
	var nextFree time.Time
	go func() {
		for {
			select {
			case <-l.closed:
				return
			case p := <-ch:
				if d := time.Until(p.at); d > 0 {
					time.Sleep(d)
				}
				out(p.data)
			}
		}
	}()
	return func(b []byte) {
		if l.cut.Load() || (l.loss > 0 && rand.Float64() < l.loss) {
			return
		}
		now := time.Now()
		mu.Lock()
		if nextFree.Before(now) {
			nextFree = now
		}
		if l.rateBps > 0 {
			if nextFree.Sub(now) > time.Duration(l.queueNs.Load()) { // queue full: tail drop
				mu.Unlock()
				return
			}
			nextFree = nextFree.Add(time.Duration(float64(len(b)*8) / l.rateBps * float64(time.Second)))
		}
		at := nextFree.Add(l.delay)
		mu.Unlock()
		select {
		case ch <- simPkt{data: append([]byte(nil), b...), at: at}:
		default:
		}
	}
}

// testReorderWait, when set, fixes the reorder wait of test bonds.
var testReorderWait time.Duration

type bondPair struct {
	client, server       *Bond
	clientMux, serverMux *DatagramMux
	lines                []*lineSim
}

func quicTestConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:   true,
		MaxIdleTimeout:    30 * time.Second,
		KeepAlivePeriod:   2 * time.Second,
		CongestionControl: "bbr",
	}
}

// newBondPair connects a client and a server over one simulated line per
// spec; the first line is the primary path. withServerBond=false emulates a
// server without bonding support (it never answers bond pings).
func newBondPair(t *testing.T, clientEnabled, withServerBond bool, specs ...[3]float64) *bondPair {
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serverTLS.NextProtos = []string{"frp-test"}
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS, quicTestConfig())
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	srvAddr := ln.Addr().(*net.UDPAddr)

	clientTLS, err := transport.NewClientTLSConfig("", "", "", "frp")
	require.NoError(t, err)
	clientTLS.NextProtos = []string{"frp-test"}

	bp := &bondPair{}
	var clientConns, serverConns []*quic.Conn
	for _, s := range specs {
		line := newLineSim(t, srvAddr, time.Duration(s[0]*float64(time.Millisecond)), s[1], s[2])
		bp.lines = append(bp.lines, line)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cc, err := quic.DialAddr(ctx, line.addr(), clientTLS, quicTestConfig())
		require.NoError(t, err)
		sc, err := ln.Accept(ctx)
		cancel()
		require.NoError(t, err)
		clientConns = append(clientConns, cc)
		serverConns = append(serverConns, sc)
		t.Cleanup(func() {
			_ = cc.CloseWithError(0, "")
			_ = sc.CloseWithError(0, "")
		})
	}

	bp.client = BondFor(clientConns[0], BondOptions{Role: BondRoleClient, Enabled: clientEnabled, ReorderTimeout: testReorderWait})
	for i, c := range clientConns[1:] {
		require.NoError(t, bp.client.AddPath(c, bp.lines[i+1].addr()))
	}
	bp.clientMux = DatagramMuxFor(clientConns[0])
	bp.serverMux = DatagramMuxFor(serverConns[0])
	if withServerBond {
		bp.server = BondFor(serverConns[0], BondOptions{Role: BondRoleServer, Enabled: true, ReorderTimeout: testReorderWait})
		for _, c := range serverConns[1:] {
			require.NoError(t, bp.server.AddPath(c, c.RemoteAddr().String()))
		}
	}
	return bp
}

// collector records the sequence numbers carried in payloads.
type collector struct {
	mu   sync.Mutex
	seqs []uint64
	at   []time.Time
}

func (c *collector) handler(_ *net.UDPAddr, payload []byte) {
	c.mu.Lock()
	c.seqs = append(c.seqs, binary.BigEndian.Uint64(payload))
	c.at = append(c.at, time.Now())
	c.mu.Unlock()
}

func (c *collector) snapshot() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]uint64(nil), c.seqs...)
}

func inversions(seqs []uint64) int {
	n := 0
	for i := 1; i < len(seqs); i++ {
		if seqs[i] < seqs[i-1] {
			n++
		}
	}
	return n
}

var testUser = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 4242}

// blast sends packets of size bytes for d through mux at mbps (0: as fast
// as the lane takes them — only the unbonded lane pushes back), numbering
// them from *seq.
func blast(t *testing.T, mux *DatagramMux, d time.Duration, size int, mbps float64, seq *uint64) {
	payload := make([]byte, size)
	start := time.Now()
	deadline := start.Add(d)
	var sent float64
	for now := start; now.Before(deadline); now = time.Now() {
		if mbps > 0 && sent > mbps*1e6/8*now.Sub(start).Seconds() {
			time.Sleep(200 * time.Microsecond)
			continue
		}
		binary.BigEndian.PutUint64(payload, *seq)
		*seq++
		sent += float64(size)
		require.NoError(t, mux.Send("p", testUser, payload))
	}
}

func waitBonding(t *testing.T, b *Bond, paths int) {
	require.Eventually(t, func() bool {
		return len(b.sendCandidates()) == paths && b.effective()
	}, 5*time.Second, 20*time.Millisecond, "bond never became active on %d paths", paths)
}

func TestBondAggregatesAndKeepsOrder(t *testing.T) {
	// Two 20 Mbit/s lines with 15 ms vs 45 ms one-way delay.
	bp := newBondPair(t, true, true, [3]float64{15, 20, 0}, [3]float64{45, 20, 0})
	var got collector
	bp.serverMux.Register("p", got.handler)
	waitBonding(t, bp.client, 2)

	var seq uint64
	blast(t, bp.clientMux, time.Second, 1200, 50, &seq) // warm up congestion and rate control
	time.Sleep(300 * time.Millisecond)
	start := len(got.snapshot())
	t0 := time.Now()
	blast(t, bp.clientMux, 3*time.Second, 1200, 50, &seq)
	time.Sleep(300 * time.Millisecond)
	seqs := got.snapshot()
	rate := float64(len(seqs)-start) * 1200 * 8 / time.Since(t0).Seconds() / 1e6

	st := bp.server.Status()
	cst := bp.client.Status()
	t.Logf("delivered %.1f Mbit/s, received %d of %d, inversions %d, server rx: delivered %d lost %d late %d timeouts %d, wait %.0f ms",
		rate, len(seqs), seq, inversions(seqs), st.Delivered, st.Lost, st.Late, st.Timeouts, st.ReorderWaitMs)
	for _, p := range cst.Paths {
		t.Logf("client path %s primary=%v srtt=%.0fms tx=%d", p.Label, p.Primary, p.SRTTMs, p.TxPackets)
	}
	require.Greater(t, rate, 26.0, "bonded rate should clearly exceed one 20 Mbit/s line")
	for _, p := range cst.Paths {
		require.Greater(t, p.TxPackets, uint64(1000), "path %s carried too little", p.Label)
	}
	require.LessOrEqual(t, inversions(seqs), int(st.Late), "reordering beyond late arrivals")
	require.Less(t, float64(st.Late), 0.01*float64(len(seqs)))
}

func TestBondLossDoesNotStall(t *testing.T) {
	// 1% random loss on both lines: gaps must be given up quickly (passed
	// marks), not by piling up reorder timeouts.
	bp := newBondPair(t, true, true, [3]float64{10, 0, 0.01}, [3]float64{30, 0, 0.01})
	var got collector
	bp.serverMux.Register("p", got.handler)
	waitBonding(t, bp.client, 2)

	payload := make([]byte, 800)
	for i := uint64(0); i < 3000; i++ {
		binary.BigEndian.PutUint64(payload, i)
		require.NoError(t, bp.clientMux.Send("p", testUser, payload))
		if i%10 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(time.Second)
	seqs := got.snapshot()
	st := bp.server.Status()
	t.Logf("received %d of 3000, inversions %d, lost %d late %d timeouts %d", len(seqs), inversions(seqs), st.Lost, st.Late, st.Timeouts)
	require.Greater(t, len(seqs), 2850)
	require.LessOrEqual(t, inversions(seqs), int(st.Late))
	require.Less(t, st.Timeouts, st.Lost+1, "most gaps should resolve without a timeout")
}

func TestBondFailover(t *testing.T) {
	bp := newBondPair(t, true, true, [3]float64{10, 20, 0}, [3]float64{30, 20, 0})
	var got collector
	bp.serverMux.Register("p", got.handler)
	waitBonding(t, bp.client, 2)

	var seq uint64
	blast(t, bp.clientMux, time.Second, 1000, 30, &seq)
	bp.lines[0].cut.Store(true) // the primary line dies
	cutAt := seq
	tCut := time.Now()
	blast(t, bp.clientMux, 4*time.Second, 1000, 30, &seq)
	time.Sleep(500 * time.Millisecond)

	got.mu.Lock()
	var firstAfter time.Time
	var after int
	for i, s := range got.seqs {
		if s >= cutAt {
			after++
			if firstAfter.IsZero() || got.at[i].Before(firstAfter) {
				firstAfter = got.at[i]
			}
		}
	}
	got.mu.Unlock()
	cst := bp.client.Status()
	t.Logf("after cut: %d packets delivered, first %.0f ms after the cut; client paths %+v", after, firstAfter.Sub(tCut).Seconds()*1000, cst.Paths)
	require.Greater(t, after, 3000, "traffic must continue on the surviving path")
	// The survivor keeps carrying data the whole time; the dead path is
	// dropped from the schedule within bondPathDeadAfter.
	require.Eventually(t, func() bool { return len(bp.client.sendCandidates()) == 1 }, 3*time.Second, 50*time.Millisecond)
}

func TestBondDisabledSendsPlainOnPrimary(t *testing.T) {
	bp := newBondPair(t, false, true, [3]float64{5, 50, 0}, [3]float64{15, 50, 0})
	var got collector
	bp.serverMux.Register("p", got.handler)
	time.Sleep(500 * time.Millisecond) // pings flow, but the switch is off

	var seq uint64
	blast(t, bp.clientMux, 300*time.Millisecond, 500, 0, &seq)
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, uint64(0), bp.server.Status().Delivered, "no bonded frames while disabled")
	// an unpaced blast may overrun quic-go's datagram receive queue: plain
	// udp-lane loss, not the bond's business
	require.GreaterOrEqual(t, len(got.snapshot()), int(seq)*95/100)
	require.False(t, bp.server.effective(), "server follows the client's switch")
	for _, p := range bp.client.Status().Paths {
		require.Zero(t, p.TxPackets)
	}

	// flip at runtime
	bp.client.SetEnabled(true)
	waitBonding(t, bp.client, 2)
	require.Eventually(t, bp.server.effective, 2*time.Second, 20*time.Millisecond)
	before := len(got.snapshot())
	// 1000 B at 30 Mbit/s: a packet rate the race detector keeps up with
	blast(t, bp.clientMux, 300*time.Millisecond, 1000, 30, &seq)
	time.Sleep(300 * time.Millisecond)
	{
		cst, sst := bp.client.Status(), bp.server.Status()
		t.Logf("after enable: got %d of %d (before %d); client q %d drops %d unbonded %d paths %+v; server delivered %d lost %d late %d",
			len(got.snapshot()), seq, before, cst.SendQueue, cst.QueueDrops, cst.Unbonded, cst.Paths, sst.Delivered, sst.Lost, sst.Late)
	}
	require.GreaterOrEqual(t, len(got.snapshot()), int(seq)*95/100)
	require.Greater(t, bp.server.Status().Delivered, uint64(len(got.snapshot())-before)/2)
}

func TestBondPeerWithoutSupportGetsPlainFrames(t *testing.T) {
	// The server side never creates a bond, like an old frps: the client
	// must keep sending plain 0xF1 frames on the primary path.
	bp := newBondPair(t, true, false, [3]float64{5, 50, 0}, [3]float64{15, 50, 0})
	var got collector
	bp.serverMux.Register("p", got.handler)
	time.Sleep(600 * time.Millisecond)
	require.Empty(t, bp.client.sendCandidates())

	var seq uint64
	blast(t, bp.clientMux, 300*time.Millisecond, 500, 0, &seq)
	time.Sleep(200 * time.Millisecond)
	require.GreaterOrEqual(t, len(got.snapshot()), int(seq)*95/100)
	require.Zero(t, inversions(got.snapshot()))
}

func TestBondServerToClientDirectionFixedWait(t *testing.T) {
	testReorderWait = 300 * time.Millisecond
	defer func() { testReorderWait = 0 }()
	TestBondServerToClientDirection(t)
}

func TestBondServerToClientDirection(t *testing.T) {
	bp := newBondPair(t, true, true, [3]float64{15, 20, 0}, [3]float64{40, 20, 0})
	var got collector
	bp.clientMux.Register("p", got.handler)
	waitBonding(t, bp.server, 2)

	var seq uint64
	blast(t, bp.serverMux, time.Second, 1200, 50, &seq)
	time.Sleep(300 * time.Millisecond)
	start := len(got.snapshot())
	t0 := time.Now()
	blast(t, bp.serverMux, 3*time.Second, 1200, 50, &seq)
	time.Sleep(300 * time.Millisecond)
	seqs := got.snapshot()
	rate := float64(len(seqs)-start) * 1200 * 8 / time.Since(t0).Seconds() / 1e6
	cst := bp.client.Status()
	t.Logf("server->client %.1f Mbit/s, inversions %d, late %d lost %d timeouts %d wait %.0fms", rate, inversions(seqs), cst.Late, cst.Lost, cst.Timeouts, cst.ReorderWaitMs)
	require.Greater(t, rate, 26.0)
	require.LessOrEqual(t, inversions(seqs), int(cst.Late))
}

func TestBondPrimaryFailedDetection(t *testing.T) {
	bp := newBondPair(t, true, true, [3]float64{10, 0, 0}, [3]float64{30, 0, 0})
	waitBonding(t, bp.client, 2)
	time.Sleep(time.Second)
	require.False(t, bp.client.PrimaryFailed(time.Second), "healthy primary")

	// a dead secondary must never trigger it
	bp.lines[1].cut.Store(true)
	time.Sleep(2500 * time.Millisecond)
	require.False(t, bp.client.PrimaryFailed(time.Second), "only the secondary is dead")
	bp.lines[1].cut.Store(false)
	time.Sleep(time.Second)

	bp.lines[0].cut.Store(true)
	t0 := time.Now()
	require.Eventually(t, func() bool { return bp.client.PrimaryFailed(time.Second) }, 3*time.Second, 20*time.Millisecond)
	t.Logf("primary failure detected %.0f ms after the cut (threshold 1 s)", time.Since(t0).Seconds()*1000)
}

// policedPair: two 20 Mbit/s lines that drop everything above their rate
// (3 ms of queue), like the CN home uplinks.
func policedPair(t *testing.T) (*bondPair, *collector) {
	bp := newBondPair(t, true, true, [3]float64{15, 20, 0}, [3]float64{45, 20, 0})
	for _, l := range bp.lines {
		l.queueNs.Store(int64(3 * time.Millisecond))
	}
	got := &collector{}
	bp.serverMux.Register("p", got.handler)
	waitBonding(t, bp.client, 2)
	return bp, got
}

func TestBondRateControlOnPolicedLines(t *testing.T) {
	// 32 Mbit/s offered over 2 x 20 policed: without rate control the fast
	// path takes nearly everything and the policer drops a third of it.
	bp, got := policedPair(t)
	var seq uint64
	blast(t, bp.clientMux, 3*time.Second, 1200, 32, &seq) // converge
	time.Sleep(300 * time.Millisecond)
	start, from := len(got.snapshot()), seq
	t0 := time.Now()
	blast(t, bp.clientMux, 4*time.Second, 1200, 32, &seq)
	time.Sleep(400 * time.Millisecond)
	recv := len(got.snapshot()) - start
	rate := float64(recv) * 1200 * 8 / time.Since(t0).Seconds() / 1e6
	cst := bp.client.Status()
	for _, p := range cst.Paths {
		t.Logf("path %s cap %.1f Mbit/s loss %.1f%% delivered %.1f cuts %d tx %d", p.Label, p.CapMbps, p.LossPct, p.DeliveredMbps, p.Cuts, p.TxPackets)
	}
	t.Logf("delivered %.1f Mbit/s, %d of %d sent (%.1f%%), queue drops %d", rate, recv, seq-from, 100*float64(recv)/float64(seq-from), cst.QueueDrops)
	require.Greater(t, rate, 27.0)
	require.Greater(t, float64(recv), 0.9*float64(seq-from), "policer loss must be mostly avoided")
	require.Greater(t, cst.Paths[0].CapMbps, 0.0, "the fast path must be capped")
}

func TestBondRateControlLightLoadStaysOnFastPath(t *testing.T) {
	bp, got := policedPair(t)
	var seq uint64
	blast(t, bp.clientMux, 3*time.Second, 1200, 12, &seq)
	time.Sleep(400 * time.Millisecond)
	cst := bp.client.Status()
	t.Logf("received %d of %d; paths %+v", len(got.snapshot()), seq, cst.Paths)
	require.Greater(t, len(got.snapshot()), int(seq)*99/100)
	require.Less(t, cst.Paths[1].TxPackets, cst.Paths[0].TxPackets/10, "12 Mbit/s fits the fast path")
}

func TestPathRateCutsAndProbes(t *testing.T) {
	var r pathRate
	srtt := 50 * time.Millisecond
	now := time.Now().UnixNano()
	ms := int64(time.Millisecond)
	// 1 MB/s sent, 20% lost, in 1000-byte frames every 300 ms
	var tx, rx uint32
	var txB uint64
	report := func(sent, got uint32) {
		tx += sent
		rx += got
		txB += uint64(sent) * 1000
		now += 300 * ms
		r.onFeedback(now, tx, txB, rx, now, srtt)
	}
	report(300, 300) // baseline
	report(300, 240)
	st := r.status()
	require.InDelta(t, 0.2, st.loss, 0.01)
	require.InDelta(t, 800_000*bondCutFactor, st.capBps, 1000, "cap just below what got through")

	// held back by the cap, no loss: probes up, once per settled interval
	capBefore := st.capBps
	for i := 0; i < 5; i++ {
		r.mu.Lock()
		r.limitedAt = now
		r.mu.Unlock()
		report(240, 240)
	}
	require.Greater(t, r.status().capBps, capBefore)

	// light, lossy traffic far below the cap does not cut
	capBefore = r.status().capBps
	report(60, 58)
	require.Equal(t, capBefore, r.status().capBps)

	// a fresh path without data stays uncapped
	var idle pathRate
	idle.onFeedback(now, 0, 0, 0, now, srtt)
	idle.onFeedback(now+time.Second.Nanoseconds(), 5, 5000, 4, now, srtt)
	require.Zero(t, idle.status().capBps)
}

func TestBondPingFeedbackIsOptional(t *testing.T) {
	// a 14-byte ping (peer without rate control) is accepted and gives no
	// feedback
	bp := newBondPair(t, true, true, [3]float64{5, 0, 0})
	p := bp.client.primary
	p.sendPing()
	ping := make([]byte, bondPingLen)
	ping[0] = bondPingVersion
	binary.BigEndian.PutUint32(ping[6:10], 7)
	binary.BigEndian.PutUint32(ping[10:14], 1)
	bp.client.handle(p, ping)
	require.Equal(t, uint32(7), uint32(p.peerFb.Load()>>32))
	require.Zero(t, p.rate.status().capBps)
}

func TestPathRateStaleFeedbackHalves(t *testing.T) {
	var r pathRate
	srtt := 100 * time.Millisecond
	ms := int64(time.Millisecond)
	now := time.Now().UnixNano()
	// an idle path with an old baseline: traffic starting is not "stale"
	r.onFeedback(now, 0, 0, 0, now, srtt)
	now += 1900 * ms
	r.checkStale(now, 0, srtt)
	r.checkStale(now+100*ms, 300, srtt)
	r.checkStale(now+200*ms, 600, srtt)
	require.Zero(t, r.status().capBps, "fresh traffic is not stale")
	// feedback for a ping sent after those frames clears it
	r.onFeedback(now+150*ms, 300, 300_000, 300, now+500*ms, srtt)
	r.onFeedback(now+450*ms, 600, 600_000, 600, now+800*ms, srtt) // 1 MB/s, clean
	r.checkStale(now+900*ms, 900, srtt)
	require.Zero(t, r.status().capBps)
	// then nothing comes back while frames keep going out
	r.checkStale(now+1500*ms, 1200, srtt)
	require.Zero(t, r.status().capBps, "not stale yet")
	r.checkStale(now+2100*ms, 1500, srtt)
	require.InDelta(t, 500_000, r.status().capBps, 1, "halved from the last delivery rate")
	require.False(t, r.baseOK, "measurement restarts")
}

func TestPathRateSoftTier(t *testing.T) {
	var r pathRate
	now := time.Now().UnixNano()
	r.capBps = 1_000_000 // 1 MB/s
	// one second of 1000-byte frames offered at 2 MB/s, soft tier only
	soft := 0
	for i := 0; i < 2000; i++ {
		if r.takeSoft(1000, now) {
			soft++
		}
		now += int64(500 * time.Microsecond)
	}
	require.InDelta(t, 850, soft, 30, "soft tier passes ~85%% of the cap")
	// the full cap still has the remaining ~15%
	full := 0
	for i := 0; i < 2000; i++ {
		if r.takeSoft(1000, now) || r.take(1000, now) {
			full++
		}
		now += int64(500 * time.Microsecond)
	}
	require.InDelta(t, 1000, full, 30, "soft + full tiers pass the whole cap")
	// an uncapped path takes everything in the soft tier
	var u pathRate
	require.True(t, u.takeSoft(1500, now))
}

func TestPathRateCeilingHold(t *testing.T) {
	var r pathRate
	srtt := 50 * time.Millisecond
	now := time.Now().UnixNano()
	ms := int64(time.Millisecond)
	var tx, rx uint32
	var txB uint64
	report := func(sent, got uint32) {
		tx += sent
		rx += got
		txB += uint64(sent) * 1000
		now += 300 * ms
		r.onFeedback(now, tx, txB, rx, now, srtt)
	}
	limited := func() {
		r.mu.Lock()
		r.limitedAt = now
		r.mu.Unlock()
	}
	report(300, 300)
	report(300, 240) // first cut, uncapped: no ceiling from it
	require.Zero(t, r.ceil)
	limited()
	report(230, 230) // held at its cap, clean: probes a little
	// pressing its cap, 10% lost: a ceiling
	limited()
	report(300, 270) // 900 kB/s got through: the ceiling
	ceil := 900_000.0
	require.InDelta(t, ceil, r.ceil, 1)
	require.Less(t, r.status().capBps, ceil)
	// probing within the hold stops just below the ceiling
	for i := 0; i < 15; i++ {
		limited()
		report(270, 270)
	}
	require.InDelta(t, ceil*bondCeilShare, r.status().capBps, 1, "held just below the ceiling")
	// after the hold it probes past it again
	for now-r.lastCut < int64(bondCeilHold) {
		limited()
		report(270, 270)
	}
	limited()
	report(270, 270)
	require.Greater(t, r.status().capBps, ceil)
}

func TestPathRateCutsBelowInflatedCap(t *testing.T) {
	// a cap probed far above the line (2 MB/s on a ~1 MB/s line): loss at
	// a rate near the line's must still cut
	var r pathRate
	srtt := 50 * time.Millisecond
	now := time.Now().UnixNano()
	ms := int64(time.Millisecond)
	r.capBps = 2_000_000
	r.peak, r.peakAt = 1_000_000, now
	var tx, rx uint32
	var txB uint64
	report := func(sent, got uint32) {
		tx += sent
		rx += got
		txB += uint64(sent) * 1000
		now += 300 * ms
		r.onFeedback(now, tx, txB, rx, now, srtt)
	}
	report(270, 270)
	report(270, 254) // 900 kB/s sent, 6% lost
	require.Less(t, r.status().capBps, 900_000.0)
}
