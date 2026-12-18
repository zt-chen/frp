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
	"sync"
	"time"
)

// Per-path rate control of the bond.
//
// QUIC's congestion controllers (BBR in this fork) do not treat loss as a
// signal, and neither does BBR in a tunneled TCP flow. On an uplink that
// polices — drops everything above its rate instead of queueing it — both
// keep sending above the line rate and a fifth of the packets is lost
// (measured on a CN home uplink). The bond therefore learns each path's
// delivery rate from the peer's feedback and caps what it hands to the path
// a little below it; the excess spills to the next path or waits in the
// bond's short send queue, where the tunneled flows see an ordinary
// bottleneck queue instead of policer loss.
//
// Feedback: every ping carries the number of bonded data frames received on
// that path when the echoed ping of the peer arrived. The sender recorded
// how many it had sent on the path when it sent that ping; the path is
// FIFO, so the two counts compared across two reports give the exact loss
// and delivery rate of the interval.
const (
	// evaluate no more often than this, and only over this many packets
	bondRateWindow  = 250 * time.Millisecond
	bondRateMinPkts = 30
	// an idle path restarts its measurement interval
	bondRateIdle = 2 * time.Second
	// loss above lossCut caps the path below what got through; loss below
	// lossProbe lets a path held back by its cap probe for more
	bondLossCut   = 0.03
	bondLossProbe = 0.01
	// heavy loss is congestion even when the path sends well below its cap
	// (the line got slower)
	bondLossHeavy = 0.10
	bondCutFactor = 0.97
	// probing, per evaluation (~3 a second): gentle, since every probe
	// past a policer's rate costs a burst of loss; fast only to recover
	// from a cut far below the recent peak
	bondProbeStep      = 0.02
	bondProbeStepFast  = 0.08
	bondProbeFastBelow = 0.5     // of the peak
	bondProbeAdd       = 40_000  // bytes/s (0.32 Mbit/s)
	bondMinCap         = 125_000 // bytes/s (1 Mbit/s)
	// a cut never goes below this share of the recent peak delivery, so
	// non-congestive loss cannot ratchet a path down to nothing
	bondCutFloorShare = 0.25
	bondPeakHold      = 30 * time.Second
	// a path we keep sending on whose feedback stopped (its QUIC connection
	// stalls once a burst of loss starves it of acks) is halved after this
	bondFeedbackStale = time.Second
	// token bucket depth
	bondBurstTime = 5 * time.Millisecond
	bondBurstMin  = 4 * 1400
	// Soft tier: paths first take traffic only up to this share of their
	// cap; the rest of a cap is used once every path is at its soft limit.
	// A moderate load is then spread over the paths below their policers,
	// instead of filling the fastest path to its cap, where probing keeps
	// pushing it into the policer.
	bondSoftShare = 0.85
	// After a loss cut the path remembers the delivery rate where the loss
	// began (its ceiling) and probes only up to bondCeilShare of it; past
	// the ceiling only once bondCeilHold has passed since the cut.
	bondCeilShare = 0.99
	bondCeilHold  = 8 * time.Second
	bondCeilPress = 0.9 // sent/cap at the cut for it to set a ceiling
	// Loss on light traffic (below this share of the path's recent peak
	// delivery, and well below its cap) is not taken as congestion. Light
	// is measured against the peak, not only the cap: a cap probed far
	// above the line's rate must not shield a path that loses 6% at a
	// rate it can barely carry.
	bondLightShare = 0.5
)

type pathRate struct {
	mu sync.Mutex

	capBps    float64 // bytes/s; 0 = uncapped
	tokens    float64
	soft      float64 // soft-tier tokens, refilled at bondSoftShare*capBps
	ceil      float64 // delivery rate at the last loss cut; 0 = unknown
	tokAt     int64
	limitedAt int64 // last time the cap held a frame back
	lastCut   int64

	baseOK    bool
	baseAt    int64
	basePkts  uint32
	baseBytes uint64
	baseRx    uint32

	// frames went out at pendSince (tx count pendMark then) and no feedback
	// has covered them yet; 0 = nothing pending
	pendSince int64
	pendMark  uint32
	seenTx    uint32

	loss, delivered, sent float64 // last interval, for status
	peak                  float64
	peakAt                int64
	cuts                  uint64
}

func (r *pathRate) burst() float64 {
	return max(r.capBps*bondBurstTime.Seconds(), bondBurstMin)
}

func (r *pathRate) refill(now int64) {
	if r.tokAt == 0 {
		r.tokens = r.burst()
		r.soft = r.burst() * bondSoftShare
	} else if dt := now - r.tokAt; dt > 0 {
		add := r.capBps * float64(dt) / 1e9
		r.tokens = min(r.burst(), r.tokens+add)
		r.soft = min(r.burst()*bondSoftShare, r.soft+add*bondSoftShare)
	}
	r.tokAt = now
}

// takeSoft reserves n bytes within the path's soft tier (and its cap).
func (r *pathRate) takeSoft(n int, now int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capBps == 0 {
		return true
	}
	r.refill(now)
	if r.soft >= float64(n) && r.tokens >= float64(n) {
		r.soft -= float64(n)
		r.tokens -= float64(n)
		return true
	}
	return false
}

// take reserves n bytes of the path's budget.
func (r *pathRate) take(n int, now int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capBps == 0 {
		return true
	}
	r.refill(now)
	if r.tokens >= float64(n) {
		r.tokens -= float64(n)
		return true
	}
	r.limitedAt = now
	return false
}

// refund returns a reservation the path could not use.
func (r *pathRate) refund(n int, soft bool) {
	r.mu.Lock()
	if r.capBps > 0 {
		r.tokens = min(r.burst(), r.tokens+float64(n))
		if soft {
			r.soft = min(r.burst()*bondSoftShare, r.soft+float64(n))
		}
	}
	r.mu.Unlock()
}

// waitFor is how long until the path's budget covers n bytes.
func (r *pathRate) waitFor(n int, now int64) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capBps == 0 {
		return 0
	}
	r.refill(now)
	deficit := float64(n) - r.tokens
	if deficit <= 0 {
		return 0
	}
	return time.Duration(deficit / r.capBps * 1e9)
}

// onFeedback takes one report: when the peer got our ping sent at sentAt,
// for which we had sent txPkts data frames (txBytes bytes) on the path,
// it had received rx data frames on it.
func (r *pathRate) onFeedback(sentAt int64, txPkts uint32, txBytes uint64, rx uint32, now int64, srtt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	setBase := func() {
		r.baseOK, r.baseAt, r.basePkts, r.baseBytes, r.baseRx = true, sentAt, txPkts, txBytes, rx
	}
	if r.pendSince != 0 && int32(txPkts-r.pendMark) >= 0 {
		r.pendSince = 0 // a ping sent after the pending frames came back
	}
	if !r.baseOK || sentAt <= r.baseAt {
		if !r.baseOK {
			setBase()
		}
		return
	}
	dt := sentAt - r.baseAt
	sentP := txPkts - r.basePkts
	if sentP < bondRateMinPkts {
		if dt > int64(bondRateIdle) {
			setBase()
		}
		return
	}
	if dt < int64(bondRateWindow) {
		return
	}
	recvP := rx - r.baseRx
	if int32(recvP) < 0 || recvP > sentP {
		recvP = sentP
	}
	sentB := float64(txBytes - r.baseBytes)
	setBase()

	sec := float64(dt) / 1e9
	loss := 1 - float64(recvP)/float64(sentP)
	sentRate := sentB / sec
	deliv := sentRate * (1 - loss)
	r.loss, r.delivered, r.sent = loss, deliv, sentRate
	if deliv > r.peak || now-r.peakAt > int64(bondPeakHold) {
		r.peak, r.peakAt = deliv, now
	}

	settle := int64(srtt + bondRateWindow) // a cut shows in the feedback only after this
	switch {
	case loss > bondLossCut && now-r.lastCut > settle &&
		(r.capBps == 0 || sentRate > 0.8*r.capBps || sentRate > bondLightShare*r.peak || loss > bondLossHeavy):
		prevCap := r.capBps
		c := max(deliv*bondCutFactor, bondCutFloorShare*r.peak, bondMinCap)
		if r.capBps == 0 || c < r.capBps {
			r.capBps = c
			r.clampTokens()
		}
		// A ceiling only from a path pressing its cap: probing ran into the
		// line's rate. Loss at a lower rate (bursts, a fresh uncapped path)
		// says nothing about where the line's rate is.
		if prevCap > 0 && sentRate > bondCeilPress*prevCap {
			r.ceil = deliv
		} else {
			r.ceil = 0
		}
		r.lastCut = now
		r.cuts++
	case loss < bondLossProbe && r.capBps > 0 && now-r.limitedAt < 2*int64(bondRateWindow) &&
		now-r.lastCut > settle:
		step := bondProbeStep
		if r.capBps < bondProbeFastBelow*r.peak {
			step = bondProbeStepFast
		}
		next := r.capBps*(1+step) + bondProbeAdd
		if lim := r.ceil * bondCeilShare; r.ceil > 0 && next > lim && now-r.lastCut < int64(bondCeilHold) {
			next = max(r.capBps, lim) // up to just below the known ceiling, no further yet
		}
		r.capBps = next
	}
}

func (r *pathRate) clampTokens() {
	r.tokens = min(r.tokens, r.burst())
	r.soft = min(r.soft, r.burst()*bondSoftShare)
}

// checkStale runs every ping interval: when frames went out on the path
// and no feedback has covered them for srtt + bondFeedbackStale, the path
// is halved (from its cap, or its last delivery rate if lower) and its
// measurement restarts.
func (r *pathRate) checkStale(now int64, txPkts uint32, srtt time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if txPkts != r.seenTx {
		if r.pendSince == 0 {
			r.pendSince, r.pendMark = now, txPkts
		}
		r.seenTx = txPkts
	}
	limit := int64(srtt + bondFeedbackStale)
	if r.pendSince == 0 || now-r.pendSince < limit || now-r.lastCut < limit ||
		txPkts-r.pendMark < bondRateMinPkts {
		return
	}
	ref := r.capBps
	if ref == 0 || (r.delivered > 0 && r.delivered < ref) {
		ref = r.delivered
	}
	if c := max(ref/2, bondMinCap); r.capBps == 0 || c < r.capBps {
		r.capBps = c
		r.clampTokens()
	}
	r.lastCut = now
	r.cuts++
	r.baseOK = false
	r.pendSince = 0
}

type pathRateStatus struct {
	capBps, loss, delivered float64
	cuts                    uint64
}

func (r *pathRate) status() pathRateStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return pathRateStatus{capBps: r.capBps, loss: r.loss, delivered: r.delivered, cuts: r.cuts}
}

// sendQueue is the bond's FIFO of frames waiting for a path. Enqueueing
// never blocks: the bond's sender drops frames that waited too long, so
// the queue — not the caller's channel — is the bottleneck queue.
type sendQueue struct {
	mu     sync.Mutex
	items  []queuedFrame
	head   int
	notify chan struct{}
}

type queuedFrame struct {
	frame []byte
	at    int64
}

func newSendQueue() *sendQueue { return &sendQueue{notify: make(chan struct{}, 1)} }

func (q *sendQueue) push(frame []byte, at int64) bool {
	q.mu.Lock()
	if len(q.items)-q.head >= bondQueueMaxLen {
		q.mu.Unlock()
		return false
	}
	q.items = append(q.items, queuedFrame{frame, at})
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

func (q *sendQueue) peek() (queuedFrame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.head == len(q.items) {
		return queuedFrame{}, false
	}
	return q.items[q.head], true
}

func (q *sendQueue) pop() {
	q.mu.Lock()
	q.items[q.head] = queuedFrame{}
	q.head++
	if q.head == len(q.items) {
		q.items, q.head = q.items[:0], 0
	} else if q.head > 1024 && q.head*2 > len(q.items) {
		n := copy(q.items, q.items[q.head:])
		clear(q.items[n:])
		q.items, q.head = q.items[:n], 0
	}
	q.mu.Unlock()
}

func (q *sendQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items) - q.head
}
