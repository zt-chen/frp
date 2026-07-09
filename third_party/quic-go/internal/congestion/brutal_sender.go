package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// BrutalSender is a fixed-rate congestion "controller": it paces at a
// configured bandwidth regardless of loss, compensating for observed loss by
// sending proportionally faster (bps / ackRate). Designed for paths where
// loss is policing or line noise rather than congestion (e.g. lossy consumer
// international egress), where loss-based controllers collapse far below the
// real line rate. Deliberately unfair to competing congestion-controlled
// traffic — size the bandwidth to the known line, not above it.
//
// Ported to quic-go's internal SendAlgorithm interface from the Brutal
// implementation in apernet/hysteria (core/internal/congestion/brutal,
// MIT License, Copyright 2023 Toby).
const (
	brutalPktInfoSlotCount = 5 // sampling window in seconds
	brutalMinSampleCount   = 50
	brutalMinAckRate       = 0.8
	brutalCwndMultiplier   = 2
)

type brutalPktInfo struct {
	timestamp int64
	ackCount  uint64
	lossCount uint64
}

type BrutalSender struct {
	rttStats        *utils.RTTStats
	bps             protocol.ByteCount
	maxDatagramSize protocol.ByteCount
	pacer           *pacer

	pktInfoSlots [brutalPktInfoSlotCount]brutalPktInfo
	ackRate      float64
}

var _ SendAlgorithmWithDebugInfos = &BrutalSender{}

// NewBrutalSender creates a fixed-rate sender pacing at bps bytes/second.
func NewBrutalSender(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount, bps uint64) *BrutalSender {
	b := &BrutalSender{
		rttStats:        rttStats,
		bps:             protocol.ByteCount(bps),
		maxDatagramSize: initialMaxDatagramSize,
		ackRate:         1,
	}
	// The shared pacer expects bits/s (Bandwidth) and internally applies a
	// 5/4 boost; feed it the loss-compensated rate scaled back by 4/5 so
	// the on-wire rate stays at bps/ackRate.
	b.pacer = newPacer(func() Bandwidth {
		return Bandwidth(float64(b.bps)/b.ackRate) * BytesPerSecond * 4 / 5
	})
	b.pacer.SetMaxDatagramSize(initialMaxDatagramSize)
	return b
}

func (b *BrutalSender) TimeUntilSend(protocol.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend()
}

func (b *BrutalSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *BrutalSender) OnPacketSent(sentTime monotime.Time, _ protocol.ByteCount, _ protocol.PacketNumber, bytes protocol.ByteCount, _ bool) {
	b.pacer.SentPacket(sentTime, bytes)
}

func (b *BrutalSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight <= b.GetCongestionWindow()
}

func (b *BrutalSender) GetCongestionWindow() protocol.ByteCount {
	rtt := b.rttStats.SmoothedRTT()
	if rtt <= 0 {
		return 10240
	}
	cwnd := protocol.ByteCount(float64(b.bps) * rtt.Seconds() * brutalCwndMultiplier / b.ackRate)
	return max(cwnd, b.maxDatagramSize)
}

func (b *BrutalSender) OnPacketAcked(_ protocol.PacketNumber, _ protocol.ByteCount, _ protocol.ByteCount, eventTime monotime.Time) {
	b.recordSample(eventTime, 1, 0)
}

func (b *BrutalSender) OnCongestionEvent(_ protocol.PacketNumber, lostBytes protocol.ByteCount, _ protocol.ByteCount) {
	if lostBytes == 0 {
		return
	}
	// Called once per lost packet; timestamp with the wall-adjacent
	// monotonic clock the rest of the stack uses.
	b.recordSample(monotime.Now(), 0, 1)
}

func (b *BrutalSender) recordSample(eventTime monotime.Time, acks, losses uint64) {
	currentTimestamp := int64(time.Duration(eventTime) / time.Second)
	slot := currentTimestamp % brutalPktInfoSlotCount
	if b.pktInfoSlots[slot].timestamp == currentTimestamp {
		b.pktInfoSlots[slot].ackCount += acks
		b.pktInfoSlots[slot].lossCount += losses
	} else {
		b.pktInfoSlots[slot].timestamp = currentTimestamp
		b.pktInfoSlots[slot].ackCount = acks
		b.pktInfoSlots[slot].lossCount = losses
	}
	b.updateAckRate(currentTimestamp)
}

func (b *BrutalSender) updateAckRate(currentTimestamp int64) {
	minTimestamp := currentTimestamp - brutalPktInfoSlotCount
	var ackCount, lossCount uint64
	for _, info := range b.pktInfoSlots {
		if info.timestamp < minTimestamp {
			continue
		}
		ackCount += info.ackCount
		lossCount += info.lossCount
	}
	if ackCount+lossCount < brutalMinSampleCount {
		b.ackRate = 1
		return
	}
	rate := float64(ackCount) / float64(ackCount+lossCount)
	if rate < brutalMinAckRate {
		rate = brutalMinAckRate
	}
	b.ackRate = rate
}

func (b *BrutalSender) SetMaxDatagramSize(size protocol.ByteCount) {
	b.maxDatagramSize = size
	b.pacer.SetMaxDatagramSize(size)
}

func (b *BrutalSender) InSlowStart() bool         { return false }
func (b *BrutalSender) InRecovery() bool          { return false }
func (b *BrutalSender) MaybeExitSlowStart()       {}
func (b *BrutalSender) OnRetransmissionTimeout(bool) {}
