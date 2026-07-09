package congestion

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// A SendAlgorithm performs congestion control
type SendAlgorithm interface {
	TimeUntilSend(bytesInFlight protocol.ByteCount) monotime.Time
	HasPacingBudget(now monotime.Time) bool
	OnPacketSent(sentTime monotime.Time, bytesInFlight protocol.ByteCount, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight protocol.ByteCount) bool
	MaybeExitSlowStart()
	OnPacketAcked(number protocol.PacketNumber, ackedBytes protocol.ByteCount, priorInFlight protocol.ByteCount, eventTime monotime.Time)
	OnCongestionEvent(number protocol.PacketNumber, lostBytes protocol.ByteCount, priorInFlight protocol.ByteCount)
	OnRetransmissionTimeout(packetsRetransmitted bool)
	SetMaxDatagramSize(protocol.ByteCount)
}

// A SendAlgorithmWithDebugInfos is a SendAlgorithm that exposes some debug infos
type SendAlgorithmWithDebugInfos interface {
	SendAlgorithm
	InSlowStart() bool
	InRecovery() bool
	GetCongestionWindow() protocol.ByteCount
}

// AckedPacketInfo and LostPacketInfo carry per-packet details of an ACK
// processing pass to congestion controllers implementing SendAlgorithmEx
// (fork extension for the BBR sender, mirroring the apernet/quic-go API).
type AckedPacketInfo struct {
	PacketNumber PacketNumber
	BytesAcked   protocol.ByteCount
	ReceivedTime monotime.Time
}

type LostPacketInfo struct {
	PacketNumber PacketNumber
	BytesLost    protocol.ByteCount
}

// PacketNumber re-exported for the info structs.
type PacketNumber = protocol.PacketNumber

// SendAlgorithmEx is implemented by senders that want batched ack/loss
// events (BBR's bandwidth sampler needs them); called once after each ACK
// frame or loss-timer pass, after the per-packet callbacks.
type SendAlgorithmEx interface {
	OnCongestionEventEx(priorInFlight protocol.ByteCount, eventTime monotime.Time, ackedPackets []AckedPacketInfo, lostPackets []LostPacketInfo)
}
