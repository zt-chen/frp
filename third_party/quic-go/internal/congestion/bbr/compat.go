package bbr

// Compatibility shims for the Hysteria BBR port (apernet/hysteria
// core/internal/congestion/bbr, MIT License, Copyright 2023 Toby; itself a
// port of Chromium/quiche BBRv1). The original code compiles against the
// apernet/quic-go fork's exported congestion package; these aliases map it
// onto quic-go's internal packages instead.

import (
	"time"

	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/protocol"
)

type (
	ByteCount    = protocol.ByteCount
	PacketNumber = protocol.PacketNumber

	AckedPacketInfo = congestion.AckedPacketInfo
	LostPacketInfo  = congestion.LostPacketInfo
)

const (
	InitialPacketSize          = protocol.InitialPacketSize
	MinInitialPacketSize       = protocol.MinInitialPacketSize
	MaxPacketBufferSize        = protocol.MaxPacketBufferSize
	MaxCongestionWindowPackets = protocol.MaxCongestionWindowPackets
	InvalidPacketNumber        = protocol.InvalidPacketNumber
	// Matches the apernet fork's congestion.PacketsPerConnectionID.
	PacketsPerConnectionID = 10000
)

// RTTStatsProvider is the subset of utils.RTTStats the BBR sender reads.
type RTTStatsProvider interface {
	MinRTT() time.Duration
	SmoothedRTT() time.Duration
	LatestRTT() time.Duration
}

// number replaces golang.org/x/exp/constraints (Integer | Float) for the
// windowed filter's arithmetic type parameters.
type number interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr |
		~float32 | ~float64
}

const MinPacingDelay = protocol.MinPacingDelay

var (
	_ congestion.SendAlgorithmWithDebugInfos = &bbrSender{}
	_ congestion.SendAlgorithmEx             = &bbrSender{}
)
