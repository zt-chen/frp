// Copyright 2023 The frp Authors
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

package v1

import (
	"maps"

	"github.com/samber/lo"

	"github.com/fatedier/frp/pkg/util/util"
)

type AuthScope string

const (
	AuthScopeHeartBeats   AuthScope = "HeartBeats"
	AuthScopeNewWorkConns AuthScope = "NewWorkConns"
)

type AuthMethod string

const (
	AuthMethodToken AuthMethod = "token"
	AuthMethodOIDC  AuthMethod = "oidc"
)

// QUIC protocol options
type QUICOptions struct {
	KeepalivePeriod    int `json:"keepalivePeriod,omitempty"`
	MaxIdleTimeout     int `json:"maxIdleTimeout,omitempty"`
	MaxIncomingStreams int `json:"maxIncomingStreams,omitempty"`
	// InitialPacketSize is the UDP payload size QUIC packets start at
	// (0 = quic-go's 1280 default). quic-go's path-MTU discovery resets
	// to this size on every path migration, and NAT rebinding migrates
	// the path every few minutes on consumer uplinks — with the default,
	// the MTU estimate never finishes climbing and large QUIC datagrams
	// (udp proxies with quicDatagrams) are silently dropped at packing
	// time. Set it ~30-60 bytes below the measured end-to-end path MTU
	// (payload = pathMTU - 28) so the full datagram frame budget
	// (InitialPacketSize - 100, see pkg/proto/udp) is usable from the
	// first packet. Set the same value on frps and frpc; each side's
	// send direction is governed by its own setting. If the path can't
	// carry packets of this size the QUIC handshake fails loudly
	// (connection never establishes) instead of degrading. Values are
	// clamped to quic-go's accepted range [1200, 1452].
	InitialPacketSize int `json:"initialPacketSize,omitempty"`
	// BrutalBandwidthMbps, when non-zero, replaces the loss-based (cubic)
	// congestion controller on this endpoint's QUIC sends with the
	// fixed-rate Brutal sender (ported from apernet/hysteria into our
	// quic-go fork): pace at this rate regardless of loss, compensating
	// for observed loss (rate / ack-rate). Use on paths where loss is
	// policing/line noise rather than congestion. Each side sets its own
	// SEND rate: on frps this governs server->client traffic, on frpc
	// client->server. Size it to the known line rate of that direction —
	// setting it above the line just burns the line with retransmits and
	// starves everything else sharing it. Deliberately unfair to
	// competing congestion-controlled traffic.
	BrutalBandwidthMbps int `json:"brutalBandwidthMbps,omitempty"`
	// Congestion selects this endpoint's QUIC congestion controller:
	// "" or "cubic" for the stock RFC 9002 sender, "bbr" for the BBRv1
	// port (from apernet/hysteria via our quic-go fork). BBR models
	// bandwidth x RTT instead of reacting to loss: use it on lossy
	// long-RTT paths, and to avoid the cubic cwnd ratchet on mostly-idle
	// connections (sparse loss cuts compound while application-limited
	// periods never regrow the window — throughput decays over hours).
	// Ignored when BrutalBandwidthMbps is set.
	Congestion string `json:"congestion,omitempty"`
	// Bond spreads the datagrams of udp proxies with quicDatagrams over
	// several QUIC connections (paths) between this frpc and frps, and
	// restores their order on the receiving side; see QUICBondOptions.
	Bond QUICBondOptions `json:"bond,omitempty"`
}

// QUICBondOptions configures multipath bonding of the QUIC datagram lane.
// The client dials every address in Paths as an extra QUIC connection to
// the same frps (typically over another uplink, chosen by the destination)
// and joins it to its session. Datagrams then use all live paths: the
// fastest path until it is saturated, then the next one, so one tunneled
// flow gets the sum of the uplinks; a path that stops answering leaves the
// schedule within ~1.5 s. Streams (control, tcp proxies) stay on the
// primary connection. If the primary address can't be reached at login,
// frpc logs in over the first reachable address of Paths instead.
type QUICBondOptions struct {
	// Paths (frpc only): extra frps QUIC addresses, "host:port". Bonding
	// is off when empty.
	Paths []string `json:"paths,omitempty"`
	// Enable is the switch. On frpc it is the startup state of the runtime
	// switch (admin API PUT /api/bond, "frpc bond on|off") and drives both
	// directions: frps bonds its sends only while the client's switch is
	// on. On frps false refuses bond paths. Default true.
	Enable *bool `json:"enable,omitempty"`
	// ReorderTimeoutMs caps how long the receiver holds packets behind a
	// missing one. 0 (default) derives it from the paths' RTT spread; gaps
	// are normally given up much sooner, as soon as every path has
	// delivered something sent after them.
	ReorderTimeoutMs int `json:"reorderTimeoutMs,omitempty"`
	// FailoverTimeoutSeconds (frpc only): when nothing has arrived on the
	// primary connection for this long while a bond path is alive, frpc
	// drops the primary and logs in again at once, trying live addresses
	// first, instead of waiting for transport.quic.maxIdleTimeout. Default
	// 3; -1 disables (wait for the idle timeout).
	FailoverTimeoutSeconds int `json:"failoverTimeoutSeconds,omitempty"`
	// LineCheckSeconds (frpc only): how often frpc checks that each bond
	// path still leaves by a different public address than the primary.
	// A long-lived flow stays on whatever line the router put it on, so
	// after a line drops and comes back (or redials to a new address) a
	// path can stay on the other line for good. When the two share an
	// address but a fresh flow to the same server address would leave by
	// another one, frpc re-dials that path (or, if the primary is the one
	// stuck, logs in again, at most every 10 minutes). Default 60; -1
	// disables.
	LineCheckSeconds int `json:"lineCheckSeconds,omitempty"`
}

func (c *QUICOptions) Complete() {
	c.KeepalivePeriod = util.EmptyOr(c.KeepalivePeriod, 10)
	c.MaxIdleTimeout = util.EmptyOr(c.MaxIdleTimeout, 30)
	c.MaxIncomingStreams = util.EmptyOr(c.MaxIncomingStreams, 100000)
	if c.Bond.Enable == nil {
		c.Bond.Enable = lo.ToPtr(true)
	}
	c.Bond.FailoverTimeoutSeconds = util.EmptyOr(c.Bond.FailoverTimeoutSeconds, 3)
	c.Bond.LineCheckSeconds = util.EmptyOr(c.Bond.LineCheckSeconds, 60)
}

type WebServerConfig struct {
	// This is the network address to bind on for serving the web interface and API.
	// By default, this value is "127.0.0.1".
	Addr string `json:"addr,omitempty"`
	// Port specifies the port for the web server to listen on. If this
	// value is 0, the admin server will not be started.
	Port int `json:"port,omitempty"`
	// User specifies the username that the web server will use for login.
	User string `json:"user,omitempty"`
	// Password specifies the password that the admin server will use for login.
	Password string `json:"password,omitempty"`
	// AssetsDir specifies the local directory that the admin server will load
	// resources from. If this value is "", assets will be loaded from the
	// bundled executable using embed package.
	AssetsDir string `json:"assetsDir,omitempty"`
	// Enable golang pprof handlers.
	PprofEnable bool `json:"pprofEnable,omitempty"`
	// Enable TLS if TLSConfig is not nil.
	TLS *TLSConfig `json:"tls,omitempty"`
}

func (c *WebServerConfig) Complete() {
	c.Addr = util.EmptyOr(c.Addr, "127.0.0.1")
}

type TLSConfig struct {
	// CertFile specifies the path of the cert file that client will load.
	CertFile string `json:"certFile,omitempty"`
	// KeyFile specifies the path of the secret key file that client will load.
	KeyFile string `json:"keyFile,omitempty"`
	// TrustedCaFile specifies the path of the trusted ca file that will load.
	TrustedCaFile string `json:"trustedCaFile,omitempty"`
	// ServerName specifies the custom server name of tls certificate. By
	// default, server name if same to ServerAddr.
	ServerName string `json:"serverName,omitempty"`
}

// NatTraversalConfig defines configuration options for NAT traversal
type NatTraversalConfig struct {
	// DisableAssistedAddrs disables the use of local network interfaces
	// for assisted connections during NAT traversal. When enabled,
	// only STUN-discovered public addresses will be used.
	DisableAssistedAddrs bool `json:"disableAssistedAddrs,omitempty"`
}

func (c *NatTraversalConfig) Clone() *NatTraversalConfig {
	if c == nil {
		return nil
	}
	out := *c
	return &out
}

type LogConfig struct {
	// This is destination where frp should write the logs.
	// If "console" is used, logs will be printed to stdout, otherwise,
	// logs will be written to the specified file.
	// By default, this value is "console".
	To string `json:"to,omitempty"`
	// Level specifies the minimum log level. Valid values are "trace",
	// "debug", "info", "warn", and "error". By default, this value is "info".
	Level string `json:"level,omitempty"`
	// MaxDays specifies the maximum number of days to store log information
	// before deletion.
	MaxDays int64 `json:"maxDays"`
	// DisablePrintColor disables log colors when log.to is "console".
	DisablePrintColor bool `json:"disablePrintColor,omitempty"`
}

func (c *LogConfig) Complete() {
	c.To = util.EmptyOr(c.To, "console")
	c.Level = util.EmptyOr(c.Level, "info")
	c.MaxDays = util.EmptyOr(c.MaxDays, 3)
}

type HTTPPluginOptions struct {
	Name      string   `json:"name"`
	Addr      string   `json:"addr"`
	Path      string   `json:"path"`
	Ops       []string `json:"ops"`
	TLSVerify bool     `json:"tlsVerify,omitempty"`
}

type HeaderOperations struct {
	Set map[string]string `json:"set,omitempty"`
}

func (o HeaderOperations) Clone() HeaderOperations {
	return HeaderOperations{
		Set: maps.Clone(o.Set),
	}
}

type HTTPHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
