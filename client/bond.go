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

package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/fatedier/frp/pkg/msg"
	protoudp "github.com/fatedier/frp/pkg/proto/udp"
	"github.com/fatedier/frp/pkg/proto/wire"
	httppkg "github.com/fatedier/frp/pkg/util/http"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/pkg/util/xlog"
)

const (
	bondJoinTimeout     = 10 * time.Second
	bondRetryMin        = 2 * time.Second
	bondRetryMax        = 30 * time.Second
	bondDialAddrUnknown = ""
	// at most one re-login per this long to move a primary stuck on the
	// wrong line back (each one briefly interrupts the session)
	bondRehomePrimaryMin = 10 * time.Minute
)

// unix time of the last re-login done to move the primary back to its line
var bondLastRehome atomic.Int64

// bondLines tracks the session's live QUIC connections for the line check:
// the primary and, per bond server address, the joined path.
type bondLines struct {
	primary     *quic.Conn
	primaryAddr string
	mu          sync.Mutex
	paths       map[string]*quic.Conn
}

func (l *bondLines) set(addr string, qc *quic.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if qc == nil {
		delete(l.paths, addr)
	} else {
		l.paths[addr] = qc
	}
}

func (l *bondLines) snapshot() map[string]*quic.Conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := make(map[string]*quic.Conn, len(l.paths))
	for k, v := range l.paths {
		m[k] = v
	}
	return m
}

func (svr *Service) bondConfigured() bool {
	return strings.EqualFold(svr.common.Transport.Protocol, "quic") &&
		len(svr.common.Transport.QUIC.Bond.Paths) > 0
}

// startBond builds the datagram bond of a fresh session and keeps one extra
// QUIC connection joined to it per server address the session did not log
// in over. Everything stops when the session's primary connection dies.
func (svr *Service) startBond(sessionCtx *SessionContext) {
	if !svr.bondConfigured() {
		return
	}
	xl := xlog.FromContextSafe(svr.ctx)
	primary, ok := netpkg.QuicConnFrom(sessionCtx.Conn)
	if !ok {
		xl.Warnf("quic bond: control connection is not a quic stream, bonding off")
		return
	}
	b := protoudp.BondFor(primary, protoudp.BondOptions{
		Role:           protoudp.BondRoleClient,
		Enabled:        svr.bondEnabled.Load(),
		ReorderTimeout: time.Duration(svr.common.Transport.QUIC.Bond.ReorderTimeoutMs) * time.Millisecond,
	})
	svr.bond.Store(b)

	dialed := bondDialAddrUnknown
	if d, ok := sessionCtx.Connector.(interface{ DialedAddr() string }); ok {
		dialed = d.DialedAddr()
	}
	lines := &bondLines{primary: primary, primaryAddr: dialed, paths: map[string]*quic.Conn{}}
	for _, addr := range quicServerAddrs(svr.common) {
		if addr != dialed {
			go svr.bondPathLoop(b, sessionCtx, addr, lines)
		}
	}
	if t := svr.common.Transport.QUIC.Bond.FailoverTimeoutSeconds; t > 0 {
		go svr.watchBondPrimary(b, primary, dialed, time.Duration(t)*time.Second)
	}
	if t := svr.common.Transport.QUIC.Bond.LineCheckSeconds; t > 0 {
		go svr.bondLineCheck(b, sessionCtx, lines, time.Duration(t)*time.Second)
	}
}

// watchBondPrimary drops a dead primary connection as soon as the bond
// shows it silent while another path is alive: the control then closes and
// the session logs in again at once, over a live address (the dead one is
// tried last), instead of hanging until the QUIC idle timeout.
func (svr *Service) watchBondPrimary(b *protoudp.Bond, primary *quic.Conn, addr string, after time.Duration) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-b.Done():
			return
		case <-t.C:
		}
		if b.PrimaryFailed(after) {
			xlog.FromContextSafe(svr.ctx).Warnf("quic bond: primary path %s silent for %s while another path is alive, failing over", addr, after)
			if addr != "" {
				markQUICAddrFailed(addr)
			}
			_ = primary.CloseWithError(0, "primary path dead, failing over")
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (svr *Service) bondPathLoop(b *protoudp.Bond, sessionCtx *SessionContext, addr string, lines *bondLines) {
	xl := xlog.FromContextSafe(svr.ctx)
	ctx, cancel := context.WithCancel(svr.ctx)
	defer cancel()
	go func() {
		select {
		case <-b.Done():
		case <-ctx.Done():
		}
		cancel()
	}()

	backoff := bondRetryMin
	for ctx.Err() == nil {
		pqc, err := dialQUIC(ctx, svr.common, addr)
		if err == nil {
			if err = joinBondPath(ctx, pqc, sessionCtx); err == nil {
				err = b.AddPath(pqc, addr)
			}
			if err != nil {
				_ = pqc.CloseWithError(0, "bond join failed")
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			xl.Warnf("quic bond path %s: %v (retry in %s)", addr, err, backoff)
			sleepCtx(ctx, backoff)
			backoff = min(backoff*2, bondRetryMax)
			continue
		}
		clearQUICAddrFailed(addr)
		xl.Infof("quic bond path %s joined", addr)
		backoff = bondRetryMin
		lines.set(addr, pqc)
		select {
		case <-pqc.Context().Done():
		case <-ctx.Done():
			lines.set(addr, nil)
			return
		}
		lines.set(addr, nil)
		xl.Warnf("quic bond path %s lost: %v", addr, context.Cause(pqc.Context()))
		sleepCtx(ctx, backoff)
	}
}

// joinBondPath asks frps to add pathQC to the session's bond.
func joinBondPath(ctx context.Context, pathQC *quic.Conn, sessionCtx *SessionContext) error {
	auth := &msg.NewWorkConn{RunID: sessionCtx.RunID}
	if err := sessionCtx.Auth.Setter.SetNewWorkConn(auth); err != nil {
		return err
	}
	var resp msg.NewBondPathResp
	err := bondExchange(ctx, pathQC, sessionCtx, &msg.NewBondPath{
		RunID:        auth.RunID,
		PrivilegeKey: auth.PrivilegeKey,
		Timestamp:    auth.Timestamp,
	}, &resp)
	if err != nil {
		return fmt.Errorf("no answer to bond join (frps without bonding support?): %w", err)
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	return nil
}

// bondExchange sends out as the first message of a new stream on qc and
// reads frps's one answer into in.
func bondExchange(ctx context.Context, qc *quic.Conn, sessionCtx *SessionContext, out msg.Message, in msg.Message) error {
	sctx, cancel := context.WithTimeout(ctx, bondJoinTimeout)
	defer cancel()
	stream, err := qc.OpenStreamSync(sctx)
	if err != nil {
		return err
	}
	conn := netpkg.QuicStreamToNetConn(stream, qc)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(bondJoinTimeout))

	wp := sessionCtx.Common.Transport.WireProtocol
	if err := wire.WriteMagicIfV2(conn, wp); err != nil {
		return err
	}
	mc := msg.NewConn(conn, msg.NewReadWriter(conn, wp))
	if err := mc.WriteMsg(out); err != nil {
		return err
	}
	return mc.ReadMsgInto(in)
}

// probeHost asks frps which public address qc's flow currently comes from
// and returns its host part.
func probeHost(ctx context.Context, qc *quic.Conn, sessionCtx *SessionContext) (string, error) {
	auth := &msg.NewWorkConn{RunID: sessionCtx.RunID}
	if err := sessionCtx.Auth.Setter.SetNewWorkConn(auth); err != nil {
		return "", err
	}
	var resp msg.BondProbeResp
	if err := bondExchange(ctx, qc, sessionCtx, &msg.BondProbe{
		RunID:        auth.RunID,
		PrivilegeKey: auth.PrivilegeKey,
		Timestamp:    auth.Timestamp,
	}, &resp); err != nil {
		return "", err
	}
	if resp.Error != "" {
		return "", errors.New(resp.Error)
	}
	host, _, err := net.SplitHostPort(resp.Addr)
	if err != nil {
		return "", fmt.Errorf("bad probe answer %q: %w", resp.Addr, err)
	}
	return host, nil
}

// probeFresh dials a new QUIC connection (new local port, so the router
// routes it as a new flow, by its rules as they stand now) to addr and
// returns the public host it leaves by; "" if that fails.
func (svr *Service) probeFresh(ctx context.Context, addr string, sessionCtx *SessionContext) string {
	dctx, cancel := context.WithTimeout(ctx, bondJoinTimeout)
	defer cancel()
	qc, err := dialQUIC(dctx, svr.common, addr)
	if err != nil {
		return ""
	}
	defer func() { _ = qc.CloseWithError(0, "probe done") }()
	host, err := probeHost(dctx, qc, sessionCtx)
	if err != nil {
		return ""
	}
	return host
}

type lineAction int

const (
	lineOK            lineAction = iota // path and primary leave by different addresses
	lineShared                          // they share one, and fresh flows do too: nothing to fix
	lineRedialPath                      // the path is stuck: a fresh flow to it leaves elsewhere
	lineRehomePrimary                   // the primary is stuck: a fresh flow to it leaves elsewhere
)

// decideLine compares the public hosts the live primary and bond path come
// from now with those of fresh flows to the same server addresses ("" =
// unknown). Routers keep a long-lived flow on the line it started on, so a
// path that fell back to the other line while its own was down stays there
// after the line is back; a fresh flow shows where the rules send it now.
func decideLine(curPrimary, curPath, freshPath, freshPrimary string) lineAction {
	if curPrimary != curPath {
		return lineOK
	}
	if freshPath != "" && freshPath != curPath {
		return lineRedialPath
	}
	if freshPrimary != "" && freshPrimary != curPrimary {
		return lineRehomePrimary
	}
	return lineShared
}

// bondLineCheck keeps each bond path on a different line than the primary
// (see v1.QUICBondOptions.LineCheckSeconds). It needs no knowledge of the
// lines' addresses, which providers may change at any time.
func (svr *Service) bondLineCheck(b *protoudp.Bond, sessionCtx *SessionContext, lines *bondLines, every time.Duration) {
	xl := xlog.FromContextSafe(svr.ctx)
	ctx, cancel := context.WithCancel(svr.ctx)
	defer cancel()
	go func() {
		select {
		case <-b.Done():
		case <-ctx.Done():
		}
		cancel()
	}()
	t := time.NewTicker(every)
	defer t.Stop()
	state := map[string]lineAction{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		curP, err := probeHost(ctx, lines.primary, sessionCtx)
		if err != nil {
			xl.Debugf("quic bond line check: primary probe: %v", err)
			continue
		}
		for addr, pqc := range lines.snapshot() {
			curB, err := probeHost(ctx, pqc, sessionCtx)
			if err != nil {
				xl.Debugf("quic bond line check: path %s probe: %v", addr, err)
				continue
			}
			var freshB, freshP string
			if curB == curP {
				freshB = svr.probeFresh(ctx, addr, sessionCtx)
				if (freshB == "" || freshB == curB) && lines.primaryAddr != bondDialAddrUnknown {
					freshP = svr.probeFresh(ctx, lines.primaryAddr, sessionCtx)
				}
			}
			act := decideLine(curP, curB, freshB, freshP)
			prev, seen := state[addr]
			state[addr] = act
			switch act {
			case lineOK:
				if seen && prev != lineOK {
					xl.Infof("quic bond path %s on its own line again (%s, primary %s)", addr, curB, curP)
				}
			case lineShared:
				if !seen || prev != lineShared {
					xl.Warnf("quic bond path %s and the primary both leave via %s, fresh flows too (a line down?); checking every %s", addr, curB, every)
				}
			case lineRedialPath:
				xl.Warnf("quic bond path %s leaves via the primary's line %s, a fresh flow via %s: re-dialing it", addr, curB, freshB)
				_ = pqc.CloseWithError(0, "bond path on the wrong line, re-dialing")
			case lineRehomePrimary:
				last := time.Unix(bondLastRehome.Load(), 0)
				if time.Since(last) < bondRehomePrimaryMin {
					continue
				}
				bondLastRehome.Store(time.Now().Unix())
				xl.Warnf("quic bond: primary %s leaves via path %s's line %s, a fresh flow via %s: logging in again", lines.primaryAddr, addr, curP, freshP)
				_ = lines.primary.CloseWithError(0, "primary on the wrong line, logging in again")
				return
			}
		}
	}
}

// BondAPIResp is the body of GET/PUT /api/bond.
type BondAPIResp struct {
	// Configured: transport.quic.bond.paths is set (and protocol is quic).
	Configured bool `json:"configured"`
	// Enabled: the runtime switch.
	Enabled bool `json:"enabled"`
	// Session: the current session's bond, if any.
	Session *protoudp.BondStatus `json:"session,omitempty"`
}

type bondAPIReq struct {
	Enable *bool `json:"enable"`
}

func (svr *Service) bondAPIState() *BondAPIResp {
	resp := &BondAPIResp{Configured: svr.bondConfigured(), Enabled: svr.bondEnabled.Load()}
	if b := svr.bond.Load(); b != nil {
		select {
		case <-b.Done():
		default:
			st := b.Status()
			resp.Session = &st
		}
	}
	return resp
}

// apiGetBond handles GET /api/bond.
func (svr *Service) apiGetBond(_ *httppkg.Context) (any, error) {
	return svr.bondAPIState(), nil
}

// apiPutBond handles PUT /api/bond {"enable": true|false}: the runtime
// switch. It applies at once to the current session (both directions, frps
// follows within a ping interval) and to every later one until restart.
func (svr *Service) apiPutBond(ctx *httppkg.Context) (any, error) {
	var req bondAPIReq
	if err := ctx.BindJSON(&req); err != nil || req.Enable == nil {
		return nil, httppkg.NewError(400, `body must be {"enable": true|false}`)
	}
	svr.bondEnabled.Store(*req.Enable)
	if b := svr.bond.Load(); b != nil {
		b.SetEnabled(*req.Enable)
	}
	xlog.FromContextSafe(svr.ctx).Infof("quic bond switched %s via admin api", map[bool]string{true: "on", false: "off"}[*req.Enable])
	return svr.bondAPIState(), nil
}
