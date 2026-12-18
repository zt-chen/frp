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
	"strings"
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
)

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
	for _, addr := range quicServerAddrs(svr.common) {
		if addr != dialed {
			go svr.bondPathLoop(b, sessionCtx, addr)
		}
	}
	if t := svr.common.Transport.QUIC.Bond.FailoverTimeoutSeconds; t > 0 {
		go svr.watchBondPrimary(b, primary, dialed, time.Duration(t)*time.Second)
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

func (svr *Service) bondPathLoop(b *protoudp.Bond, sessionCtx *SessionContext, addr string) {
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
		select {
		case <-pqc.Context().Done():
		case <-ctx.Done():
			return
		}
		xl.Warnf("quic bond path %s lost: %v", addr, context.Cause(pqc.Context()))
		sleepCtx(ctx, backoff)
	}
}

// joinBondPath asks frps to add pathQC to the session's bond.
func joinBondPath(ctx context.Context, pathQC *quic.Conn, sessionCtx *SessionContext) error {
	sctx, cancel := context.WithTimeout(ctx, bondJoinTimeout)
	defer cancel()
	stream, err := pathQC.OpenStreamSync(sctx)
	if err != nil {
		return err
	}
	conn := netpkg.QuicStreamToNetConn(stream, pathQC)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(bondJoinTimeout))

	wp := sessionCtx.Common.Transport.WireProtocol
	if err := wire.WriteMagicIfV2(conn, wp); err != nil {
		return err
	}
	mc := msg.NewConn(conn, msg.NewReadWriter(conn, wp))
	auth := &msg.NewWorkConn{RunID: sessionCtx.RunID}
	if err := sessionCtx.Auth.Setter.SetNewWorkConn(auth); err != nil {
		return err
	}
	if err := mc.WriteMsg(&msg.NewBondPath{
		RunID:        auth.RunID,
		PrivilegeKey: auth.PrivilegeKey,
		Timestamp:    auth.Timestamp,
	}); err != nil {
		return err
	}
	var resp msg.NewBondPathResp
	if err := mc.ReadMsgInto(&resp); err != nil {
		return fmt.Errorf("no answer to bond join (frps without bonding support?): %w", err)
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	return nil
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
