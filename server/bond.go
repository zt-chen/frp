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

package server

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/samber/lo"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	protoudp "github.com/fatedier/frp/pkg/proto/udp"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

// RegisterBondPath joins the QUIC connection carrying conn to the datagram
// bond of the client session named in m (see v1.QUICBondOptions).
func (svr *Service) RegisterBondPath(conn *msg.Conn, m *msg.NewBondPath) error {
	xl := netpkg.NewLogFromConn(conn)
	if !lo.FromPtrOr(svr.cfg.Transport.QUIC.Bond.Enable, true) {
		return errors.New("quic bonding is disabled on this server")
	}
	// A bond path receives part of the session's udp traffic, so its join
	// must really be authenticated: without the NewWorkConns scope
	// VerifyNewWorkConn accepts anything that names a valid run id.
	if !slices.Contains(svr.cfg.Auth.AdditionalScopes, v1.AuthScopeNewWorkConns) {
		return errors.New(`quic bonding needs auth.additionalScopes = ["NewWorkConns"] on frps and frpc`)
	}
	pathQC, ok := netpkg.QuicConnFrom(conn)
	if !ok {
		return errors.New("a bond path must be a quic connection")
	}
	ctl, ok := svr.ctlManager.GetByID(m.RunID)
	if !ok {
		return fmt.Errorf("no client control found for run id [%s]", m.RunID)
	}
	if err := ctl.sessionCtx.AuthVerifier.VerifyNewWorkConn(&msg.NewWorkConn{
		RunID:        m.RunID,
		PrivilegeKey: m.PrivilegeKey,
		Timestamp:    m.Timestamp,
	}); err != nil {
		xl.Warnf("invalid NewBondPath with run id [%s]", m.RunID)
		return err
	}
	primaryQC, ok := netpkg.QuicConnFrom(ctl.sessionCtx.Conn)
	if !ok {
		return errors.New("the client session is not over quic")
	}
	if primaryQC == pathQC {
		return errors.New("a bond path must be a separate quic connection")
	}
	b := protoudp.BondFor(primaryQC, protoudp.BondOptions{
		Role:           protoudp.BondRoleServer,
		Enabled:        true,
		ReorderTimeout: time.Duration(svr.cfg.Transport.QUIC.Bond.ReorderTimeoutMs) * time.Millisecond,
	})
	if err := b.AddPath(pathQC, pathQC.RemoteAddr().String()); err != nil {
		return err
	}
	xl.Infof("[%s] quic bond path joined from %s (primary %s)", m.RunID, pathQC.RemoteAddr(), primaryQC.RemoteAddr())
	return nil
}
