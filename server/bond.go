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
	// must really be authenticated: the session's verifier accepts any
	// work connection naming a valid run id unless the NewWorkConns scope
	// is configured. With token auth svr.auth.BondVerifier always checks
	// the signature; otherwise the scope is required.
	pathQC, ok := netpkg.QuicConnFrom(conn)
	if !ok {
		return errors.New("a bond path must be a quic connection")
	}
	ctl, err := svr.verifyBondAuth(m.RunID, m.PrivilegeKey, m.Timestamp)
	if err != nil {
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

// verifyBondAuth checks the work-connection signature of a bond message
// (NewBondPath, BondProbe) and returns the session it names.
func (svr *Service) verifyBondAuth(runID, privilegeKey string, timestamp int64) (*Control, error) {
	// A bond path receives part of the session's udp traffic, so its join
	// must really be authenticated: the session's verifier accepts any
	// work connection naming a valid run id unless the NewWorkConns scope
	// is configured. With token auth svr.auth.BondVerifier always checks
	// the signature; otherwise the scope is required.
	verifier := svr.auth.BondVerifier
	if verifier == nil && !slices.Contains(svr.cfg.Auth.AdditionalScopes, v1.AuthScopeNewWorkConns) {
		return nil, errors.New(`quic bonding needs auth.additionalScopes = ["NewWorkConns"] on frps`)
	}
	ctl, ok := svr.ctlManager.GetByID(runID)
	if !ok {
		return nil, fmt.Errorf("no client control found for run id [%s]", runID)
	}
	if verifier == nil {
		verifier = ctl.sessionCtx.AuthVerifier
	}
	if err := verifier.VerifyNewWorkConn(&msg.NewWorkConn{
		RunID:        runID,
		PrivilegeKey: privilegeKey,
		Timestamp:    timestamp,
	}); err != nil {
		return nil, err
	}
	return ctl, nil
}

// ProbeBondPath answers a BondProbe: the address the QUIC connection
// carrying conn currently comes from (quic-go follows NAT rebinding, so
// this is the flow's present public address, not the one it started on).
func (svr *Service) ProbeBondPath(conn *msg.Conn, m *msg.BondProbe) (string, error) {
	if !lo.FromPtrOr(svr.cfg.Transport.QUIC.Bond.Enable, true) {
		return "", errors.New("quic bonding is disabled on this server")
	}
	qc, ok := netpkg.QuicConnFrom(conn)
	if !ok {
		return "", errors.New("a bond probe must come over quic")
	}
	if _, err := svr.verifyBondAuth(m.RunID, m.PrivilegeKey, m.Timestamp); err != nil {
		return "", err
	}
	return qc.RemoteAddr().String(), nil
}
