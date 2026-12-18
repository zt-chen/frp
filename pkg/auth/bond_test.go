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

package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/util/util"
)

func TestBondVerifierChecksSignatureWithoutScopes(t *testing.T) {
	sa, err := BuildServerAuth(&v1.AuthServerConfig{Method: v1.AuthMethodToken, Token: "secret"})
	require.NoError(t, err)
	ts := time.Now().Unix()
	bad := &msg.NewWorkConn{RunID: "r", Timestamp: ts, PrivilegeKey: "nope"}
	// the session verifier, without the scope, lets anything through...
	require.NoError(t, sa.Verifier.VerifyNewWorkConn(bad))
	// ...the bond verifier does not
	require.Error(t, sa.BondVerifier.VerifyNewWorkConn(bad))
	good := &msg.NewWorkConn{RunID: "r", Timestamp: ts, PrivilegeKey: util.GetAuthKey("secret", ts)}
	require.NoError(t, sa.BondVerifier.VerifyNewWorkConn(good))
}
