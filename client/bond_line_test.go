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

import "testing"

func TestDecideLine(t *testing.T) {
	const cu, ct = "110.0.0.1", "27.0.0.1"
	cases := []struct {
		name                       string
		curP, curB, freshB, freshP string
		want                       lineAction
	}{
		{"separate lines", cu, ct, "", "", lineOK},
		{"path stuck on primary's line", cu, cu, ct, "", lineRedialPath},
		{"path line still down", cu, cu, cu, cu, lineShared},
		{"path probe failed, primary fine", cu, cu, "", cu, lineShared},
		{"primary stuck on path's line", ct, ct, ct, cu, lineRehomePrimary},
		{"nothing known", cu, cu, "", "", lineShared},
		// a redial to a new address on the right line is still lineOK
		{"new address after redial", cu, "123.0.0.9", "", "", lineOK},
	}
	for _, c := range cases {
		if got := decideLine(c.curP, c.curB, c.freshB, c.freshP); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}
