// Copyright 2025 Supabase, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package client

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multigres/multigres/go/common/pgprotocol/protocol"
)

func TestHandleAuthenticationRequest_AuthOk(t *testing.T) {
	w := NewMessageWriter()
	w.WriteInt32(protocol.AuthOk)

	conn := &Conn{}
	err := conn.handleAuthenticationRequest(w.Bytes())
	require.NoError(t, err)
}

func TestHandleAuthenticationRequest_RejectsCleartextPassword(t *testing.T) {
	w := NewMessageWriter()
	w.WriteInt32(protocol.AuthCleartextPassword)

	conn := &Conn{}
	err := conn.handleAuthenticationRequest(w.Bytes())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "cleartext password authentication")
	assert.Contains(t, err.Error(), "not supported")
	assert.Contains(t, err.Error(), "security")
}

func TestHandleAuthenticationRequest_MD5Password(t *testing.T) {
	salt := []byte{0x01, 0x02, 0x03, 0x04}

	t.Run("sends valid MD5 password message", func(t *testing.T) {
		w := NewMessageWriter()
		w.WriteInt32(protocol.AuthMD5Password)
		w.WriteBytes(salt)

		var out bytes.Buffer
		conn := &Conn{
			config: &Config{
				User:     "postgres",
				Password: "secret",
			},
			bufferedWriter: bufio.NewWriter(&out),
		}

		err := conn.handleAuthenticationRequest(w.Bytes())
		require.NoError(t, err)

		inner := md5.Sum([]byte("secretpostgres"))
		outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt...))
		expected := "md5" + hex.EncodeToString(outer[:])

		pkt := out.Bytes()
		require.GreaterOrEqual(t, len(pkt), 5)
		assert.Equal(t, byte(protocol.MsgPasswordMsg), pkt[0])
		msgLen := binary.BigEndian.Uint32(pkt[1:5])
		assert.Equal(t, uint32(4+len(expected)+1), msgLen)
		assert.Equal(t, append([]byte(expected), 0), pkt[5:])
	})

	t.Run("rejects missing password", func(t *testing.T) {
		w := NewMessageWriter()
		w.WriteInt32(protocol.AuthMD5Password)
		w.WriteBytes(salt)

		conn := &Conn{
			config: &Config{User: "postgres"},
		}
		err := conn.handleAuthenticationRequest(w.Bytes())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no password was provided")
	})

	t.Run("rejects truncated salt", func(t *testing.T) {
		w := NewMessageWriter()
		w.WriteInt32(protocol.AuthMD5Password)
		w.WriteBytes([]byte{0x01, 0x02})

		conn := &Conn{
			config: &Config{User: "postgres", Password: "secret"},
		}
		err := conn.handleAuthenticationRequest(w.Bytes())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "MD5 salt")
	})
}

func TestHandleAuthenticationRequest_RejectsUnsupportedMethod(t *testing.T) {
	w := NewMessageWriter()
	w.WriteInt32(99) // Unknown auth type

	conn := &Conn{}
	err := conn.handleAuthenticationRequest(w.Bytes())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported authentication method")
}

func TestHandleAuthenticationRequest_MessageTooShort(t *testing.T) {
	conn := &Conn{}
	err := conn.handleAuthenticationRequest([]byte{0x00, 0x00}) // Only 2 bytes, need 4

	require.Error(t, err)
	assert.Contains(t, err.Error(), "too short")
}
