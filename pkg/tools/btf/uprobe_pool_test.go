// Licensed to Apache Software Foundation (ASF) under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. Apache Software Foundation (ASF) licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package btf

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingLink struct {
	closed int
}

func (l *countingLink) Close() error {
	l.closed++
	return nil
}

func TestUProbePoolDetachesWithTheLastReference(t *testing.T) {
	pool := NewUProbePool()
	var attached []*countingLink
	attach := func() (io.Closer, error) {
		attached = append(attached, &countingLink{})
		return attached[len(attached)-1], nil
	}
	key := uprobeKey{file: uprobeFile{dev: 1, ino: 2}, symbol: "SSL_read", enter: true}

	first, err := pool.acquire(key, attach)
	require.NoError(t, err)
	second, err := pool.acquire(key, attach)
	require.NoError(t, err)
	assert.Len(t, attached, 1, "the uprobe of a file is attached once")

	require.NoError(t, first.Close())
	require.NoError(t, first.Close(), "a reference is released once")
	assert.Equal(t, 0, attached[0].closed, "still held by the other linker")
	require.NoError(t, second.Close())
	assert.Equal(t, 1, attached[0].closed)
	assert.Equal(t, 0, pool.Size())

	// asked again, it is attached again
	_, err = pool.acquire(key, attach)
	require.NoError(t, err)
	assert.Len(t, attached, 2)
}

func TestUProbePoolSeparatesTheUProbes(t *testing.T) {
	pool := NewUProbePool()
	base := uprobeKey{file: uprobeFile{dev: 1, ino: 2}, symbol: "SSL_read", enter: true}
	exit, symbol, address, file := base, base, base, base
	exit.enter = false
	symbol.symbol = "SSL_write"
	address.address = 8
	file.file.ino = 3
	for _, key := range []uprobeKey{base, exit, symbol, address, file} {
		_, err := pool.acquire(key, func() (io.Closer, error) { return &countingLink{}, nil })
		require.NoError(t, err)
	}
	assert.Equal(t, 5, pool.Size())
}

func TestUProbePoolKeepsNoFailedUProbe(t *testing.T) {
	pool := NewUProbePool()
	lk, err := pool.acquire(uprobeKey{symbol: "SSL_read"}, func() (io.Closer, error) { return nil, fmt.Errorf("cannot attach") })
	assert.Nil(t, lk)
	assert.EqualError(t, err, "cannot attach")
	assert.Equal(t, 0, pool.Size())
}

func TestIdentifyUProbeFile(t *testing.T) {
	dir := t.TempDir()
	library, alias, other := filepath.Join(dir, "libssl.so"), filepath.Join(dir, "alias.so"), filepath.Join(dir, "other.so")
	require.NoError(t, os.WriteFile(library, []byte("a"), 0o600))
	require.NoError(t, os.WriteFile(other, []byte("a"), 0o600))
	require.NoError(t, os.Symlink(library, alias))

	assert.Equal(t, identifyUProbeFile(library), identifyUProbeFile(alias), "one file by two paths")
	assert.NotEqual(t, identifyUProbeFile(library), identifyUProbeFile(other))
	absent := filepath.Join(dir, "absent.so")
	assert.Equal(t, uprobeFile{path: absent}, identifyUProbeFile(absent))
}
