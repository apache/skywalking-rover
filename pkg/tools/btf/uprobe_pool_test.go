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

// recordedLinks stands in for the uprobes the kernel attaches: what was attached, and in which order it was detached
type recordedLinks struct {
	attached int
	detached []string
}

type recordedLink struct {
	links *recordedLinks
	name  string
}

func (l *recordedLink) Close() error {
	l.links.detached = append(l.links.detached, l.name)
	return nil
}

func (r *recordedLinks) attach(name string) func() (io.Closer, error) {
	return func() (io.Closer, error) {
		r.attached++
		return &recordedLink{links: r, name: name}, nil
	}
}

var (
	readUProbe    = uprobeKey{file: uprobeFile{dev: 1, ino: 2}, symbol: "SSL_read", enter: true}
	readRetUProbe = uprobeKey{file: uprobeFile{dev: 1, ino: 2}, symbol: "SSL_read"}
)

func TestUProbesAreHeldUntilTheLastLinkerOfTheGroup(t *testing.T) {
	pool := NewUProbePool()
	links := &recordedLinks{}
	server, client := pool.NewLinker("container"), pool.NewLinker("container")
	require.NoError(t, client.uprobeGroup.acquire(&readUProbe, links.attach("read")))
	require.NoError(t, server.uprobeGroup.acquire(&readUProbe, links.attach("read")))
	assert.Equal(t, 1, links.attached, "the group holds a uprobe once")

	// the process that asked for the uprobe is gone: the next one of the container is traced before it registers
	require.NoError(t, client.Close())
	require.NoError(t, client.Close(), "a linker leaves its group once")
	next := pool.NewLinker("container")
	assert.Empty(t, links.detached)
	require.NoError(t, next.Close())
	assert.Empty(t, links.detached, "still held by the other linker of the group")

	require.NoError(t, server.Close())
	assert.Equal(t, []string{"read"}, links.detached)
	assert.Empty(t, pool.probes)
	assert.Empty(t, pool.groups)

	// asked again, it is attached again
	require.NoError(t, pool.NewLinker("container").uprobeGroup.acquire(&readUProbe, links.attach("read")))
	assert.Equal(t, 2, links.attached)
}

func TestUProbesAreSharedBetweenTheGroups(t *testing.T) {
	pool := NewUProbePool()
	links := &recordedLinks{}
	first, second := pool.NewLinker("first"), pool.NewLinker("second")
	require.NoError(t, first.uprobeGroup.acquire(&readUProbe, links.attach("read")))
	require.NoError(t, second.uprobeGroup.acquire(&readUProbe, links.attach("read")))
	assert.Equal(t, 1, links.attached, "the uprobe of a file is attached once")

	require.NoError(t, first.Close())
	assert.Empty(t, links.detached, "still held by the other group")
	require.NoError(t, second.Close())
	assert.Equal(t, []string{"read"}, links.detached)
}

func TestUProbesAreDetachedInReverseOrder(t *testing.T) {
	// the return uprobe of a function is attached before its entry uprobe, and detached after it
	pool := NewUProbePool()
	links := &recordedLinks{}
	pooled := pool.NewLinker("container")
	require.NoError(t, pooled.uprobeGroup.acquire(&readRetUProbe, links.attach("return")))
	require.NoError(t, pooled.uprobeGroup.acquire(&readUProbe, links.attach("entry")))
	require.NoError(t, pooled.Close())
	assert.Equal(t, []string{"entry", "return"}, links.detached)

	links = &recordedLinks{}
	linker := NewLinker()
	linker.addCloser(&recordedLink{links: links, name: "return"})
	linker.addCloser(&recordedLink{links: links, name: "entry"})
	require.NoError(t, linker.Close())
	assert.Equal(t, []string{"entry", "return"}, links.detached)
}

func TestUProbePoolSeparatesTheUProbes(t *testing.T) {
	pool := NewUProbePool()
	links := &recordedLinks{}
	group := pool.NewLinker("container").uprobeGroup
	exit, symbol, address, file, changed := readUProbe, readUProbe, readUProbe, readUProbe, readUProbe
	exit.enter = false
	symbol.symbol = "SSL_write"
	address.address = 8
	file.file.ino = 3
	// the copy overlayfs made of the file when it was modified
	changed.file.ctime.Nsec = 1
	for _, key := range []uprobeKey{readUProbe, exit, symbol, address, file, changed} {
		require.NoError(t, group.acquire(&key, links.attach(key.symbol)))
	}
	assert.Equal(t, 6, links.attached)
}

func TestUProbePoolKeepsNoFailedUProbe(t *testing.T) {
	pool := NewUProbePool()
	linker := pool.NewLinker("container")
	err := linker.uprobeGroup.acquire(&readUProbe, func() (io.Closer, error) { return nil, fmt.Errorf("cannot attach") })
	assert.EqualError(t, err, "cannot attach")
	assert.Empty(t, pool.probes)
	// asked again (the process registered again), it is attached
	links := &recordedLinks{}
	require.NoError(t, linker.uprobeGroup.acquire(&readUProbe, links.attach("read")))
	assert.Equal(t, 1, links.attached)
}

func TestIdentifyUProbeFile(t *testing.T) {
	dir := t.TempDir()
	library, alias, other := filepath.Join(dir, "libssl.so"), filepath.Join(dir, "alias.so"), filepath.Join(dir, "other.so")
	require.NoError(t, os.WriteFile(library, []byte("a"), 0o600))
	require.NoError(t, os.WriteFile(other, []byte("a"), 0o600))
	require.NoError(t, os.Symlink(library, alias))

	assert.Equal(t, identifyUProbeFile(library), identifyUProbeFile(alias), "one file by two paths")
	assert.NotEqual(t, identifyUProbeFile(library), identifyUProbeFile(other))
	assert.NotZero(t, identifyUProbeFile(library).ctime)
	absent := filepath.Join(dir, "absent.so")
	assert.Equal(t, uprobeFile{path: absent}, identifyUProbeFile(absent))
}
