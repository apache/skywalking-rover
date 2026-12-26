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
	"io"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/hashicorp/go-multierror"
	"golang.org/x/sys/unix"
)

// UProbePool shares the uprobes of the linkers it creates. The kernel attaches a uprobe to a file, not to a process: it
// fires in every process that maps the file. So the processes that load the same library need one uprobe per function,
// and a second one only runs the BPF program twice per call.
//
// The linkers of a group hold their uprobes together: what one of them asked for stays attached until the last of them
// is closed. A process that maps the file is then traced by the uprobes of its group before its own linker asked for
// them, and when it never does.
type UProbePool struct {
	mutex  sync.Mutex
	probes map[uprobeKey]*pooledUProbe
	groups map[string]*uprobeGroup
}

type uprobeGroup struct {
	pool    *UProbePool
	name    string
	linkers int
	// held are the uprobes the linkers asked for, each once, in that order
	held []uprobeKey
}

// uprobeFile is the identity of a file. The path is not one: the same library is /proc/<pid>/root/... of every process
// that loads it. The inode cannot be reused while a uprobe is attached, the uprobe holds it. The change time tells the
// copy overlayfs makes of a file that is modified (a chown is enough): it keeps the device and the inode number, but
// it is another inode to the kernel, without the uprobes of the first.
type uprobeFile struct {
	dev, ino uint64
	ctime    unix.Timespec
	// path is only set when the file could not be identified, such a file is not shared
	path string
}

type uprobeKey struct {
	file    uprobeFile
	symbol  string
	enter   bool
	address uint64
	program *ebpf.Program
}

type pooledUProbe struct {
	link io.Closer
	// groups is how many groups hold it
	groups int
}

func NewUProbePool() *UProbePool {
	return &UProbePool{probes: make(map[uprobeKey]*pooledUProbe), groups: make(map[string]*uprobeGroup)}
}

// NewLinker creates a linker that holds its uprobes with the other linkers of the group, such as those of the
// processes of a container. The uprobes are shared between the groups: one is attached when the first group asks for
// it, and detached when the last group holding it has no linker left.
func (p *UProbePool) NewLinker(group string) *Linker {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	g := p.groups[group]
	if g == nil {
		g = &uprobeGroup{pool: p, name: group}
		p.groups[group] = g
	}
	g.linkers++
	linker := NewLinker()
	linker.uprobeGroup = g
	return linker
}

// acquire has the group hold the uprobe, attached when no group holds it yet
func (g *uprobeGroup) acquire(key *uprobeKey, attach func() (io.Closer, error)) error {
	p := g.pool
	p.mutex.Lock()
	defer p.mutex.Unlock()
	// a group holds the few uprobes of the TLS libraries of a container
	if slices.Contains(g.held, *key) {
		return nil
	}
	probe := p.probes[*key]
	if probe == nil {
		lk, err := attach()
		if err != nil {
			return err
		}
		probe = &pooledUProbe{link: lk}
		p.probes[*key] = probe
	}
	probe.groups++
	g.held = append(g.held, *key)
	return nil
}

// leave is called once by every linker of the group: the last one releases the uprobes of the group
func (g *uprobeGroup) leave() error {
	p := g.pool
	p.mutex.Lock()
	g.linkers--
	var detached []io.Closer
	if g.linkers == 0 {
		delete(p.groups, g.name)
		// the last asked for first, as Linker.Close does: an entry uprobe before the return uprobe of its function
		for _, key := range slices.Backward(g.held) {
			probe := p.probes[key]
			probe.groups--
			if probe.groups == 0 {
				delete(p.probes, key)
				detached = append(detached, probe.link)
			}
		}
		g.held = nil
	}
	p.mutex.Unlock()
	// detached without the lock, as it waits for the kernel: a group asking for the uprobe meanwhile attaches its own
	var err error
	for _, lk := range detached {
		if e := lk.Close(); e != nil {
			err = multierror.Append(err, e)
		}
	}
	return err
}

func identifyUProbeFile(path string) uprobeFile {
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		return uprobeFile{path: path}
	}
	return uprobeFile{dev: uint64(stat.Dev), ino: stat.Ino, ctime: stat.Ctim} //nolint:unconvert // Dev is not an uint64 on every platform
}
