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
	"os"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
)

// UProbePool shares the uprobes of the linkers it creates. The kernel attaches a uprobe to a file, not to a process: it
// fires in every process that maps the file. So the processes that load the same library need one uprobe per function,
// and a second one only runs the BPF program twice per call. A linker of the pool holds a reference to the uprobes it
// asked for, and a uprobe is detached when the last linker holding it is closed.
type UProbePool struct {
	mutex  sync.Mutex
	probes map[uprobeKey]*pooledUProbe
}

// uprobeFile is the identity of a file. The path is not one: the same library is /proc/<pid>/root/... of every process
// that loads it. The inode cannot be reused while a uprobe is attached, the uprobe holds it.
type uprobeFile struct {
	dev, ino uint64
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
	link       io.Closer
	references int
}

func NewUProbePool() *UProbePool {
	return &UProbePool{probes: make(map[uprobeKey]*pooledUProbe)}
}

// NewLinker creates a linker whose uprobes are shared with the other linkers of the pool
func (p *UProbePool) NewLinker() *Linker {
	linker := NewLinker()
	linker.uprobePool = p
	return linker
}

// Size is how many uprobes are attached
func (p *UProbePool) Size() int {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return len(p.probes)
}

// acquire gives a reference to the uprobe, attached when no linker holds it yet. Closing the reference releases it.
func (p *UProbePool) acquire(key uprobeKey, attach func() (io.Closer, error)) (io.Closer, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	probe := p.probes[key]
	if probe == nil {
		lk, err := attach()
		if err != nil {
			return nil, err
		}
		probe = &pooledUProbe{link: lk}
		p.probes[key] = probe
	}
	probe.references++
	return &uprobeReference{pool: p, key: key, probe: probe}, nil
}

func (p *UProbePool) release(key uprobeKey, probe *pooledUProbe) error {
	p.mutex.Lock()
	probe.references--
	last := probe.references == 0
	if last {
		delete(p.probes, key)
	}
	p.mutex.Unlock()
	if !last {
		return nil
	}
	// detached without the lock, as it waits for the kernel: a linker asking for the uprobe meanwhile attaches its own
	return probe.link.Close()
}

type uprobeReference struct {
	pool  *UProbePool
	key   uprobeKey
	probe *pooledUProbe
	once  sync.Once
}

func (r *uprobeReference) Close() (err error) {
	r.once.Do(func() {
		err = r.pool.release(r.key, r.probe)
	})
	return err
}

func identifyUProbeFile(path string) uprobeFile {
	stat, err := os.Stat(path)
	if err != nil {
		return uprobeFile{path: path}
	}
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		return uprobeFile{path: path}
	}
	return uprobeFile{dev: uint64(sys.Dev), ino: sys.Ino} //nolint:unconvert // Dev is not an uint64 on every platform
}
