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

package collector

import (
	"bufio"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/apache/skywalking-rover/pkg/accesslog/common"
	"github.com/apache/skywalking-rover/pkg/logger"
	"github.com/apache/skywalking-rover/pkg/module"
	"github.com/apache/skywalking-rover/pkg/tools/btf"
	"github.com/apache/skywalking-rover/pkg/tools/host"
	"github.com/apache/skywalking-rover/pkg/tools/ssl"

	"github.com/cilium/ebpf"
)

var tlsLog = logger.GetLogger("access_log", "collector", "tls")

var tlsCollectInstance = NewTLSCollector()

// tlsRetryDelays are when a process in which no TLS library was found, or that failed to register, is looked at again,
// each after the one before: it may load the library later, or be the script that starts the server with an exec. It
// registers again when the files it maps have changed.
var tlsRetryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute}

// TLSCollector attaches the uprobes that read the TLS data of the monitored processes. A process holds them with a
// linker of its own, closed when the process is removed. The processes of a container hold them together, those
// without TLS library and those that failed to register too: a uprobe stays until the last of them is removed, so the
// next process of the container is traced before it registers.
type TLSCollector struct {
	context *common.AccessLogContext
	uprobes *btf.UProbePool

	// the events of the processes are handled one at a time, in the order they came: a process is released after it
	// registered, and before the next process with its pid registers
	mutex    sync.Mutex
	pending  []func()
	handling bool
	// processes is only used by the events, so it needs no lock
	processes map[int32]*tlsProcess

	// replaced by the tests
	register  func(pid int32, linker *btf.Linker) (found bool, err error)
	forget    func(pid int32)
	mapped    func(pid int32) uint64
	container func(pid int32) string
	after     func(delay time.Duration, f func())
}

type tlsProcess struct {
	linker *btf.Linker
	// mapped digests the files it mapped when it registered, retries is how many times it was looked at again
	mapped  uint64
	retries int
}

func NewTLSCollector() *TLSCollector {
	c := &TLSCollector{
		uprobes:   btf.NewUProbePool(),
		processes: make(map[int32]*tlsProcess),
		container: containerOfProcess,
		mapped:    mappedFiles,
		after:     func(delay time.Duration, f func()) { time.AfterFunc(delay, f) },
	}
	c.register = c.registerLibraries
	c.forget = c.forgetProcess
	return c
}

func (c *TLSCollector) Start(_ *module.Manager, context *common.AccessLogContext) error {
	c.context = context
	context.ConnectionMgr.AddProcessListener(c)
	return nil
}

func (c *TLSCollector) Stop() {
	done := make(chan struct{})
	c.enqueue(func() {
		for pid, process := range c.processes {
			delete(c.processes, pid)
			closeTLSLinker(process)
		}
		close(done)
	})
	<-done
}

func (c *TLSCollector) OnNewProcessMonitoring(pid int32) {
	c.enqueue(func() { c.addProcess(pid) })
}

func (c *TLSCollector) OnProcessRemoved(pid int32) {
	c.enqueue(func() { c.removeProcess(pid) })
}

// enqueue never blocks: the caller holds the lock of the connection manager
func (c *TLSCollector) enqueue(event func()) {
	c.mutex.Lock()
	c.pending = append(c.pending, event)
	start := !c.handling
	c.handling = true
	c.mutex.Unlock()
	if start {
		go c.handleEvents()
	}
}

func (c *TLSCollector) handleEvents() {
	for {
		c.mutex.Lock()
		if len(c.pending) == 0 {
			c.pending, c.handling = nil, false
			c.mutex.Unlock()
			return
		}
		event := c.pending[0]
		c.pending[0] = nil
		c.pending = c.pending[1:]
		c.mutex.Unlock()
		event()
	}
}

func (c *TLSCollector) addProcess(pid int32) {
	if c.processes[pid] != nil {
		return
	}
	process := &tlsProcess{linker: c.uprobes.NewLinker(c.container(pid))}
	c.processes[pid] = process
	c.registerProcess(pid, process)
}

func (c *TLSCollector) registerProcess(pid int32, process *tlsProcess) {
	// read before it registers: what it maps meanwhile is a change the next time
	process.mapped = c.mapped(pid)
	found, err := c.register(pid, process.linker)
	if err != nil {
		tlsLog.Errorf("register TLS failure, pid: %d, error: %v", pid, err)
		// kept in its container, without the offsets it may have set: it is looked at again as one without a library
		c.forget(pid)
	}
	if err != nil || !found {
		c.registerLater(pid, process)
	}
}

// registerLater looks again, a few times, at a process in which no TLS library was found, or that failed to register.
// Registering reads the symbols of every file the process maps, so it only does when those files have changed: a
// failure that lasts is not repeated. Nor is the one of a process that is gone, which is removed soon.
func (c *TLSCollector) registerLater(pid int32, process *tlsProcess) {
	if process.retries == len(tlsRetryDelays) {
		return
	}
	delay := tlsRetryDelays[process.retries]
	process.retries++
	c.after(delay, func() {
		c.enqueue(func() {
			if c.processes[pid] != process {
				// removed meanwhile, and not the next process with its pid
				return
			}
			if mapped := c.mapped(pid); mapped != 0 && mapped != process.mapped {
				c.registerProcess(pid, process)
				return
			}
			c.registerLater(pid, process)
		})
	})
}

func (c *TLSCollector) removeProcess(pid int32) {
	process := c.processes[pid]
	if process == nil {
		return
	}
	delete(c.processes, pid)
	c.forget(pid)
	// aside, as the kernel takes tens of milliseconds to detach a uprobe: the next events do not wait for it
	go closeTLSLinker(process)
}

// registerLibraries attaches the uprobes of the TLS libraries of the process: false when it has none
func (c *TLSCollector) registerLibraries(pid int32, linker *btf.Linker) (bool, error) {
	register := ssl.NewSSLRegister(int(pid), linker)

	register.OpenSSL(c.context.BPF.OpensslSymaddrMap, c.context.BPF.OpensslWrite, c.context.BPF.OpensslWriteRet,
		c.context.BPF.OpensslRead, c.context.BPF.OpensslReadRet)

	register.Envoy(nil, c.context.BPF.OpensslWrite, c.context.BPF.OpensslWriteRet, c.context.BPF.OpensslRead,
		c.context.BPF.OpensslReadRet)

	register.GoTLS(c.context.BPF.GoTlsArgsSymaddrMap, c.context.BPF.GoTlsWrite, c.context.BPF.GoTlsWriteRet,
		c.context.BPF.GoTlsRead, c.context.BPF.GoTlsReadRet)

	register.Node(nil, c.context.BPF.NodeTlsSymaddrMap, c.context.BPF.OpensslWrite, c.context.BPF.OpensslWriteRet,
		c.context.BPF.OpensslRead, c.context.BPF.OpensslReadRet, c.context.BPF.NodeTlsRetSsl, c.context.BPF.NodeTlsWrap, c.context.BPF.NodeTlsWrapRet)

	err := register.Execute()
	return register.Registered() > 0, err
}

// forgetProcess deletes the offsets kept by the pid: they are not those of the next process with this pid, and the maps
// are full once enough processes were monitored
func (c *TLSCollector) forgetProcess(pid int32) {
	for _, m := range []*ebpf.Map{c.context.BPF.OpensslSymaddrMap, c.context.BPF.GoTlsArgsSymaddrMap, c.context.BPF.NodeTlsSymaddrMap} {
		if err := m.Delete(uint32(pid)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			tlsLog.Warnf("delete the TLS offsets failure, pid: %d, error: %v", pid, err)
		}
	}
}

// containerOfProcess identifies the container of the process by its mount namespace, which the processes of a
// container share. A process whose namespace cannot be read (it is gone) is taken as a container of its own.
func containerOfProcess(pid int32) string {
	namespace, err := os.Readlink(host.GetHostProcInHost(fmt.Sprintf("%d/ns/mnt", pid)))
	if err != nil {
		return fmt.Sprintf("pid:%d", pid)
	}
	return namespace
}

// mappedFiles digests the files the process maps as code, those a registration reads: it changes when the process
// loads a library or runs another program. 0 when they cannot be read (the process is gone).
func mappedFiles(pid int32) uint64 {
	maps, err := os.Open(host.GetHostProcInHost(fmt.Sprintf("%d/maps", pid)))
	if err != nil {
		return 0
	}
	defer maps.Close()
	digest := fnv.New64a()
	scanner := bufio.NewScanner(maps)
	for scanner.Scan() {
		// address, permissions, offset, device, inode, path
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 || !strings.Contains(fields[1], "x") || !strings.HasPrefix(fields[5], "/") {
			continue
		}
		for _, field := range fields[3:] {
			_, _ = digest.Write([]byte(field))
		}
	}
	return digest.Sum64()
}

func closeTLSLinker(process *tlsProcess) {
	if err := process.linker.Close(); err != nil {
		tlsLog.Warnf("close linker failure, error: %v", err)
	}
}
