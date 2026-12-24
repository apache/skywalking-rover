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
	"errors"
	"sync"

	"github.com/apache/skywalking-rover/pkg/accesslog/common"
	"github.com/apache/skywalking-rover/pkg/logger"
	"github.com/apache/skywalking-rover/pkg/module"
	"github.com/apache/skywalking-rover/pkg/tools/btf"
	"github.com/apache/skywalking-rover/pkg/tools/ssl"

	"github.com/cilium/ebpf"
)

var tlsLog = logger.GetLogger("access_log", "collector", "tls")

var tlsCollectInstance = NewTLSCollector()

// TLSCollector attaches the uprobes that read the TLS data of the monitored processes. Every process has a linker of its
// own, closed when the process is removed; the linkers share the uprobes of the files their processes have in common.
type TLSCollector struct {
	context *common.AccessLogContext
	uprobes *btf.UProbePool

	processes map[int32]*tlsProcess
	// mutex protects the processes and their state. It is never held while a process registers, which reads its files.
	mutex sync.Mutex
	// registerMutex lets one process register at a time
	registerMutex sync.Mutex

	// what registering a process does, and what forgets the data kept by its pid
	register func(pid int32, linker *btf.Linker) error
	forget   func(pid int32)
}

type tlsProcess struct {
	linker *btf.Linker
	// registering is set while the process registers: when it is removed meanwhile, the registration releases it
	registering bool
	removed     bool
}

func NewTLSCollector() *TLSCollector {
	c := &TLSCollector{
		uprobes:   btf.NewUProbePool(),
		processes: make(map[int32]*tlsProcess),
	}
	c.register = c.registerProcess
	c.forget = c.forgetProcess
	return c
}

func (c *TLSCollector) Start(_ *module.Manager, context *common.AccessLogContext) error {
	c.context = context
	context.ConnectionMgr.AddProcessListener(c)
	return nil
}

func (c *TLSCollector) Stop() {
	c.mutex.Lock()
	var idle []*tlsProcess
	for pid, process := range c.processes {
		process.removed = true
		if !process.registering {
			idle = append(idle, process)
		}
		delete(c.processes, pid)
	}
	c.mutex.Unlock()
	for _, process := range idle {
		closeTLSLinker(process)
	}
}

func (c *TLSCollector) OnNewProcessMonitoring(pid int32) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if _, ok := c.processes[pid]; ok {
		return
	}
	// kept before it registers, so that its removal is seen even when it comes first: a short-lived process may be
	// gone by then
	process := &tlsProcess{linker: c.uprobes.NewLinker()}
	c.processes[pid] = process
	go c.addProcess(pid, process)
}

func (c *TLSCollector) addProcess(pid int32, process *tlsProcess) {
	c.registerMutex.Lock()
	defer c.registerMutex.Unlock()

	c.mutex.Lock()
	if process.removed {
		c.mutex.Unlock()
		return
	}
	process.registering = true
	c.mutex.Unlock()

	err := c.register(pid, process.linker)
	if err != nil {
		tlsLog.Errorf("register TLS failure, pid: %d, error: %v", pid, err)
	}

	c.mutex.Lock()
	process.registering = false
	if err != nil && !process.removed {
		// not kept, so that it registers again when it is reported again
		process.removed = true
		delete(c.processes, pid)
	}
	release := process.removed
	c.mutex.Unlock()
	if release {
		// before the next registration, which may be of another process with the same pid
		c.forget(pid)
		closeTLSLinker(process)
	}
}

func (c *TLSCollector) OnProcessRemoved(pid int32) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	process := c.processes[pid]
	if process == nil {
		return
	}
	delete(c.processes, pid)
	process.removed = true
	if process.registering {
		return
	}
	// forgotten before the pid can be reported again, detached later as it waits for the kernel
	c.forget(pid)
	go closeTLSLinker(process)
}

func (c *TLSCollector) registerProcess(pid int32, linker *btf.Linker) error {
	register := ssl.NewSSLRegister(int(pid), linker)

	register.OpenSSL(c.context.BPF.OpensslSymaddrMap, c.context.BPF.OpensslWrite, c.context.BPF.OpensslWriteRet,
		c.context.BPF.OpensslRead, c.context.BPF.OpensslReadRet)

	register.Envoy(nil, c.context.BPF.OpensslWrite, c.context.BPF.OpensslWriteRet,
		c.context.BPF.OpensslRead, c.context.BPF.OpensslReadRet)

	register.GoTLS(c.context.BPF.GoTlsArgsSymaddrMap, c.context.BPF.GoTlsWrite, c.context.BPF.GoTlsWriteRet,
		c.context.BPF.GoTlsRead, c.context.BPF.GoTlsReadRet)

	register.Node(nil, c.context.BPF.NodeTlsSymaddrMap, c.context.BPF.OpensslWrite, c.context.BPF.OpensslWriteRet,
		c.context.BPF.OpensslRead, c.context.BPF.OpensslReadRet, c.context.BPF.NodeTlsRetSsl, c.context.BPF.NodeTlsWrap, c.context.BPF.NodeTlsWrapRet)

	return register.Execute()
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

func closeTLSLinker(process *tlsProcess) {
	if err := process.linker.Close(); err != nil {
		tlsLog.Warnf("close linker failure, error: %v", err)
	}
}
