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
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/apache/skywalking-rover/pkg/tools/btf"
)

// tlsRecorder stands in for the registration of the processes, which needs the BPF programs, and for the timers
type tlsRecorder struct {
	// what the collector did, in order, such as "register 1"
	done []string
	// what a registration answers
	found   bool
	failure error
	// hold, when set, is read by every registration before it returns
	hold chan struct{}
	// mapped stands in for the files the processes map
	mapped uint64
	// the processes waiting to be looked at again, and when
	retries []func()
	delays  []time.Duration
}

func newRecordedTLSCollector(r *tlsRecorder) *TLSCollector {
	c := NewTLSCollector()
	c.register = func(pid int32, _ *btf.Linker) (bool, error) {
		if r.hold != nil {
			<-r.hold
		}
		r.done = append(r.done, fmt.Sprintf("register %d", pid))
		return r.found, r.failure
	}
	c.forget = func(pid int32) {
		r.done = append(r.done, fmt.Sprintf("forget %d", pid))
	}
	c.container = func(int32) string { return "container" }
	c.mapped = func(int32) uint64 { return r.mapped }
	c.after = func(delay time.Duration, f func()) {
		r.delays = append(r.delays, delay)
		r.retries = append(r.retries, f)
	}
	return c
}

// handled returns once the collector handled the events it got so far
func (c *TLSCollector) handled() {
	done := make(chan struct{})
	c.enqueue(func() { close(done) })
	<-done
}

func TestTLSProcessesAreHandledInOrder(t *testing.T) {
	r := &tlsRecorder{found: true, hold: make(chan struct{})}
	c := newRecordedTLSCollector(r)
	// none of them waits for the registration, which is held: the process is removed, and the next one with its pid
	// reported, before the first has registered
	c.OnNewProcessMonitoring(1)
	c.OnNewProcessMonitoring(1)
	c.OnProcessRemoved(1)
	c.OnProcessRemoved(1)
	c.OnNewProcessMonitoring(1)
	c.OnNewProcessMonitoring(2)
	close(r.hold)
	c.handled()
	assert.Equal(t, []string{"register 1", "forget 1", "register 1", "register 2"}, r.done)
	assert.Len(t, c.processes, 2)

	c.Stop()
	assert.Empty(t, c.processes)
}

func TestTLSProcessThatFailedRegistersAgain(t *testing.T) {
	r := &tlsRecorder{failure: fmt.Errorf("the process is starting")}
	c := newRecordedTLSCollector(r)
	c.OnNewProcessMonitoring(1)
	c.handled()
	assert.Equal(t, []string{"register 1", "forget 1"}, r.done)
	assert.Empty(t, c.processes, "not kept")
	assert.Empty(t, r.retries)

	c.OnNewProcessMonitoring(1)
	c.handled()
	assert.Equal(t, []string{"register 1", "forget 1", "register 1", "forget 1"}, r.done)
}

func TestTLSLibraryLoadedAfterTheRegistrationIsRegistered(t *testing.T) {
	r := &tlsRecorder{}
	c := newRecordedTLSCollector(r)
	c.OnNewProcessMonitoring(1)
	c.handled()
	assert.Equal(t, []string{"register 1"}, r.done)
	assert.Len(t, c.processes, 1, "kept: it holds the uprobes of its container")

	// it maps the same files when it is looked at again: it does not register, which reads them all
	r.retries[0]()
	c.handled()
	assert.Equal(t, []string{"register 1"}, r.done)
	// it has loaded a library that is not a TLS one, then the TLS library
	r.mapped++
	r.retries[1]()
	c.handled()
	r.mapped++
	r.found = true
	r.retries[2]()
	c.handled()
	assert.Equal(t, []string{"register 1", "register 1", "register 1"}, r.done)
	assert.Equal(t, tlsRetryDelays[:3], r.delays, "registered, it is not looked at again")
}

func TestTLSProcessWithoutLibraryIsLookedAtAFewTimes(t *testing.T) {
	r := &tlsRecorder{}
	c := newRecordedTLSCollector(r)
	c.OnNewProcessMonitoring(1)
	c.handled()
	for i := 0; i < len(r.retries); i++ {
		// it maps other files every time, none of them a TLS library
		r.mapped++
		r.retries[i]()
		c.handled()
	}
	assert.Equal(t, tlsRetryDelays, r.delays)
	assert.Len(t, r.done, 1+len(tlsRetryDelays))
}

func TestTLSProcessRemovedDoesNotRegisterAgain(t *testing.T) {
	r := &tlsRecorder{}
	c := newRecordedTLSCollector(r)
	c.OnNewProcessMonitoring(1)
	c.OnProcessRemoved(1)
	// the next process with its pid
	c.OnNewProcessMonitoring(1)
	c.handled()
	assert.Equal(t, []string{"register 1", "forget 1", "register 1"}, r.done)

	// the first process is due to be looked at again; the files have changed, so that only its removal keeps it from
	// registering
	r.mapped++
	r.retries[0]()
	c.handled()
	assert.Len(t, r.done, 3)
	assert.Len(t, r.retries, 2, "not asked again either")

	c.Stop()
	r.retries[1]()
	c.handled()
	assert.Len(t, r.done, 3)
}

func TestContainerAndMappedFilesOfProcess(t *testing.T) {
	if _, err := os.Stat("/proc/self/ns/mnt"); err != nil {
		t.Skip("no /proc to read")
	}
	own := containerOfProcess(int32(os.Getpid()))
	assert.Contains(t, own, "mnt:")
	assert.Equal(t, own, containerOfProcess(int32(os.Getppid())), "of the same container")
	assert.Equal(t, "pid:0", containerOfProcess(0), "a process that is gone")

	mapped := mappedFiles(int32(os.Getpid()))
	assert.NotZero(t, mapped)
	assert.Equal(t, mapped, mappedFiles(int32(os.Getpid())))
	assert.NotEqual(t, mapped, mappedFiles(int32(os.Getppid())), "another program")
	assert.Zero(t, mappedFiles(0))
}
