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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/apache/skywalking-rover/pkg/tools/btf"
)

// tlsRecorder stands in for the registration of the processes, which needs the BPF programs
type tlsRecorder struct {
	mutex      sync.Mutex
	registered []int32
	forgotten  []int32
	failure    error
	// started and proceed hold a registration in progress, when set
	started, proceed chan struct{}
}

func newRecordedTLSCollector(r *tlsRecorder) *TLSCollector {
	c := NewTLSCollector()
	c.register = func(pid int32, _ *btf.Linker) error {
		if r.started != nil {
			r.started <- struct{}{}
			<-r.proceed
		}
		r.mutex.Lock()
		defer r.mutex.Unlock()
		r.registered = append(r.registered, pid)
		return r.failure
	}
	c.forget = func(pid int32) {
		r.mutex.Lock()
		defer r.mutex.Unlock()
		r.forgotten = append(r.forgotten, pid)
	}
	return c
}

func (r *tlsRecorder) counts() (registered, forgotten int) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return len(r.registered), len(r.forgotten)
}

func (c *TLSCollector) processCount() int {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return len(c.processes)
}

func (c *TLSCollector) isRegistering(pid int32) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.processes[pid].registering
}

func eventually(t *testing.T, condition func() bool, message string) {
	t.Helper()
	assert.Eventually(t, condition, 5*time.Second, time.Millisecond, message)
}

func TestTLSProcessIsReleasedWhenRemoved(t *testing.T) {
	r := &tlsRecorder{}
	c := newRecordedTLSCollector(r)
	c.OnNewProcessMonitoring(1)
	c.OnNewProcessMonitoring(1)
	eventually(t, func() bool { registered, _ := r.counts(); return registered == 1 }, "registered")
	eventually(t, func() bool { return !c.isRegistering(1) }, "the registration is done")
	c.OnProcessRemoved(1)
	c.OnProcessRemoved(1)
	registered, forgotten := r.counts()
	assert.Equal(t, 1, registered, "a process registers once")
	assert.Equal(t, 1, forgotten, "a process is released once")
	assert.Equal(t, 0, c.processCount())

	// another process with the same pid
	c.OnNewProcessMonitoring(1)
	eventually(t, func() bool { registered, _ := r.counts(); return registered == 2 }, "registered again")
}

func TestTLSProcessRemovedWhileItRegistersIsReleased(t *testing.T) {
	r := &tlsRecorder{started: make(chan struct{}), proceed: make(chan struct{})}
	c := newRecordedTLSCollector(r)
	c.OnNewProcessMonitoring(1)
	<-r.started
	// not blocked by the registration, nor released before it is done
	c.OnProcessRemoved(1)
	_, forgotten := r.counts()
	assert.Equal(t, 0, forgotten)
	r.proceed <- struct{}{}
	eventually(t, func() bool { _, forgotten := r.counts(); return forgotten == 1 }, "released by its registration")
	assert.Equal(t, 0, c.processCount())
}

func TestTLSProcessRemovedBeforeItRegistersIsNotRegistered(t *testing.T) {
	r := &tlsRecorder{}
	c := newRecordedTLSCollector(r)
	c.registerMutex.Lock()
	c.OnNewProcessMonitoring(1)
	c.OnProcessRemoved(1)
	c.registerMutex.Unlock()
	// registrations run in no particular order: this one having run does not tell that the first did
	c.OnNewProcessMonitoring(2)
	eventually(t, func() bool { registered, _ := r.counts(); return registered == 1 }, "registered")
	time.Sleep(20 * time.Millisecond)
	r.mutex.Lock()
	defer r.mutex.Unlock()
	assert.Equal(t, []int32{2}, r.registered)
}

func TestTLSProcessThatFailedRegistersAgain(t *testing.T) {
	r := &tlsRecorder{failure: fmt.Errorf("the process is starting")}
	c := newRecordedTLSCollector(r)
	c.OnNewProcessMonitoring(1)
	eventually(t, func() bool { return c.processCount() == 0 }, "not kept")
	eventually(t, func() bool { _, forgotten := r.counts(); return forgotten == 1 }, "released")
	c.OnNewProcessMonitoring(1)
	eventually(t, func() bool { registered, _ := r.counts(); return registered == 2 }, "registered again")
}
