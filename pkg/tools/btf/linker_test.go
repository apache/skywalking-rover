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
	"os"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/hashicorp/go-multierror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apache/skywalking-rover/pkg/tools/elf"
)

func TestErrorsSince(t *testing.T) {
	linker := NewLinker()
	assert.Equal(t, 0, linker.ErrorCount())
	assert.NoError(t, linker.ErrorsSince(0))

	linker.AppendError(fmt.Errorf("before"))
	count := linker.ErrorCount()
	assert.Equal(t, 1, count)
	assert.NoError(t, linker.ErrorsSince(count), "none since")

	linker.AppendError(fmt.Errorf("first"))
	linker.AppendError(fmt.Errorf("second"))
	var since *multierror.Error
	assert.ErrorAs(t, linker.ErrorsSince(count), &since)
	assert.Equal(t, []error{fmt.Errorf("first"), fmt.Errorf("second")}, since.Errors)
	// the linker keeps every error
	assert.Equal(t, 3, linker.ErrorCount())
}

// an entry probe keeps the arguments of a call for its return probe: it is not attached when its return probe could not be
func TestAddLinkSkipsTheEntryWithoutItsReturn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the uprobes are of ELF files")
	}
	self, err := os.Executable()
	require.NoError(t, err)
	elfFile, err := elf.NewFile(self)
	require.NoError(t, err)
	defer elfFile.Close()
	// a program that is not a kprobe one cannot be attached, which fails before any privilege is needed
	notProbe := &ebpf.Program{}

	tests := []struct {
		name string
		add  func(u *UProbeExeFile)
	}{
		{"C function", func(u *UProbeExeFile) { u.AddLink("main.main", notProbe, notProbe) }},
		{"C functions", func(u *UProbeExeFile) { u.AddLinkWithSymbols([]string{"main.main"}, notProbe, notProbe) }},
		{"Go function", func(u *UProbeExeFile) { u.AddGoLink("no.such.function", notProbe, notProbe, elfFile) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			linker := NewLinker()
			defer linker.Close()
			exe := linker.OpenUProbeExeFile(self)
			require.True(t, exe.Found())
			tt.add(exe)
			// only the return probe was tried
			assert.Equal(t, 1, linker.ErrorCount())
			assert.ErrorContains(t, linker.HasError(), "type: exit")
		})
	}
}
