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

package ssl

import (
	"fmt"
	"strings"

	"github.com/apache/skywalking-rover/pkg/logger"
	"github.com/apache/skywalking-rover/pkg/tools/btf"
	"github.com/apache/skywalking-rover/pkg/tools/path"
	"github.com/apache/skywalking-rover/pkg/tools/process"
	"github.com/apache/skywalking-rover/pkg/tools/profiling"
)

// handler registers a TLS library of the process: false when the process has none, an error when it could not. The
// errors of the links it made are those the linker got meanwhile, which Execute tells
type handler func() (bool, error)

type namedHandler struct {
	name    string
	handler handler
}

var log = logger.GetLogger("tools", "ssl")

type Register struct {
	pid    int
	linker *btf.Linker

	handlers []namedHandler
	modules  []*profiling.Module
	// registered is how many TLS libraries the last Execute registered
	registered int
}

func NewSSLRegister(pid int, linker *btf.Linker) *Register {
	return &Register{
		pid:    pid,
		linker: linker,
	}
}

func (r *Register) Execute() error {
	modules, err := process.Modules(int32(r.pid))
	if err != nil {
		return fmt.Errorf("read process modules error: %v, error: %v", r.pid, err)
	}
	r.modules = modules

	// every handler runs, in the order they were added: the failure of one (an OpenSSL release it does not support)
	// does not skip the others. A handler fails with its error or with those of the links it made, not with those the
	// linker shared by the processes got before
	count := 0
	defer func() { r.registered = count }()
	var failures []string
	for _, h := range r.handlers {
		linkErrors := r.linkErrorCount()
		b, err := h.handler()
		if err == nil {
			err = r.linkErrorsSince(linkErrors)
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", h.name, err))
			continue
		}
		if b {
			count++
			log.Debugf("success add register to process, pid: %d, name: %s", r.pid, h.name)
		}
	}
	if len(failures) > 0 {
		failure := fmt.Errorf("register SSL failure, pid: %d, error: %s", r.pid, strings.Join(failures, "; "))
		if count == 0 {
			return failure
		}
		// what registered traces the process: the caller keeps it, rather than dropping it or registering it again
		log.Warnf("%v, the other TLS libraries of the process are registered", failure)
		return nil
	}
	if count == 0 {
		log.Debugf("cannot find any SSL register for process: %d", r.pid)
	}
	return nil
}

// Registered is how many TLS libraries Execute registered. None, without an error, is a process that has no TLS
// library, or not yet: it may load one later, or be the script that starts the server with an exec.
func (r *Register) Registered() int {
	return r.registered
}

func (r *Register) linkErrorCount() int {
	if r.linker == nil {
		return 0
	}
	return r.linker.ErrorCount()
}

func (r *Register) linkErrorsSince(count int) error {
	if r.linker == nil {
		return nil
	}
	return r.linker.ErrorsSince(count)
}

func (r *Register) addHandler(name string, h handler) {
	r.handlers = append(r.handlers, namedHandler{name: name, handler: h})
}

func (r *Register) findModules(names ...string) (map[string]*profiling.Module, error) {
	result := make(map[string]*profiling.Module)
	for _, mod := range r.modules {
		for _, modName := range names {
			if strings.Contains(mod.Name, modName) {
				if !path.Exists(mod.Path) {
					return nil, fmt.Errorf("the module path does not exist, path: %s", mod.Path)
				}
				result[modName] = mod
			}
		}
	}
	return result, nil
}

func (r *Register) SearchSymbol(verify stringVerify, values ...string) *profiling.Symbol {
	return r.searchSymbolInModules(r.modules, verify, values...)
}

func (r *Register) searchSymbolInModules(modules []*profiling.Module, verify stringVerify, values ...string) *profiling.Symbol {
	list := r.searchSymbolListInModules(modules, verify, values...)
	if len(list) > 0 {
		return list[0]
	}
	return nil
}

func (r *Register) searchSymbolListInModules(modules []*profiling.Module, verify stringVerify, values ...string) []*profiling.Symbol {
	var result []*profiling.Symbol
	for _, mod := range modules {
		for _, s := range mod.Symbols {
			for _, validator := range values {
				if verify(s.Name, validator) {
					result = append(result, s)
				}
			}
		}
	}
	return result
}

func (r *Register) searchSymbolNames(modules []*profiling.Module, verify stringVerify, values ...string) []string {
	list := r.searchSymbolList(modules, verify, values...)
	if len(list) > 0 {
		result := make([]string, 0)
		for _, i := range list {
			result = append(result, i.Name)
		}
		return result
	}
	return nil
}

func (r *Register) searchSymbolList(modules []*profiling.Module, verify stringVerify, values ...string) []*profiling.Symbol {
	var result []*profiling.Symbol
	for _, mod := range modules {
		for _, s := range mod.Symbols {
			for _, validator := range values {
				if verify(s.Name, validator) {
					result = append(result, s)
				}
			}
		}
	}
	return result
}

type stringVerify func(a, b string) bool
