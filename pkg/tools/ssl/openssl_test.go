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
	"debug/elf"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	gomonkey "github.com/agiledragon/gomonkey/v2"
	"github.com/stretchr/testify/assert"

	"github.com/apache/skywalking-rover/pkg/tools/btf"
	"github.com/apache/skywalking-rover/pkg/tools/profiling"
	"github.com/apache/skywalking-rover/pkg/tools/version"
)

func TestBuildSSLSymAddrConfig(t *testing.T) {
	mockOutput := func(out string) *exec.Cmd {
		return exec.Command("echo", out)
	}
	register := NewSSLRegister(0, nil)
	stubOpenSSLELF(t, map[string]*openSSLELF{"/test": {class: elf.ELFCLASS64}})

	result := `%s:%d: OpenSSL internal error: %s
OpenSSL 1.0.2o  31 Mar 2020
OpenSSL X9.42 DH method`
	patches := gomonkey.ApplyFuncReturn(exec.Command, mockOutput(result))
	t.Cleanup(func() {
		patches.Reset()
	})

	conf, err := register.buildOpenSSLSymAddrConfig("/test", true)
	assert.Nil(t, err)
	assert.Equal(t, uint32(16), conf.BIOReadOffset)
	assert.Equal(t, uint32(24), conf.BIOWriteOffset)
	assert.Equal(t, uint32(40), conf.FDOffset)

	patches.Reset()
	result = `%s:%d: OpenSSL internal error: %s
OpenSSL 1.1.1f  31 Mar 2020
OpenSSL X9.42 DH method`
	patches = gomonkey.ApplyFuncReturn(exec.Command, mockOutput(result))
	conf, err = register.buildOpenSSLSymAddrConfig("/test", true)
	assert.Nil(t, err)
	assert.Equal(t, uint32(16), conf.BIOReadOffset)
	assert.Equal(t, uint32(24), conf.BIOWriteOffset)
	assert.Equal(t, uint32(48), conf.FDOffset)

	// should same with 1.1.1, which from the NodeJS build-in version of OpenSSL
	patches.Reset()
	result = `OpenSSL 1.1.1q+quic  5 Jul 2022`
	patches = gomonkey.ApplyFuncReturn(exec.Command, mockOutput(result))
	conf, err = register.buildOpenSSLSymAddrConfig("/test", true)
	assert.Nil(t, err)
	assert.Equal(t, uint32(16), conf.BIOReadOffset)
	assert.Equal(t, uint32(24), conf.BIOWriteOffset)
	assert.Equal(t, uint32(48), conf.FDOffset)

	patches.Reset()
	result = `%s:%d: OpenSSL internal error: %s
OpenSSL 3.0.3 3 May 2022
OpenSSL RSA method`
	patches = gomonkey.ApplyFuncReturn(exec.Command, mockOutput(result))
	conf, err = register.buildOpenSSLSymAddrConfig("/test", true)
	assert.Nil(t, err)
	assert.Equal(t, uint32(16), conf.BIOReadOffset)
	assert.Equal(t, uint32(24), conf.BIOWriteOffset)
	assert.Equal(t, uint32(56), conf.FDOffset)
}

// TestFindOpenSSLSymAddrConfig pins the layout of every release that changed it: the offsets are those measured from
// the OpenSSL sources (scripts/check/openssl/offsets.sh), written out so a slip in the table shows
func TestFindOpenSSLSymAddrConfig(t *testing.T) {
	legacy := &OpenSSLSymbolAddresses{BIOReadOffset: 16, BIOWriteOffset: 24, FDOffset: 40, RoleOffset: 72}
	v111 := &OpenSSLSymbolAddresses{BIOReadOffset: 16, BIOWriteOffset: 24, FDOffset: 48, RoleOffset: 56}
	v30 := &OpenSSLSymbolAddresses{BIOReadOffset: 16, BIOWriteOffset: 24, FDOffset: 56, RoleOffset: 56}
	connection := &OpenSSLSymbolAddresses{BIOReadOffset: 72, BIOWriteOffset: 80, FDOffset: 56, RoleOffset: 112,
		CheckSSLType: 1, SSLTypeOffset: 0}
	userSSL := &OpenSSLSymbolAddresses{BIOReadOffset: 80, BIOWriteOffset: 88, FDOffset: 56, RoleOffset: 120,
		CheckSSLType: 1, SSLTypeOffset: 0}
	tests := []struct {
		libcryptoStrings string
		want             *OpenSSLSymbolAddresses
	}{
		{"OpenSSL 1.0.2o  27 Mar 2018", legacy},
		{"OpenSSL 1.1.0l  10 Sep 2019", legacy},
		{"OpenSSL 1.1.1f  31 Mar 2020", v111},
		{"OpenSSL 1.1.1q+quic  5 Jul 2022", v111},
		{"OpenSSL 3.0.0 7 sep 2021", v30},
		{"OpenSSL 3.0.17 1 Jul 2025", v30},
		{"OpenSSL 3.1.8 11 Feb 2025", v30},
		{"OpenSSL 3.2.0 23 Nov 2023", connection},
		{"OpenSSL 3.2.3 3 Sep 2024", connection},
		{"OpenSSL 3.2.4 11 Feb 2025", userSSL},
		{"OpenSSL 3.3.0 9 Apr 2024", connection},
		{"OpenSSL 3.3.2 3 Sep 2024", connection},
		{"OpenSSL 3.3.3 11 Feb 2025", userSSL},
		{"OpenSSL 3.4.0 22 Oct 2024", connection},
		{"OpenSSL 3.4.1 11 Feb 2025", userSSL},
		{"OpenSSL 3.5.0 8 Apr 2025", userSSL},
		{"OpenSSL 3.5.5 27 Jan 2026", userSSL},
		{"OpenSSL 3.6.0 1 Oct 2025", userSSL},
		{"OpenSSL 4.0.0 14 Apr 2026", userSSL},
		{"OpenSSL 4.1.1", userSSL},
		// a release of a line not measured, newer or older, is refused
		{"OpenSSL 3.7.0", nil},
		{"OpenSSL 3.10.0", nil},
		{"OpenSSL 4.2.0", nil},
		{"OpenSSL 5.0.0", nil},
		{"OpenSSL 0.9.8zh  3 Dec 2015", nil},
	}
	for _, tt := range tests {
		t.Run(tt.libcryptoStrings, func(t *testing.T) {
			v, err := readOpenSSLVersion("OpenSSL RSA method\n" + tt.libcryptoStrings + "\nOpenSSL X9.42 DH method")
			assert.NoError(t, err)
			conf, err := findOpenSSLSymAddrConfig(v, true)
			if tt.want == nil {
				assert.ErrorContains(t, err, "is not supported")
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.want, conf)

			// a build without the deprecated APIs: from 3.0, the BIO has no callback field ahead of the fd
			conf, err = findOpenSSLSymAddrConfig(v, false)
			assert.NoError(t, err)
			want := *tt.want
			if v.Major >= 3 {
				want.FDOffset = 48
			}
			assert.Equal(t, &want, conf)
		})
	}

	_, err := readOpenSSLVersion("OpenSSL RSA method")
	assert.Error(t, err)
}

func TestFindOpenSSLSymAddrConfigReturnsCopy(t *testing.T) {
	conf, err := findOpenSSLSymAddrConfig(version.Build(3, 5, 5), false)
	assert.NoError(t, err)
	conf.BIOReadOffset = 0
	again, err := findOpenSSLSymAddrConfig(version.Build(3, 5, 5), true)
	assert.NoError(t, err)
	assert.Equal(t, uint32(80), again.BIOReadOffset)
	assert.Equal(t, uint32(56), again.FDOffset)
}

func TestOpenSSLSkipsLibcryptoWithoutLibssl(t *testing.T) {
	exe, err := os.Executable()
	assert.NoError(t, err)
	register := NewSSLRegister(0, nil)
	register.OpenSSL(nil, nil, nil, nil, nil)
	// a JVM loads libcrypto for its digests and ciphers, its TLS does not go through libssl
	register.modules = []*profiling.Module{{Name: "libcrypto.so.1.1", Path: exe}}
	attached, err := register.handlers[0].handler()
	assert.NoError(t, err)
	assert.False(t, attached)
}

func TestExportsDeprecatedBIO(t *testing.T) {
	module := func(symbols ...string) *profiling.Module {
		m := &profiling.Module{Name: "libcrypto.so.3"}
		for _, s := range symbols {
			m.Symbols = append(m.Symbols, &profiling.Symbol{Name: s})
		}
		return m
	}
	assert.True(t, exportsDeprecatedBIO(module("BIO_new", "BIO_set_callback", "BIO_set_callback_ex")))
	// a build without the deprecated APIs has no callback field in its BIO, nor BIO_set_callback
	assert.False(t, exportsDeprecatedBIO(module("BIO_new", "BIO_set_callback_ex")))
	// the symbols could not be read: taken as a default build
	assert.True(t, exportsDeprecatedBIO(module()))
}

// stubOpenSSLELF makes readOpenSSLELF read the libraries from a map by their path
func stubOpenSSLELF(t *testing.T, libs map[string]*openSSLELF) {
	read := readOpenSSLELF
	t.Cleanup(func() {
		readOpenSSLELF = read
	})
	readOpenSSLELF = func(path string) (*openSSLELF, error) {
		if lib, ok := libs[path]; ok {
			return lib, nil
		}
		return nil, fmt.Errorf("not an ELF file: %s", path)
	}
}

func TestFindLibcryptoOf(t *testing.T) {
	libssl := &profiling.Module{Name: "/opt/app/lib/libssl.so.3", Path: "/opt/app/lib/libssl.so.3"}
	// the libcrypto of the libssl, and one of another release mapped for a plugin, found last by its name
	own := &profiling.Module{Name: "/usr/lib64/libcrypto.so.3.2.2", Path: "/usr/lib64/libcrypto.so.3.2.2"}
	other := &profiling.Module{Name: "/opt/plugin/libcrypto.so.4", Path: "/opt/plugin/libcrypto.so.4"}
	register := NewSSLRegister(0, nil)
	register.modules = []*profiling.Module{own, libssl, other}

	stubOpenSSLELF(t, map[string]*openSSLELF{
		libssl.Path: {class: elf.ELFCLASS64, soname: "libssl.so.3", needed: []string{"libcrypto.so.3", "libc.so.6"}},
		own.Path:    {class: elf.ELFCLASS64, soname: "libcrypto.so.3", needed: []string{"libc.so.6"}},
		other.Path:  {class: elf.ELFCLASS64, soname: "libcrypto.so.4", needed: []string{"libc.so.6"}},
	})
	assert.Same(t, own, register.findLibcryptoOf(libssl, other))

	// the libraries do not tell: the libcrypto found by its name
	stubOpenSSLELF(t, map[string]*openSSLELF{})
	assert.Same(t, other, register.findLibcryptoOf(libssl, other))
}

func TestBuildSSLSymAddrConfigRefuses32Bit(t *testing.T) {
	stubOpenSSLELF(t, map[string]*openSSLELF{"/i386/libcrypto.so.3": {class: elf.ELFCLASS32, soname: "libcrypto.so.3"}})
	register := NewSSLRegister(0, nil)
	_, err := register.buildOpenSSLSymAddrConfig("/i386/libcrypto.so.3", true)
	assert.ErrorContains(t, err, "not a 64-bit library")
	// nor are the offsets taken when the class could not be read
	_, err = register.buildOpenSSLSymAddrConfig("/absent/libcrypto.so.3", true)
	assert.ErrorContains(t, err, "read the libcrypto /absent/libcrypto.so.3")
}

func TestReadOpenSSLELF(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the test binary is an ELF file on Linux only")
	}
	exe, err := os.Executable()
	assert.NoError(t, err)
	lib, err := readOpenSSLELF(exe)
	assert.NoError(t, err)
	class := elf.ELFCLASS64
	if strconv.IntSize == 32 {
		class = elf.ELFCLASS32
	}
	assert.Equal(t, class, lib.class)
	_, err = readOpenSSLELF(filepath.Join(t.TempDir(), "absent.so"))
	assert.Error(t, err)
}

func TestExecuteRunsEveryHandler(t *testing.T) {
	register := NewSSLRegister(os.Getpid(), nil)
	var ran []string
	register.addHandler("first", func() (bool, error) {
		ran = append(ran, "first")
		return false, fmt.Errorf("the version is not support")
	})
	register.addHandler("second", func() (bool, error) {
		ran = append(ran, "second")
		return false, nil
	})
	register.addHandler("third", func() (bool, error) {
		ran = append(ran, "third")
		return false, fmt.Errorf("cannot attach")
	})

	err := register.Execute()
	assert.Equal(t, []string{"first", "second", "third"}, ran)
	assert.ErrorContains(t, err, "first: the version is not support; third: cannot attach")
}

func TestExecuteKeepsWhatRegistered(t *testing.T) {
	register := NewSSLRegister(os.Getpid(), nil)
	register.addHandler("openssl", func() (bool, error) {
		return false, fmt.Errorf("the version is not support")
	})
	register.addHandler("goTLS", func() (bool, error) {
		return true, nil
	})

	// the process is traced by what registered: the caller keeps it, the failures are logged
	assert.NoError(t, register.Execute())
	assert.Equal(t, 1, register.Registered())
}

func TestExecuteTellsAProcessWithoutTLSLibrary(t *testing.T) {
	register := NewSSLRegister(os.Getpid(), nil)
	register.addHandler("openssl", func() (bool, error) {
		return false, nil
	})

	// not an error, but nothing traces the process: the caller may register it again later
	assert.NoError(t, register.Execute())
	assert.Equal(t, 0, register.Registered())
}

func TestExecuteTellsTheLinkErrorsOfEachHandler(t *testing.T) {
	linker := btf.NewLinker()
	// the linker is shared by the processes: an earlier one could not be attached
	linker.AppendError(fmt.Errorf("file: /proc/1/root/usr/lib/libssl.so.3, symbol: SSL_read, error: gone"))

	register := NewSSLRegister(os.Getpid(), linker)
	register.addHandler("goTLS", func() (bool, error) {
		return true, nil
	})
	assert.NoError(t, register.Execute(), "the error of another process does not fail the handlers")

	register = NewSSLRegister(os.Getpid(), linker)
	register.addHandler("openssl", func() (bool, error) {
		linker.AppendError(fmt.Errorf("symbol: SSL_write, error: cannot attach"))
		return true, nil
	})
	register.addHandler("goTLS", func() (bool, error) {
		return false, nil
	})
	assert.EqualError(t, register.Execute(), fmt.Sprintf("register SSL failure, pid: %d, error: openssl: 1 error occurred:"+
		"\n\t* symbol: SSL_write, error: cannot attach\n\n", os.Getpid()))
}
