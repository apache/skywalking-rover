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
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/apache/skywalking-rover/pkg/tools/profiling"
	"github.com/apache/skywalking-rover/pkg/tools/version"

	"github.com/cilium/ebpf"
)

var (
	openSSLVersionRegex = regexp.MustCompile(`^OpenSSL\s+(?P<Major>\d+)\.(?P<Minor>\d+)\.(?P<Fix>\d+)\w?`)
)

// OpenSSLSymbolAddresses is the openssl_symaddr of the BPF programs (bpf/include/symbol_offsets.h)
type OpenSSLSymbolAddresses struct {
	BIOReadOffset  uint32
	BIOWriteOffset uint32
	FDOffset       uint32
	RoleOffset     uint32
	// set since 3.2: SSL_read and SSL_write take QUIC objects too, which are not read, told apart by the type of the SSL
	// (bpf/include/symbol_offsets.h, openssl_is_other_object)
	CheckSSLType  uint32
	SSLTypeOffset uint32
}

// The layouts of the OpenSSL objects the eBPF programs read: the SSL that SSL_read and SSL_write take holds the BIOs
// (rbio, wbio) and the role (server), the BIO holds the fd (num). Since 3.2 the SSL of a TLS connection is the head of
// an SSL_CONNECTION, which holds them instead, so their offsets count from the SSL all the same; the type at the head
// of the SSL tells a TLS connection (SSL_TYPE_SSL_CONNECTION, 0 in every release) from the other objects (QUIC ones),
// whose types are small values that differ by release.
// They are the layouts of a 64-bit default build, which the release alone cannot tell from others:
//   - the fd offset counts the callback field of the BIO, which a build without the deprecated APIs
//     (OPENSSL_NO_DEPRECATED_3_0) drops: such a libcrypto, which does not export BIO_set_callback, takes the fd offset
//     of openSSLNoDeprecatedFDOffset instead;
//   - the reference counts in the SSL are an int, as with the C11 or GCC atomics of a Linux compiler: a build without
//     them (or with the OPENSSL_DEV_NO_ATOMICS of the OpenSSL developers) adds a lock to them, which moves the fields;
//   - the release is read from the libcrypto the libssl links with (libssl carries none): libssl is taken to be of the
//     same release, as their packages ship them;
//   - a 32-bit library, whose pointers are 4 bytes, is refused.
var (
	// 3.0 and 3.1
	// https://github.com/openssl/openssl/blob/openssl-3.0.7/ssl/ssl_local.h#L1212-L1245
	// https://github.com/openssl/openssl/blob/openssl-3.0.7/crypto/bio/bio_local.h#L115-L128
	openSSLLayoutSSLConnection = OpenSSLSymbolAddresses{BIOReadOffset: 16, BIOWriteOffset: 24, FDOffset: 56, RoleOffset: 56}
	// 3.2.0 to 3.2.3, 3.3.0 to 3.3.2 and 3.4.0: the connection split out of the SSL
	// https://github.com/openssl/openssl/blob/openssl-3.2.0/ssl/ssl_local.h#L1200-L1244
	// https://github.com/openssl/openssl/blob/openssl-3.2.0/crypto/bio/bio_local.h#L98-L111
	openSSLLayoutConnection = OpenSSLSymbolAddresses{BIOReadOffset: 72, BIOWriteOffset: 80, FDOffset: 56, RoleOffset: 112,
		CheckSSLType: 1, SSLTypeOffset: 0}
	// 3.2.4, 3.3.3, 3.4.1 and every later release to 4.1: the connection holds the user_ssl of QUIC ahead of the BIOs
	// https://github.com/openssl/openssl/blob/openssl-3.4.1/ssl/ssl_local.h#L1199-L1250
	openSSLLayoutConnectionUserSSL = OpenSSLSymbolAddresses{BIOReadOffset: 80, BIOWriteOffset: 88, FDOffset: 56, RoleOffset: 120,
		CheckSSLType: 1, SSLTypeOffset: 0}
)

// openSSLLayouts are the layouts by the release that brought them in: a release takes the layout of the last row it is
// not older than. The rows from 3.0 were measured from the headers of every release from 3.0.0 to 4.1.1, on x86_64 and
// aarch64 alike, with scripts/check/openssl/offsets.sh. Three patch releases moved the fields (3.2.4, 3.3.3, 3.4.1), so
// a release newer than those measured, which takes the layout of the newest of its line, is worth measuring too.
var openSSLLayouts = []struct {
	since  *version.Version
	layout OpenSSLSymbolAddresses
}{
	// 1.0.x and 1.1.0
	// https://github.com/openssl/openssl/blob/OpenSSL_1_0_0-stable/ssl/ssl.h#L1093-L1138
	// https://github.com/openssl/openssl/blob/OpenSSL_1_0_0-stable/crypto/bio/bio.h#L297-L306
	{version.Build(1, 0, 0), OpenSSLSymbolAddresses{BIOReadOffset: 16, BIOWriteOffset: 24, FDOffset: 40, RoleOffset: 72}},
	// 1.1.1
	// https://github.com/openssl/openssl/blob/OpenSSL_1_1_1-stable/ssl/ssl_local.h#L1068-L1101
	// https://github.com/openssl/openssl/blob/OpenSSL_1_1_1-stable/crypto/bio/bio_local.h#L115-L125
	{version.Build(1, 1, 1), OpenSSLSymbolAddresses{BIOReadOffset: 16, BIOWriteOffset: 24, FDOffset: 48, RoleOffset: 56}},
	{version.Build(3, 0, 0), openSSLLayoutSSLConnection},
	{version.Build(3, 2, 0), openSSLLayoutConnection},
	{version.Build(3, 2, 4), openSSLLayoutConnectionUserSSL},
	{version.Build(3, 3, 0), openSSLLayoutConnection},
	{version.Build(3, 3, 3), openSSLLayoutConnectionUserSSL},
	{version.Build(3, 4, 0), openSSLLayoutConnection},
	{version.Build(3, 4, 1), openSSLLayoutConnectionUserSSL},
	{version.Build(3, 5, 0), openSSLLayoutConnectionUserSSL},
}

// openSSLLines are the release lines (major.minor) of openSSLLayouts, every release of those from 3.0 measured: the
// releases of another line are refused, as a line may move the fields (3.2 did), and reading at a wrong offset takes
// the data of a wrong connection
var openSSLLines = map[[2]int]bool{
	{1, 0}: true, {1, 1}: true,
	{3, 0}: true, {3, 1}: true, {3, 2}: true, {3, 3}: true, {3, 4}: true, {3, 5}: true, {3, 6}: true,
	{4, 0}: true, {4, 1}: true,
}

// openSSLDeprecatedBIOSymbol is exported by a libcrypto built with the deprecated APIs of 3.0, which keep the callback
// field of the BIO ahead of its fd (BIO_set_callback is built under the same OPENSSL_NO_DEPRECATED_3_0 as the field)
const openSSLDeprecatedBIOSymbol = "BIO_set_callback"

// openSSLNoDeprecatedFDOffset is the fd offset in the BIO of a build without the deprecated APIs, from 3.0, measured
// as the layouts are (with CONFIGURE_OPTIONS=no-deprecated): the BIO has no callback field, the SSL is the same
const openSSLNoDeprecatedFDOffset = 48

// openSSLELF is what an OpenSSL library tells of itself as an ELF file
type openSSLELF struct {
	class  elf.Class
	soname string
	needed []string
}

// readOpenSSLELF reads the class and the dynamic section of a library, a variable for the tests
var readOpenSSLELF = func(path string) (*openSSLELF, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	res := &openSSLELF{class: f.Class}
	if sonames, err := f.DynString(elf.DT_SONAME); err == nil && len(sonames) > 0 {
		res.soname = sonames[0]
	}
	if needed, err := f.DynString(elf.DT_NEEDED); err == nil {
		res.needed = needed
	}
	return res, nil
}

func (r *Register) OpenSSL(symbolAddrMap *ebpf.Map, sslWrite, sslWriteRet, sslRead, sslReadRet *ebpf.Program) {
	r.addHandler("OpenSSL", func() (bool, error) {
		var libcryptoName, libsslName = "libcrypto.so", "libssl.so"
		modules, err := r.findModules(libcryptoName, libsslName)
		if err != nil {
			return false, err
		}
		libssl, libcrypto := modules[libsslName], modules[libcryptoName]
		if libssl == nil {
			// SSL_read and SSL_write are in libssl: a process loading libcrypto alone (for its digests and ciphers, as
			// the native crypto of an OpenJ9 JVM or the hashlib of Python do) has no OpenSSL TLS to trace
			if libcrypto != nil {
				log.Debugf("the process %d loads %s without libssl, no OpenSSL TLS to trace", r.pid, libcrypto.Path)
			}
			return false, nil
		}
		libcrypto = r.findLibcryptoOf(libssl, libcrypto)
		if libcrypto == nil {
			log.Warnf("the OpenSSL library not complete, libssl: %s is loaded without libcrypto", libssl.Path)
			return false, nil
		}

		addresses, err := r.buildOpenSSLSymAddrConfig(libcrypto.Path, exportsDeprecatedBIO(libcrypto))
		if err != nil {
			return false, err
		}

		if err := symbolAddrMap.Put(uint32(r.pid), addresses); err != nil {
			return false, err
		}

		libSSLLinker := r.linker.OpenUProbeExeFile(libssl.Path)
		libSSLLinker.AddLink("SSL_write", sslWrite, sslWriteRet)
		libSSLLinker.AddLink("SSL_read", sslRead, sslReadRet)
		return true, nil
	})
}

// findLibcryptoOf finds the libcrypto the libssl links with, its DT_NEEDED matched to their DT_SONAME: a process may
// map another libcrypto too (of another release, for a plugin), whose release is not the one of the libssl. When the
// libraries do not tell, it is the libcrypto found by its name.
func (r *Register) findLibcryptoOf(libssl, foundByName *profiling.Module) *profiling.Module {
	libsslELF, err := readOpenSSLELF(libssl.Path)
	if err != nil || len(libsslELF.needed) == 0 {
		return foundByName
	}
	for _, mod := range r.modules {
		if !strings.Contains(mod.Name, "libcrypto.so") {
			continue
		}
		if libcryptoELF, err := readOpenSSLELF(mod.Path); err == nil && libcryptoELF.soname != "" &&
			slices.Contains(libsslELF.needed, libcryptoELF.soname) {
			return mod
		}
	}
	return foundByName
}

// exportsDeprecatedBIO tells whether a libcrypto is built with the deprecated APIs, whose BIO holds the callback field
// ahead of the fd: as the default build is, when its symbols could not be read
func exportsDeprecatedBIO(libcrypto *profiling.Module) bool {
	if len(libcrypto.Symbols) == 0 {
		return true
	}
	return slices.ContainsFunc(libcrypto.Symbols, func(s *profiling.Symbol) bool {
		return s.Name == openSSLDeprecatedBIOSymbol
	})
}

// buildOpenSSLSymAddrConfig finds the layout of the OpenSSL in a library (a libcrypto, or a binary linking OpenSSL in)
func (r *Register) buildOpenSSLSymAddrConfig(libcryptoPath string, deprecatedAPIs bool) (*OpenSSLSymbolAddresses, error) {
	// the layouts are of 64-bit builds
	lib, err := readOpenSSLELF(libcryptoPath)
	if err != nil {
		return nil, fmt.Errorf("read the libcrypto %s: %v", libcryptoPath, err)
	}
	if lib.class != elf.ELFCLASS64 {
		return nil, fmt.Errorf("the libcrypto is not a 64-bit library, its layout is not supported: %s", libcryptoPath)
	}
	// using "strings" command to query the symbol in the libcrypto library
	result, err := exec.Command("strings", libcryptoPath).Output()
	if err != nil {
		return nil, err
	}
	v, err := readOpenSSLVersion(string(result))
	if err != nil {
		return nil, err
	}
	log.Debugf("found the libcrypto.so version: %s, deprecated APIs: %t", v, deprecatedAPIs)
	conf, err := findOpenSSLSymAddrConfig(v, deprecatedAPIs)
	if err != nil {
		return nil, err
	}
	log.Debugf("the libcrypto.so library symbol version config, version: %s, bio offset: %d, fd offset: %d",
		v, conf.BIOReadOffset, conf.FDOffset)
	return conf, nil
}

// readOpenSSLVersion reads the version of OpenSSL from the strings of its libcrypto
func readOpenSSLVersion(libcryptoStrings string) (*version.Version, error) {
	for _, p := range strings.Split(libcryptoStrings, "\n") {
		submatch := openSSLVersionRegex.FindStringSubmatch(p)
		if len(submatch) != 4 {
			continue
		}
		return version.Read(submatch[1], submatch[2], submatch[3])
	}
	return nil, fmt.Errorf("could not find the version of the libcrypto.so")
}

// findOpenSSLSymAddrConfig finds the layout of an OpenSSL release, built with the deprecated APIs or not
func findOpenSSLSymAddrConfig(v *version.Version, deprecatedAPIs bool) (*OpenSSLSymbolAddresses, error) {
	if !openSSLLines[[2]int{v.Major, v.Minor}] {
		return nil, fmt.Errorf("the version of the libcrypto is not supported: %s, the release line %d.%d is not measured",
			v, v.Major, v.Minor)
	}
	var layout *OpenSSLSymbolAddresses
	for i := range openSSLLayouts {
		if v.GreaterOrEquals(openSSLLayouts[i].since) {
			layout = &openSSLLayouts[i].layout
		}
	}
	if layout == nil {
		return nil, fmt.Errorf("the version of the libcrypto is not supported: %s", v)
	}
	// a copy: the caller owns the result
	conf := *layout
	// the deprecated APIs of 3.0 are what a build may leave out; those of 1.x keep the BIO as it is
	if !deprecatedAPIs && v.Major >= 3 {
		conf.FDOffset = openSSLNoDeprecatedFDOffset
	}
	return &conf, nil
}
