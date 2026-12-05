// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goBinary is a stand-in for a Go executable: code bytes and the inline
// build information block Go writes into every binary.
func goBinary(module, version string) []byte {
	mod := "path\t" + module + "/cmd/x\nmod\t" + module + "\t" + version + "\th1:x=\n"
	b := bytes.Repeat([]byte{0x90}, 2048)
	b = append(b, "\xff Go buildinf:"...)
	b = append(b, 8, 0x2)
	b = append(b, make([]byte, 16)...)
	b = binary.AppendUvarint(b, uint64(len("go1.22.5")))
	b = append(b, "go1.22.5"...)
	framed := strings.Repeat("x", 16) + mod + strings.Repeat("y", 16)
	b = binary.AppendUvarint(b, uint64(len(framed)))
	b = append(b, framed...)
	return append(b, make([]byte, 256)...)
}

func writeFile(t *testing.T, root, p string, data []byte, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, mode); err != nil {
		t.Fatal(err)
	}
}

// The scanner reads Go programs in the program directories, under /opt and
// run by processes, and leaves out what the package manager owns, files
// that are no programs and files that cannot run.
func TestProgramSection(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/usr/local/bin/caddy", goBinary("github.com/caddyserver/caddy/v2", "v2.8.4"), 0o755)
	writeFile(t, root, "/usr/local/bin/script.sh", []byte("#!/bin/sh\necho hi\n"), 0o755)
	writeFile(t, root, "/usr/local/bin/notexec", goBinary("example.com/notexec", "v1.0.0"), 0o644)
	writeFile(t, root, "/opt/restic/bin/restic", goBinary("github.com/restic/restic", "v0.16.0"), 0o755)
	writeFile(t, root, "/opt/vendor/bin/tool", goBinary("example.com/vendor", "v1.0.0"), 0o755)
	writeFile(t, root, "/opt/a/b/c/deep", goBinary("example.com/deep", "v1.0.0"), 0o755)
	writeFile(t, root, "/srv/app/server", goBinary("example.com/server", "v1.2.3"), 0o755)
	writeFile(t, root, "/usr/bin/managed", goBinary("example.com/managed", "v1.0.0"), 0o755)
	writeFile(t, root, "/var/lib/dpkg/info/vendor.list", []byte("/opt/vendor\n/opt/vendor/bin/tool\n"), 0o644)
	writeFile(t, root, "/proc/42/cmdline", []byte("/srv/app/server\x00--port\x008080\x00"), 0o644)
	writeFile(t, root, "/proc/43/cmdline", []byte("/usr/bin/managed\x00"), 0o644)
	writeFile(t, root, "/proc/44/cmdline", []byte("nginx: master process\x00"), 0o644)
	writeFile(t, root, "/home/user/bin/mine", goBinary("example.com/home", "v1.0.0"), 0o755)
	writeFile(t, root, "/tmp/build/x", goBinary("example.com/tmp", "v1.0.0"), 0o755)
	writeFile(t, root, "/proc/45/cmdline", []byte("/home/user/bin/mine\x00"), 0o644)
	writeFile(t, root, "/proc/46/cmdline", []byte("/tmp/build/x\x00"), 0o644)
	if err := os.Symlink("../../../opt/restic/bin/restic", filepath.Join(root, "usr/local/bin/restic")); err != nil {
		t.Fatal(err)
	}

	s := &programScanner{root: root}
	out := string(s.section(t.Context()))
	if !strings.HasPrefix(out, "@@programs\n") {
		t.Fatalf("section starts %q", out)
	}
	for _, want := range []string{
		"/srv/app/server\tgo\texample.com/server\tv1.2.3\n",
		"/srv/app/server\tgo\tstdlib\t1.22.5\n",
		"/usr/local/bin/caddy\tgo\tgithub.com/caddyserver/caddy/v2\tv2.8.4\n",
		"/opt/restic/bin/restic\tgo\tgithub.com/restic/restic\tv0.16.0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, not := range []string{"script.sh", "notexec", "example.com/vendor", "example.com/deep", "managed", "nginx", "example.com/home", "example.com/tmp"} {
		if strings.Contains(out, not) {
			t.Errorf("%q must not be read:\n%s", not, out)
		}
	}
	if strings.Count(out, "github.com/restic/restic") != 1 {
		t.Errorf("a program reached by a link and its own path is read once:\n%s", out)
	}

	// A program that is gone leaves the section and the cache.
	if err := os.Remove(filepath.Join(root, "usr/local/bin/caddy")); err != nil {
		t.Fatal(err)
	}
	if out := string(s.section(t.Context())); strings.Contains(out, "caddy") {
		t.Errorf("removed program still listed:\n%s", out)
	}
	if _, ok := s.cache["/usr/local/bin/caddy"]; ok {
		t.Error("removed program still cached")
	}
}

// A program whose path, size and time are unchanged is not read again.
func TestProgramSectionCaches(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/usr/local/bin/app", goBinary("example.com/app", "v1.0.0"), 0o755)
	s := &programScanner{root: root}
	_ = s.section(t.Context())
	read := s.cache["/usr/local/bin/app"]
	read.pkgs = append(read.pkgs[:0:0], read.pkgs...)
	read.pkgs[0].Version = "cached"
	s.cache["/usr/local/bin/app"] = read
	if out := string(s.section(t.Context())); !strings.Contains(out, "\tcached\n") {
		t.Errorf("unchanged program read again:\n%s", out)
	}
}

func TestWithPrograms(t *testing.T) {
	out := []byte("varde-inventory 3\n@@hostname\nnas\n@@end\n")
	got := string(withPrograms(out, []byte("@@programs\n/p\tgo\tm\tv1\n")))
	if got != "varde-inventory 3\n@@hostname\nnas\n@@programs\n/p\tgo\tm\tv1\n@@end\n" {
		t.Fatalf("merged:\n%s", got)
	}
	if got := string(withPrograms([]byte("cut off\n"), []byte("@@programs\n"))); got != "cut off\n" {
		t.Fatalf("output without end marker changed: %q", got)
	}
}

// rustBinary is a minimal ELF with the zlib-compressed crate list
// cargo-auditable writes into the section .dep-v0.
func rustBinary(t *testing.T, deps string) []byte {
	t.Helper()
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write([]byte(deps)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	data, name := z.Bytes(), ".dep-v0"
	shstr := "\x00" + name + "\x00.shstrtab\x00"
	const ehdr = 64
	strOff := uint64(ehdr) + uint64(len(data))
	shOff := strOff + uint64(len(shstr))
	var b bytes.Buffer
	le := binary.LittleEndian
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	b.Write(make([]byte, 8))
	for _, v := range []any{uint16(2), uint16(62), uint32(1), uint64(0), uint64(0), shOff, uint32(0), uint16(ehdr), uint16(56), uint16(0), uint16(64), uint16(3), uint16(2)} {
		_ = binary.Write(&b, le, v)
	}
	b.Write(data)
	b.WriteString(shstr)
	section := func(nameOff, typ uint32, off, size uint64) {
		for _, v := range []any{nameOff, typ, uint64(0), uint64(0), off, size, uint32(0), uint32(0), uint64(1), uint64(0)} {
			_ = binary.Write(&b, le, v)
		}
	}
	section(0, 0, 0, 0)
	section(1, 1, ehdr, uint64(len(data)))
	section(uint32(len(name))+2, 3, strOff, uint64(len(shstr)))
	return b.Bytes()
}

// The crate list of a Rust program is read whatever the program's size:
// also above the size Go build information is streamed from.
func TestRustProgramAboveStreamingSize(t *testing.T) {
	root := t.TempDir()
	deps := `{"packages":[{"name":"tool","version":"1.0.0","source":"local","root":true},{"name":"rustls","version":"0.21.0","source":"crates.io"},{"name":"rustls","version":"0.23.1","source":"crates.io"}]}`
	writeFile(t, root, "/opt/tool/tool", rustBinary(t, deps), 0o755)
	if err := os.Truncate(filepath.Join(root, "opt/tool/tool"), 70<<20); err != nil {
		t.Fatal(err)
	}
	out := string((&programScanner{root: root}).section(t.Context()))
	for _, want := range []string{"/opt/tool/tool\tcargo\trustls\t0.21.0\n", "/opt/tool/tool\tcargo\trustls\t0.23.1\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// A link of one's own that points to a program the package database owns,
// outside the system prefixes, is the package's program, not one installed
// by hand.
func TestProgramLinkToOwnedFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/usr/share/vendor/tool", goBinary("example.com/vendor", "v1.0.0"), 0o755)
	writeFile(t, root, "/var/lib/dpkg/info/vendor.list", []byte("/usr/share/vendor\n/usr/share/vendor/tool\n"), 0o644)
	if err := os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../share/vendor/tool", filepath.Join(root, "usr/local/bin/tool")); err != nil {
		t.Fatal(err)
	}
	if out := string((&programScanner{root: root}).section(t.Context())); strings.Contains(out, "example.com/vendor") {
		t.Errorf("a packaged program reached through a link was listed:\n%s", out)
	}
}
