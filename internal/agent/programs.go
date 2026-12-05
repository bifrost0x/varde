// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bifrost0x/varde/internal/inventory"
	"github.com/bifrost0x/varde/internal/inventory/docker"
	"github.com/bifrost0x/varde/internal/pkgdb"
)

// Bounds of the program read of one inventory run (ADR 0049).
const (
	maxPrograms      = 200
	maxProgramBytes  = 256 << 20
	maxProgramsTotal = 2 << 30
	maxProcesses     = 10000
	maxOptDepth      = 3
	maxProgramPath   = 512
	maxProgramPkgs   = 5000
)

// programDirs are the directories read for programs besides the
// executables of running processes.
var programDirs = []string{"/usr/local/bin", "/usr/local/sbin"}

// managedPrefixes hold what the package manager installs; programs there
// are its packages and are checked as such. privatePrefixes are users'
// files, temporary files and the kernel's views, which the agent does not
// read whatever its service manager allows (ADR 0049).
var (
	managedPrefixes = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib", "/lib", "/usr/libexec/"}
	privatePrefixes = []string{"/home/", "/root/", "/tmp/", "/var/tmp/", "/run/", "/proc/", "/sys/", "/dev/"}
)

// programScanner finds programs installed outside the package manager and
// reads the Go modules and Rust crates they were built with. It keeps what
// it read of each program until the file changes.
type programScanner struct {
	root string // "/" on a host; a directory in tests

	mu    sync.Mutex
	cache map[string]programRead
}

type programRead struct {
	size  int64
	mtime time.Time
	pkgs  []inventory.Package
}

// hostPrograms is the scanner of the inventory runs of this agent.
var hostPrograms = &programScanner{root: "/"}

// section is the "@@programs" section of the inventory output: one line
// per package of a program, "path<TAB>manager<TAB>name<TAB>version".
func (s *programScanner) section(ctx context.Context) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		s.cache = map[string]programRead{}
	}
	var b bytes.Buffer
	b.WriteString("@@programs\n")
	// Each candidate with the file it resolves to: the package database
	// may own either, as when a link of one's own points to a packaged
	// program outside the system prefixes.
	type candidate struct{ path, real, host string }
	var cands []candidate
	lookup := []string{}
	for _, p := range s.candidates() {
		real, err := filepath.EvalSymlinks(s.host(p))
		if err != nil {
			continue
		}
		c := candidate{path: p, real: real, host: s.hostPath(real)}
		cands = append(cands, c)
		lookup = append(lookup, c.path, c.host)
	}
	owned := s.owned(lookup)
	seen := map[string]bool{}
	var total int64
	lines, programs := 0, 0
	for _, c := range cands {
		if ctx.Err() != nil || programs == maxPrograms || lines >= maxProgramPkgs {
			break
		}
		p, real, hp := c.path, c.real, c.host
		if owned[p] || owned[hp] || managed(hp) || seen[hp] || !printablePath(hp) {
			continue
		}
		seen[hp] = true
		fi, err := os.Stat(real)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 || fi.Size() == 0 || fi.Size() > maxProgramBytes {
			continue
		}
		read, ok := s.cache[hp]
		if !ok || read.size != fi.Size() || !read.mtime.Equal(fi.ModTime()) {
			if total+fi.Size() > maxProgramsTotal {
				continue
			}
			total += fi.Size()
			read = programRead{size: fi.Size(), mtime: fi.ModTime(), pkgs: readProgram(real, fi.Size())}
			s.cache[hp] = read
		}
		if len(read.pkgs) == 0 {
			continue
		}
		programs++
		for _, pkg := range read.pkgs {
			if lines >= maxProgramPkgs {
				break
			}
			b.WriteString(hp + "\t" + pkg.Manager + "\t" + pkg.Name + "\t" + pkg.Version + "\n")
			lines++
		}
	}
	// Forget programs that are gone, so the cache stays as large as the host.
	for p := range s.cache {
		if !seen[p] {
			delete(s.cache, p)
		}
	}
	return b.Bytes()
}

// readProgram returns the packages of a Go program or a Rust program built
// with cargo-auditable; nil for any other file.
func readProgram(path string, size int64) []inventory.Package {
	f, err := os.Open(path) //nolint:gosec // a program path chosen by the scanner
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	prog, err := docker.ScanProgram(bufio.NewReaderSize(f, 1<<20), size)
	if err != nil && !errors.Is(err, pkgdb.ErrNotGo) {
		return nil
	}
	if len(prog.Info.Packages) == 0 && len(prog.Crates) == 0 {
		// ScanProgram streams a large file for Go build information only;
		// the crate list of a Rust program sits in an ELF section, read
		// from the open file whatever its size.
		prog.Crates = pkgdb.ParseCargoAuditable(f)
	}
	var out []inventory.Package
	for _, p := range append(prog.Info.Packages, prog.Crates...) {
		if (p.Manager == "go" || p.Manager == "cargo") && field(p.Name, 256) && field(p.Version, 128) {
			out = append(out, inventory.Package{Manager: p.Manager, Name: p.Name, Version: p.Version})
		}
	}
	return out
}

// candidates are the absolute paths that may be programs: the first
// argument of each process's command line, then the files of the program
// directories and of /opt.
func (s *programScanner) candidates() []string {
	set := map[string]bool{}
	var procs []string
	if entries, err := os.ReadDir(s.host("/proc")); err == nil {
		for i, e := range entries {
			if i == maxProcesses {
				break
			}
			if !e.IsDir() || strings.TrimLeft(e.Name(), "0123456789") != "" {
				continue
			}
			cmd, err := os.ReadFile(s.host("/proc/" + e.Name() + "/cmdline"))
			if err != nil {
				continue
			}
			arg0, _, _ := bytes.Cut(cmd, []byte{0})
			if p := string(arg0); strings.HasPrefix(p, "/") && len(p) <= maxProgramPath && !set[p] {
				set[p] = true
				procs = append(procs, p)
			}
		}
	}
	sort.Strings(procs)
	var files []string
	add := func(p string) {
		if !set[p] {
			set[p] = true
			files = append(files, p)
		}
	}
	for _, d := range programDirs {
		entries, err := os.ReadDir(s.host(d))
		if err != nil {
			continue
		}
		for _, e := range entries {
			add(d + "/" + e.Name())
		}
	}
	optRoot := s.host("/opt")
	_ = filepath.WalkDir(optRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// An entry the agent may not read is skipped; the walk goes on
			// with the others.
			return nil //nolint:nilerr // a skipped entry is not a failure of the read
		}
		rel, _ := filepath.Rel(optRoot, p)
		if d.IsDir() {
			if rel != "." && strings.Count(rel, string(filepath.Separator)) >= maxOptDepth-1 {
				return filepath.SkipDir
			}
			return nil
		}
		if len(files) < 20*maxPrograms {
			add("/opt/" + filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(files)
	return append(procs, files...)
}

// owned are the candidates the package database lists as its files: dpkg's
// file lists and apk's database.
func (s *programScanner) owned(paths []string) map[string]bool {
	want := map[string]bool{}
	for _, p := range paths {
		want[p] = true
	}
	out := map[string]bool{}
	if lists, err := filepath.Glob(s.host("/var/lib/dpkg/info/*.list")); err == nil {
		for _, l := range lists {
			data, err := os.ReadFile(l) //nolint:gosec // dpkg's own file lists
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				if want[line] {
					out[line] = true
				}
			}
		}
	}
	if data, err := os.ReadFile(s.host("/lib/apk/db/installed")); err == nil {
		dir := ""
		for _, line := range strings.Split(string(data), "\n") {
			switch {
			case strings.HasPrefix(line, "F:"):
				dir = "/" + line[2:]
			case strings.HasPrefix(line, "R:") && want[dir+"/"+line[2:]]:
				out[dir+"/"+line[2:]] = true
			}
		}
	}
	return out
}

// host is p on the scanned file system.
func (s *programScanner) host(p string) string { return filepath.Join(s.root, p) }

// hostPath is the host path of a resolved file.
func (s *programScanner) hostPath(real string) string {
	rel, err := filepath.Rel(s.root, real)
	if err != nil {
		return real
	}
	return "/" + filepath.ToSlash(rel)
}

// managed reports whether p is a path the scanner leaves alone: the
// package manager's or a private one.
func managed(p string) bool {
	for _, pre := range append(managedPrefixes, privatePrefixes...) {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// printablePath keeps paths that fit one line of the section.
func printablePath(p string) bool {
	if len(p) > maxProgramPath || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func field(v string, max int) bool {
	if v == "" || len(v) > max || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
