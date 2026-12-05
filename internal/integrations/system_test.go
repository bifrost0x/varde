// SPDX-License-Identifier: Apache-2.0

package integrations

import (
	"testing"
	"testing/fstest"

	"github.com/bifrost0x/varde/internal/catalog"
	"github.com/bifrost0x/varde/internal/distro"
	"github.com/bifrost0x/varde/internal/identify"
	"github.com/bifrost0x/varde/internal/inventory"
)

// One system package per source package, at the highest binary version;
// vendor builds and unsupported releases are left out.
func TestSystemWorkloads(t *testing.T) {
	inv := HostInventory{Distro: "debian-13", Packages: []inventory.Package{
		{Manager: "dpkg", Name: "libssl3t64", Version: "3.5.1-1", Source: "openssl"},
		{Manager: "dpkg", Name: "openssl", Version: "3.5.1-1+b1", Source: "openssl"},
		{Manager: "dpkg", Name: "bash", Version: "5.2.37-2"},
		{Manager: "dpkg", Name: "nginx", Version: "1.28.0-1~trixie", Source: "nginx"},
		{Manager: "rpm", Name: "stray", Version: "1"},
	}}
	ws := SystemWorkloads(nil, inv)
	got := map[string]string{}
	for _, w := range ws {
		if w.Package == nil || !w.Package.System || w.Package.Distro != "debian-13" || w.Kind != inventory.KindPackage {
			t.Fatalf("not a system package: %+v", w)
		}
		got[w.Name] = w.Package.Version
	}
	if len(got) != 2 || got["openssl"] != "3.5.1-1+b1" || got["bash"] != "5.2.37-2" {
		t.Fatalf("system packages %v", got)
	}
	if ws := SystemWorkloads(nil, HostInventory{Distro: "fedora-42", Packages: inv.Packages}); ws != nil {
		t.Fatalf("release without security data: %v", ws)
	}
	// A source package a catalog app covers is not doubled.
	cat := testCatalog(t)
	withApp := HostInventory{Distro: "debian-13", Packages: append(inv.Packages, inventory.Package{Manager: "dpkg", Name: "jellyfin-server", Version: "10.10.3+deb13", Source: "jellyfin"})}
	for _, w := range SystemWorkloads(cat, withApp) {
		if w.Name == "jellyfin" || w.Name == "jellyfin-server" {
			t.Fatal("catalog app also listed as system package")
		}
	}
}

// The programs section an agent adds (ADR 0049) becomes one system
// workload per program and package, identified against the Go and
// crates.io data, also on a distribution without security data of its own.
func TestProgramWorkloads(t *testing.T) {
	out := "varde-inventory 3\n@@hostname\nnas\n@@os-release\nID=arch\nVERSION_ID=rolling\n" +
		"@@programs\n" +
		"/usr/local/bin/caddy\tgo\tgithub.com/caddyserver/caddy/v2\tv2.8.4\n" +
		"/usr/local/bin/caddy\tgo\tstdlib\t1.22.5\n" +
		"/opt/tool/bin/tool\tcargo\tserde\t1.0.200\n" +
		"/opt/tool/bin/tool\tpip\trequests\t2.0\n" +
		"relative/path\tgo\tm\tv1\n" +
		"/p\tgo\tname with space\tv1\n" +
		"/p\tgo\tm\n" +
		"/p\x01\tgo\tm\tv1\n" +
		"@@end\n"
	inv, err := ParseInventory([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Programs) != 3 {
		t.Fatalf("programs %+v", inv.Programs)
	}
	cat, err := catalog.Load(fstest.MapFS{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ws := SystemWorkloads(cat, inv)
	got := map[string]string{}
	for _, w := range ws {
		if w.Package == nil || !w.Package.System || w.Package.Path == "" || w.Kind != inventory.KindPackage {
			t.Fatalf("not a program package: %+v", w)
		}
		r := identify.Identify(cat, w)
		got[w.RuntimeID] = r.AppID
	}
	want := map[string]string{
		"prog:go:/usr/local/bin/caddy:github.com/caddyserver/caddy/v2": distro.SystemAppID("Go", "github.com/caddyserver/caddy/v2"),
		"prog:go:/usr/local/bin/caddy:stdlib":                          distro.SystemAppID("Go", "stdlib"),
		"prog:cargo:/opt/tool/bin/tool:serde":                          distro.SystemAppID("crates.io", "serde"),
	}
	if len(got) != len(want) {
		t.Fatalf("workloads %v", got)
	}
	for id, app := range want {
		if got[id] != app {
			t.Errorf("%s identified as %q, want %q", id, got[id], app)
		}
	}
	if pkgs := identify.SystemPackages(ws); len(pkgs) != 3 {
		t.Errorf("system packages for the datasets: %+v", pkgs)
	}
}

// A Rust program can link two versions of one crate; each is a workload of
// its own, and the first keeps the ID an update of the program keeps.
func TestProgramWorkloadsKeepEveryVersion(t *testing.T) {
	inv := HostInventory{Programs: []inventory.Package{
		{Manager: "cargo", Name: "rustls", Version: "0.21.0", Path: "/opt/tool/tool"},
		{Manager: "cargo", Name: "rustls", Version: "0.23.1", Path: "/opt/tool/tool"},
		{Manager: "cargo", Name: "rustls", Version: "0.23.1", Path: "/opt/tool/tool"},
	}}
	got := map[string]string{}
	for _, w := range ProgramWorkloads(inv) {
		got[w.RuntimeID] = w.Package.Version
	}
	want := map[string]string{"prog:cargo:/opt/tool/tool:rustls": "0.21.0", "prog:cargo:/opt/tool/tool:rustls@0.23.1": "0.23.1"}
	if len(got) != len(want) || got["prog:cargo:/opt/tool/tool:rustls"] != "0.21.0" || got["prog:cargo:/opt/tool/tool:rustls@0.23.1"] != "0.23.1" {
		t.Fatalf("workloads %v, want %v", got, want)
	}
}
