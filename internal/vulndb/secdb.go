// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"time"

	"github.com/bifrost0x/varde/internal/advisory"
)

// secdb is the format Alpine, Wolfi and Chainguard publish: per package
// the versions that fixed issues. Fixes listed under version "0" never
// affected the release. The format knows no unfixed issues.
type secdbPackage struct {
	Pkg struct {
		Name     string              `json:"name"`
		SecFixes map[string][]string `json:"secfixes"`
	} `json:"pkg"`
}

// secdbID finds the identifiers in a secfixes entry, which may hold
// several or a note ("CVE-2021-1 CVE-2021-2", "CVE-2020-3 (patched)").
var secdbID = regexp.MustCompile(`\b(CVE-\d{4}-\d{4,9}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b`)

// maxSecDBPackages bounds a file.
const maxSecDBPackages = 100000

// parseSecDB emits one record per issue and package. prefix starts the
// record IDs ("ALPINE-"), ecosystem is the release the file covers.
func parseSecDB(r io.Reader, ecosystem, prefix string, modified time.Time, emit func(Record) error) error {
	// Read a package at a time: Chainguard's file is a few hundred
	// megabytes, and the limit has to hold before it is all decoded.
	dec := json.NewDecoder(r)
	if err := secdbDelim(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("secdb: %w", err)
		}
		if key, _ := tok.(string); key != "packages" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return fmt.Errorf("secdb: %w", err)
			}
			continue
		}
		if err := secdbDelim(dec, '['); err != nil {
			return err
		}
		for n := 0; dec.More(); n++ {
			if n == maxSecDBPackages {
				return fmt.Errorf("secdb: more than %d packages", maxSecDBPackages)
			}
			var p secdbPackage
			if err := dec.Decode(&p); err != nil {
				return fmt.Errorf("secdb: %w", err)
			}
			if err := secdbRecords(p, ecosystem, prefix, modified, emit); err != nil {
				return err
			}
		}
		if err := secdbDelim(dec, ']'); err != nil {
			return err
		}
	}
	return secdbDelim(dec, '}')
}

func secdbDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("secdb: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("secdb: %q expected", want)
	}
	return nil
}

// secdbRecords emits the records of one package.
func secdbRecords(p secdbPackage, ecosystem, prefix string, modified time.Time, emit func(Record) error) error {
	name := p.Pkg.Name
	if !validPackageName(name) {
		return nil
	}
	// Every fixed version of an issue; "0" removes it.
	fixed := map[string][]string{}
	never := map[string]bool{}
	for ver, entries := range p.Pkg.SecFixes {
		for _, e := range entries {
			for _, id := range secdbID.FindAllString(e, -1) {
				if ver == "0" {
					never[id] = true
					continue
				}
				if len(ver) <= 128 {
					fixed[id] = append(fixed[id], ver)
				}
			}
		}
	}
	ids := make([]string, 0, len(fixed))
	for id := range fixed {
		if !never[id] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		vers := fixed[id]
		sort.Strings(vers)
		events := []advisory.Event{{Introduced: "0"}}
		seen := map[string]bool{}
		for _, v := range vers {
			if !seen[v] {
				seen[v] = true
				events = append(events, advisory.Event{Fixed: v})
			}
		}
		v := advisory.Vulnerability{
			ID: prefix + id, Modified: modified, Upstream: []string{id},
			Affected: []advisory.Affected{{
				Package: advisory.Package{Ecosystem: ecosystem, Name: name},
				Ranges:  []advisory.Range{{Type: advisory.RangeEcosystem, Events: events}},
			}},
			References: []advisory.Reference{{Type: "ADVISORY", URL: secdbURL(id)}},
		}
		if err := emit(Record{Vuln: v}); err != nil {
			return err
		}
	}
	return nil
}

// secdbURL is a page about an issue: the CVE record, or GitHub's advisory.
func secdbURL(id string) string {
	if len(id) > 5 && id[:5] == "GHSA-" {
		return "https://github.com/advisories/" + id
	}
	return "https://www.cve.org/CVERecord?id=" + id
}
