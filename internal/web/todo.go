// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"sort"
	"strings"

	"github.com/bifrost0x/varde/internal/distro"
	"github.com/bifrost0x/varde/internal/identify"
	"github.com/bifrost0x/varde/internal/inventory"
	"github.com/bifrost0x/varde/internal/match"
	"github.com/bifrost0x/varde/internal/store"
	"github.com/bifrost0x/varde/internal/upstream"
)

// todoGroup is one thing to do on one system: pull a newer image of a
// container, install the package updates of a host, or update an app. It
// is how people fix findings, so it is how the findings page groups them;
// the app and package groups are its details.
type todoGroup struct {
	// Key is the workload or host the group belongs to.
	Key string
	// Kind is image, packages, programs or app.
	Kind string
	// Name is the container, host or app.
	Name string
	// Action is what to do, Command an example of how; the cards use
	// them for the packages of a system (updateCards).
	Action, Command string
	Priority        string
	// NewPriority is the highest priority among its new confirmed
	// findings: what makes the update urgent now, not what was
	// acknowledged.
	NewPriority string
	KEV         bool
	PathClass   string
	Count       int
	Urgent, New int
	Groups      []findingGroup
	// Release says which of a container's image findings the newest
	// release of its app fixes; set on the findings page only.
	Release *releaseView
}

// todoGroups groups findings by what fixes them on which system.
func (a *app) todoGroups(s *snapshot, fs []store.Finding) []todoGroup {
	hostNames := map[string]string{}
	for _, h := range s.hosts {
		hostNames[h.ID] = h.Name
	}
	index := map[string]int{}
	var out []todoGroup
	var members [][]store.Finding
	for _, f := range fs {
		w := s.byID[f.WorkloadID]
		key, kind := "w:"+f.WorkloadID, "app"
		switch {
		case identify.IsSystem(w) && w.Package.Path != "":
			// Programs outside the package manager are updated one by one,
			// not with the host's package updates (ADR 0049).
			key, kind = "p:"+w.HostID, "programs"
		case identify.IsSystem(w):
			key, kind = "h:"+w.HostID, "packages"
		case w.Container != nil:
			kind = "image"
		}
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			g := todoGroup{Key: key, Kind: kind}
			switch kind {
			case "packages", "programs":
				g.Name = hostNames[w.HostID]
			case "image":
				g.Name = w.Name
			default:
				g.Name = a.appName(f.AppID)
			}
			if g.Name == "" {
				g.Name = w.Name
			}
			out = append(out, g)
			members = append(members, nil)
		}
		members[i] = append(members[i], f)
	}
	for i := range out {
		g := &out[i]
		g.Groups = a.groupFindings(s, members[i])
		seen := map[string]bool{}
		for _, f := range members[i] {
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			g.Count++
			if f.State == store.StateOpen {
				g.New++
				if f.MatchState != string(match.Unverified) && f.Priority != "" && (g.NewPriority == "" || priorityRank[f.Priority] < priorityRank[g.NewPriority]) {
					g.NewPriority = f.Priority
				}
			}
			if f.Priority == "P1" && f.MatchState != string(match.Unverified) {
				g.Urgent++
			}
		}
		for _, fg := range g.Groups {
			if fg.Priority != "" && (g.Priority == "" || priorityRank[fg.Priority] < priorityRank[g.Priority]) {
				g.Priority = fg.Priority
			}
			g.KEV = g.KEV || fg.KEV
			if fg.PathClass != "" && (g.PathClass == "" || pathRank[fg.PathClass] < pathRank[g.PathClass]) {
				g.PathClass = fg.PathClass
			}
		}
		var st *upstream.Status
		if id, ok := strings.CutPrefix(g.Key, "w:"); ok && g.Kind == "image" {
			st = s.upstreamOf(id)
		}
		g.Action, g.Command = todoAction(*g, members[i], st)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if priorityRank[a.Priority] != priorityRank[b.Priority] {
			return priorityRank[a.Priority] < priorityRank[b.Priority]
		}
		if a.Urgent != b.Urgent {
			return a.Urgent > b.Urgent
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Name < b.Name
	})
	return out
}

// withReleases sets the release of each container group. It counts all
// active image findings of the container, as the finding page does, not
// only those the page's filters show; the reads are shared by all groups.
func (a *app) withReleases(ctx context.Context, s *snapshot, groups []todoGroup) {
	hosts := map[string]*inventory.Host{}
	for i := range s.hosts {
		hosts[s.hosts[i].ID] = &s.hosts[i]
	}
	byWorkload := map[string][]store.Finding{}
	for _, f := range s.findings {
		byWorkload[f.WorkloadID] = append(byWorkload[f.WorkloadID], f)
	}
	var ins []releaseInput
	var at []int
	for i := range groups {
		id, ok := strings.CutPrefix(groups[i].Key, "w:")
		if groups[i].Kind != "image" || !ok {
			continue
		}
		wl := s.byID[id]
		ins = append(ins, releaseInput{wl: wl, id: s.ids[wl.ID], host: hosts[wl.HostID], findings: imageFindings(byWorkload[id])})
		at = append(at, i)
	}
	for i, v := range a.containerReleases(ctx, ins) {
		groups[at[i]].Release = v
	}
}

// todoAction says what fixes a group's findings and how. The cards of
// containers and apps name a version of their own (app.plan); this is what
// they say for the packages of a system.
func todoAction(g todoGroup, fs []store.Finding, st *upstream.Status) (action, command string) {
	switch g.Kind {
	case "image":
		return imageAction(st)
	case "packages":
		eco := ""
		for _, f := range fs {
			if e, _, ok := distro.ParseSystemAppID(f.AppID); ok {
				eco = e
				break
			}
		}
		return "Install the package updates", upgradeCommand(eco)
	case "programs":
		return "Update the programs installed outside the package manager", ""
	}
	for _, fg := range g.Groups {
		if fg.Target != nil && fg.Target.Version != "" {
			return "Update to " + fg.Target.Version + " or later", ""
		}
	}
	return "No fixed version yet: see the advisories", ""
}

// imageAction is what to do about a container's image findings: an image
// only when Varde knows one that fixes some of them (ADR 0045).
func imageAction(st *upstream.Status) (action, command string) {
	switch {
	case st != nil && st.Actionable() && st.Rebuilt:
		return "Pull the rebuilt image and recreate the container", "docker compose pull && docker compose up -d"
	case st != nil && st.Actionable():
		return "Update the image to " + st.TargetTag + " and recreate the container", "docker compose pull && docker compose up -d"
	case st != nil && (st.Kind == upstream.NoUpstreamFix || st.Kind == upstream.UpdateNoEffect):
		return "No fixed image upstream yet: limit who can reach it, or build an image with the package updates", ""
	}
	return "Varde cannot tell whether a fixed image exists yet", ""
}

// upgradeCommand is how a distribution installs its updates.
func upgradeCommand(ecosystem string) string {
	name, _, _ := strings.Cut(ecosystem, ":")
	switch strings.ToLower(name) {
	case "debian", "ubuntu", "raspbian":
		return "sudo apt update && sudo apt upgrade"
	case "alpine":
		return "apk upgrade"
	case "almalinux", "rocky linux", "red hat", "centos", "fedora":
		return "sudo dnf upgrade"
	case "opensuse", "suse", "opensuse-leap", "sles":
		return "sudo zypper update"
	}
	return ""
}

// updateCounts are the overview's numbers: things to do, not findings. A
// container with 60 flawed packages is one update, a package flaw in ten
// containers is ten.
type updateCounts struct {
	// P1, P2 and P3 count the updates by the highest priority of their new
	// confirmed findings.
	P1, P2, P3 int
}

func countUpdates(groups []todoGroup) updateCounts {
	var c updateCounts
	for _, g := range groups {
		if g.New == 0 {
			continue
		}
		switch g.NewPriority {
		case "P1":
			c.P1++
		case "P2":
			c.P2++
		case "P3":
			c.P3++
		}
	}
	return c
}
