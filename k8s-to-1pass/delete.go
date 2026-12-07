package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// deleteSecrets is step 3: Secrets that have an ExternalSecret are removed.
//   - Secret documents are dropped from their file; a file left without
//     documents is deleted
//   - secretGenerator entries (commented out by step 2) are removed, and so
//     are the files they referenced, unless another generator still uses them
//   - a file that a kustomization still lists is kept, and reported
func (a *app) deleteSecrets() error {
	verb, done := "deleted", "DELETED"
	if a.dryRun {
		verb, done = "would delete", "PLANNED"
	}
	rewrite := map[string]string{}
	remove := map[string]bool{}
	ktext := map[string]string{}
	for p, t := range a.ktext {
		ktext[p] = t
	}
	refd := a.activeRefs()

	for _, mf := range a.manifests {
		var conv []*secret
		for _, s := range mf.secrets {
			if s.esConverted {
				conv = append(conv, s)
			}
		}
		if len(conv) == 0 {
			continue
		}
		kept := 0
		for _, seg := range mf.segs {
			switch {
			case seg.secret != nil && seg.secret.esConverted:
				seg.removed = true
			case seg.kept || seg.secret != nil:
				kept++
			}
		}
		if kept == 0 && len(refd[mf.path]) > 0 {
			for _, seg := range mf.segs {
				seg.removed = false
			}
			for _, s := range conv {
				s.delStatus = "KEPT"
				s.delNote = "still listed by " + strings.Join(refd[mf.path], ", ")
			}
			continue
		}
		if kept == 0 {
			remove[mf.path] = true
			for _, s := range conv {
				a.logf("%s file: %s <- secret:%s", verb, a.rel(mf.path), s.name)
			}
		} else {
			var b strings.Builder
			for _, seg := range mf.segs {
				if !seg.removed {
					b.WriteString(seg.text)
				}
			}
			rewrite[mf.path] = b.String()
			for _, s := range conv {
				a.logf("%s document: %s <- secret:%s", verb, a.rel(mf.path), s.name)
			}
		}
		for _, s := range conv {
			s.deleted, s.delStatus = true, done
		}
	}

	users := map[string][]*generator{}
	for _, g := range a.gens {
		for _, r := range g.refs {
			users[r] = append(users[r], g)
		}
	}
	gone := map[*generator]bool{}
	for _, g := range a.gens {
		if !g.converted {
			continue
		}
		s := g.sec
		if !g.commented {
			s.delStatus, s.delNote = "KEPT", "generator was not commented out in step 2"
			continue
		}
		text, ok := removeBlock(ktext[g.kust.path], g.block)
		if !ok {
			s.delStatus, s.delNote = "KEPT", "commented generator not found in kustomization"
			continue
		}
		ktext[g.kust.path] = text
		gone[g] = true
		s.deleted, s.delStatus = true, done
		a.logf("%s generator: %s#%s", verb, a.rel(g.kust.path), s.name)
	}
	for _, g := range a.gens {
		if !gone[g] {
			continue
		}
		for _, r := range g.refs {
			if remove[r] {
				continue
			}
			if _, err := os.Stat(r); err != nil {
				continue
			}
			free := true
			for _, u := range users[r] {
				free = free && gone[u]
			}
			switch {
			case !free:
				g.sec.delNote = strings.TrimPrefix(g.sec.delNote+"; "+a.rel(r)+" kept, used by another generator", "; ")
			case len(refd[r]) > 0:
				g.sec.delNote = strings.TrimPrefix(g.sec.delNote+"; "+a.rel(r)+" kept, listed by "+strings.Join(refd[r], ", "), "; ")
			default:
				remove[r] = true
				a.logf("%s file: %s <- generator:%s#%s", verb, a.rel(r), a.rel(g.kust.path), g.sec.name)
			}
		}
	}

	// Kustomizations: drop the commented entries of deleted files, and an
	// emptied secretGenerator key.
	for _, k := range a.kusts {
		if k.excluded || k.root == nil {
			continue
		}
		text := ktext[k.path]
		for _, mf := range a.manifests {
			if remove[mf.path] && filepath.Dir(mf.path) == filepath.Dir(k.path) {
				var n int
				text, n = dropCommentedResource(text, filepath.Base(mf.path))
				if n > 0 {
					a.logf("%s entry: %s <- %s", verb, a.rel(k.path), filepath.Base(mf.path))
				}
			}
		}
		text = dropEmptyGenerator(text)
		if text != a.ktext[k.path] {
			rewrite[k.path] = text
		}
	}

	rp := make([]string, 0, len(rewrite))
	for p := range rewrite {
		rp = append(rp, p)
	}
	sort.Strings(rp)
	for _, p := range rp {
		a.changed[filepath.Dir(p)] = true
		if a.dryRun {
			continue
		}
		if err := a.writeFile(p, []byte(rewrite[p])); err != nil {
			return err
		}
		a.logf("rewrote %s", a.rel(p))
	}
	dp := make([]string, 0, len(remove))
	for p := range remove {
		dp = append(dp, p)
	}
	sort.Strings(dp)
	for _, p := range dp {
		a.changed[filepath.Dir(p)] = true
		if a.dryRun {
			continue
		}
		if err := os.Remove(p); err != nil {
			return err
		}
		a.logf("removed %s", a.rel(p))
	}
	return nil
}

// activeRefs maps files to the kustomizations that list them, after step 2.
func (a *app) activeRefs() map[string][]string {
	out := map[string][]string{}
	for _, k := range a.kusts {
		root, err := parseRoot(a.ktext[k.path])
		if err != nil {
			continue
		}
		dir := filepath.Dir(k.path)
		var list []*yaml.Node
		for _, f := range []string{"resources", "bases", "components", "patchesStrategicMerge"} {
			list = append(list, seqItems(valueOf(root, f))...)
		}
		for _, f := range []string{"patches", "patchesJson6902"} {
			for _, it := range seqItems(valueOf(root, f)) {
				if p := valueOf(it, "path"); p != nil {
					list = append(list, p)
				}
			}
		}
		for _, n := range list {
			if n.Kind != yaml.ScalarNode || strings.Contains(n.Value, "://") {
				continue
			}
			p := n.Value
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			p = filepath.Clean(p)
			out[p] = append(out[p], a.rel(k.path))
		}
	}
	return out
}

// removeBlock removes the lines of block from text, where they appear in a row.
func removeBlock(text string, block []string) (string, bool) {
	lines := splitLines(text)
	for i := 0; i+len(block) <= len(lines); i++ {
		match := true
		for j, b := range block {
			if lines[i+j] != b {
				match = false
				break
			}
		}
		if match {
			return joinLines(append(append([]string{}, lines[:i]...), lines[i+len(block):]...)), true
		}
	}
	return text, false
}

// dropCommentedResource removes commented-out entries for name from the
// resources list. Step 2 left one when it replaced a Secret file.
func dropCommentedResource(text, name string) (string, int) {
	re := resourceEntryRe(name)
	section := ""
	var out []string
	n := 0
	for _, l := range splitLines(text) {
		if m := topKeyRe.FindStringSubmatch(l); m != nil {
			section = m[1]
		} else if section == "resources" {
			if m := re.FindStringSubmatch(l); m != nil && m[2] != "" {
				n++
				continue
			}
		}
		out = append(out, l)
	}
	return joinLines(out), n
}

// dropEmptyGenerator removes a "secretGenerator:" key that has no entries left.
func dropEmptyGenerator(text string) string {
	root, err := parseRoot(text)
	if err != nil {
		return text
	}
	key, val := pairOf(root, "secretGenerator")
	if key == nil || val.Kind != yaml.ScalarNode || val.Tag != "!!null" {
		return text
	}
	lines := splitLines(text)
	if key.Line < 1 || key.Line > len(lines) || strings.TrimSpace(lines[key.Line-1]) != "secretGenerator:" {
		return text
	}
	return joinLines(append(append([]string{}, lines[:key.Line-1]...), lines[key.Line:]...))
}

var _ = fmt.Sprint
