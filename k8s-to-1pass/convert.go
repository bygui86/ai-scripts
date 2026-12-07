package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// convert is step 2: every Secret stored in 1Password gets an ExternalSecret,
// and the kustomization.yaml next to it is updated. Original Secret files are
// kept here, step 3 removes them.
func (a *app) convert() error {
	a.files = map[string][]byte{}
	a.ktext = map[string]string{}
	a.changed = map[string]bool{}
	claim := func(out string) string {
		if _, ok := a.files[out]; ok {
			return a.rel(out) + " is produced by another source"
		}
		if _, err := os.Lstat(out); err == nil {
			return a.rel(out) + " already exists"
		}
		return ""
	}
	skip := func(s *secret) bool {
		if s.eligible {
			return false
		}
		s.esStatus = "-"
		if s.opStatus != "" {
			s.esNote = "not stored in 1Password"
		}
		return true
	}
	wrote := "WRITTEN"
	if a.dryRun {
		wrote = "PLANNED"
	}

	for _, mf := range a.manifests {
		var elig []*secret
		for _, s := range mf.secrets {
			if !skip(s) {
				elig = append(elig, s)
			}
		}
		if len(elig) == 0 {
			continue
		}
		if why := claim(mf.out); why != "" {
			for _, s := range elig {
				s.esStatus, s.esNote = "SKIPPED", why
			}
			continue
		}
		var docs []*yaml.Node
		for _, s := range elig {
			docs = append(docs, s.externalSecret(s.store))
		}
		data, err := encodeDocs(docs)
		if err != nil {
			return fmt.Errorf("%s: %w", a.rel(mf.path), err)
		}
		a.files[mf.out] = data
		mf.converted = true
		mf.status = "-> " + a.rel(mf.out)
		for _, s := range elig {
			s.esConverted, s.esStatus, s.esNote = true, wrote, a.rel(mf.out)
		}
		if len(elig) < len(mf.secrets) {
			mf.mixed = true
		}
	}
	for _, g := range a.gens {
		if skip(g.sec) {
			continue
		}
		if why := claim(g.out); why != "" {
			g.sec.esStatus, g.sec.esNote = "SKIPPED", why
			continue
		}
		data, err := encodeDocs([]*yaml.Node{g.sec.externalSecret(g.sec.store)})
		if err != nil {
			return fmt.Errorf("%s: %w", a.rel(g.kust.path), err)
		}
		a.files[g.out] = data
		g.converted = true
		g.sec.esConverted, g.sec.esStatus, g.sec.esNote = true, wrote, a.rel(g.out)
	}

	for _, k := range a.kusts {
		a.ktext[k.path] = k.text
		if k.excluded {
			for _, mf := range a.manifests {
				if mf.converted && !mf.mixed && filepath.Dir(mf.path) == filepath.Dir(k.path) {
					mf.kustStatus = "kustomization excluded, not edited"
				}
			}
			continue
		}
		text := k.text
		lines := splitLines(text)
		var added []string
		for _, g := range k.gens {
			if !g.converted {
				continue
			}
			start, end, dash, err := itemRange(lines, g.node)
			if err != nil {
				g.status = "generator NOT commented out: " + err.Error()
				continue
			}
			commentOut(lines, start, end, dash)
			g.start, g.end, g.commented = start, end, true
			g.block = append([]string(nil), lines[start:end+1]...)
			added = append(added, filepath.Base(g.out))
			g.status = "generator commented out"
		}
		text = joinLines(lines)
		if len(added) > 0 {
			t, err := addResources(text, added)
			if err != nil {
				a.notes = append(a.notes, fmt.Sprintf("%s: add %s to resources manually: %v",
					a.rel(k.path), strings.Join(added, ", "), err))
			} else {
				text = t
			}
		}
		listed := map[string]bool{}
		for _, p := range k.resourcePaths() {
			listed[p] = true
		}
		for _, mf := range a.manifests {
			if !mf.converted || filepath.Dir(mf.path) != filepath.Dir(k.path) {
				continue
			}
			if mf.mixed {
				// The file stays, step 3 only drops the Secret documents.
				// The ExternalSecret file must be listed or it is never deployed.
				if !listed[mf.path] {
					continue
				}
				t, err := addResources(text, []string{filepath.Base(mf.out)})
				if err != nil {
					a.notes = append(a.notes, fmt.Sprintf("%s: add %s to resources manually: %v",
						a.rel(k.path), filepath.Base(mf.out), err))
					continue
				}
				text, mf.kustStatus = t, resAdded
				continue
			}
			text, mf.kustStatus = replaceResource(text, filepath.Base(mf.path), filepath.Base(mf.out))
		}
		a.ktext[k.path] = text
		if text != k.text {
			a.files[k.path] = []byte(text)
		}
	}

	for _, mf := range a.manifests {
		if !mf.converted {
			continue
		}
		note := mf.kustStatus
		switch {
		case mf.mixed && note == resAdded:
			// file keeps its other documents, ExternalSecret listed next to it
		case mf.mixed:
			note = "kustomization not edited, file holds other documents or Secrets not converted"
			a.notes = append(a.notes, fmt.Sprintf("%s: ExternalSecret written, but %s", a.rel(mf.path), note))
		case note == "":
			note = "no kustomization in its directory"
		}
		mf.kustStatus = note
		for _, s := range mf.secrets {
			if s.esConverted {
				s.esNote += "; " + note
			}
		}
	}
	for _, g := range a.gens {
		if g.converted {
			g.sec.esNote += "; " + g.status
			if g.behavior != "" && g.behavior != "create" {
				a.notes = append(a.notes, fmt.Sprintf("%s: secretGenerator %s has behavior %s, it modifies a Secret from a base. Check the result.",
					a.rel(g.kust.path), g.sec.name, g.behavior))
			}
			if g.hashed {
				a.notes = append(a.notes, fmt.Sprintf("%s: secretGenerator %s had a name suffix hash, the ExternalSecret has none. Check references to it.",
					a.rel(g.kust.path), g.sec.name))
			}
		}
	}
	a.noteTransformers()

	paths := make([]string, 0, len(a.files))
	for p := range a.files {
		paths = append(paths, p)
		a.changed[filepath.Dir(p)] = true
	}
	sort.Strings(paths)
	for _, p := range paths {
		if a.dryRun {
			a.logf("[dry-run] would write %s", a.rel(p))
			continue
		}
		if err := a.writeFile(p, a.files[p]); err != nil {
			return err
		}
		a.logf("wrote %s", a.rel(p))
	}
	return nil
}

func (a *app) writeFile(p string, data []byte) error {
	mode := fs.FileMode(0o644)
	if st, err := os.Stat(p); err == nil {
		mode = st.Mode().Perm()
	}
	return os.WriteFile(p, data, mode)
}

// noteTransformers flags Kustomize labels/annotations that will land on the
// ExternalSecret rather than the Secret once template.metadata is set.
func (a *app) noteTransformers() {
	affected := map[*kustomization][]string{}
	add := func(dir, name string) {
		for d := dir; ; d = filepath.Dir(d) {
			if k := a.kustByDir[d]; k != nil {
				affected[k] = append(affected[k], name)
			}
			if d == a.root || d == filepath.Dir(d) {
				return
			}
		}
	}
	for _, mf := range a.manifests {
		for _, s := range mf.secrets {
			if s.esConverted && s.hasTemplateMeta() {
				add(filepath.Dir(mf.path), s.name)
			}
		}
	}
	for _, g := range a.gens {
		if g.converted && g.sec.hasTemplateMeta() {
			add(filepath.Dir(g.kust.path), g.sec.name)
		}
	}
	for _, k := range a.kusts {
		names, ok := affected[k]
		if !ok || k.root == nil {
			continue
		}
		for _, m := range k.transformerMeta() {
			a.notes = append(a.notes, fmt.Sprintf("%s (affects %s): %s lands on the ExternalSecret, not the Secret",
				a.rel(k.path), strings.Join(names, ", "), m))
		}
	}
}
