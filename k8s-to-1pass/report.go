package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
)

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// counts renders "A=1, B=2" in a stable order, skipping "-".
func counts(statuses []string) string {
	m := map[string]int{}
	for _, s := range statuses {
		if s != "" && s != "-" {
			m[s]++
		}
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return dash(strings.Join(parts, ", "))
}

// printResults writes the results table and the totals to stdout.
func (a *app) printResults() {
	title := "Results"
	if a.dryRun {
		title += " (dry run, nothing written)"
	}
	fmt.Fprintf(a.out, "%s\n", title)
	if len(a.secrets) == 0 {
		fmt.Fprintln(a.out, "none")
	} else {
		tw := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SECRET\tSOURCE\tVAULT\tITEM\tCATEGORY\t1PASSWORD\tEXTERNALSECRET\tDELETE\tNOTE")
		for _, s := range a.secrets {
			var titles, cats, notes []string
			for _, it := range s.items {
				titles = append(titles, it.title)
				cats = append(cats, it.category)
			}
			for _, n := range []string{s.opNote, s.esNote, s.delNote} {
				if n != "" {
					notes = append(notes, n)
				}
			}
			name := s.name
			if s.namespace != "" {
				name = s.namespace + "/" + s.name
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, s.src, dash(s.vault),
				dash(strings.Join(titles, ",")), dash(strings.Join(uniq(cats), ",")),
				dash(s.opStatus), dash(s.esStatus), dash(s.delStatus), dash(strings.Join(notes, " | ")))
		}
		tw.Flush()
	}

	var op, es, del []string
	stored, written, removed, items := 0, 0, 0, 0
	for _, s := range a.secrets {
		op = append(op, s.opStatus)
		es = append(es, s.esStatus)
		del = append(del, s.delStatus)
		if okStatus(s.opStatus) {
			stored++
		}
		if s.esConverted {
			written++
		}
		if s.deleted {
			removed++
		}
		for _, it := range s.items {
			if okStatus(it.status) {
				items++
			}
		}
	}
	fmt.Fprintln(a.out)
	fmt.Fprintf(a.out, "Totals: secrets=%d\n", len(a.secrets))
	fmt.Fprintf(a.out, "  1Password:      %s\n", counts(op))
	fmt.Fprintf(a.out, "  ExternalSecret: %s\n", counts(es))
	fmt.Fprintf(a.out, "  Delete:         %s\n", counts(del))
	fmt.Fprintf(a.out, "Reconciliation: secrets=%d stored=%d (items=%d) externalsecrets=%d deleted=%d not-stored=%d\n",
		len(a.secrets), stored, items, written, removed, len(a.secrets)-stored)
	if a.onlyFirst {
		fmt.Fprintf(a.out, "Not processed (--only-first): %d\n", a.skipped)
	}
	if !a.dryRun {
		ok, bad := 0, 0
		for _, b := range a.builds {
			if b == "ok" {
				ok++
			} else {
				bad++
			}
		}
		fmt.Fprintf(a.out, "kustomize build: ok=%d failed=%d\n", ok, bad)
	}
}

// build runs kustomize build on every changed dir and its parents.
func (a *app) build() {
	if _, err := lookKustomize(); err != nil {
		a.logf("kustomize not found in PATH, build check skipped")
		return
	}
	dirs := map[string]bool{}
	for d := range a.changed {
		for ; ; d = filepath.Dir(d) {
			if a.kustByDir[d] != nil {
				dirs[d] = true
			}
			if d == a.root || d == filepath.Dir(d) {
				break
			}
		}
	}
	var sorted []string
	for d := range dirs {
		sorted = append(sorted, d)
	}
	sort.Strings(sorted)
	a.logf("== kustomize build")
	for _, d := range sorted {
		es, sec, err := kustomizeBuild(d)
		if err != nil {
			a.builds = append(a.builds, "FAILED")
			a.logf("%s: FAILED: %s", a.rel(d), firstLine(err.Error()))
			continue
		}
		a.builds = append(a.builds, "ok")
		a.logf("%s: ok, %d ExternalSecret, %d Secret", a.rel(d), es, sec)
	}
}
