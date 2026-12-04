// Command k8s-sec-to-eso-es converts Kubernetes Secrets into External
// Secrets Operator ExternalSecrets (external-secrets.io/v1).
//
// Sources:
//   - documents with kind: Secret (multi-document files supported)
//   - kustomize secretGenerator entries (literals, files, envs, env)
//
// Output:
//   - secret.yaml -> externalsecret.yaml, x.yaml -> x-externalsecret.yaml
//   - secretGenerator NAME -> NAME-externalsecret.yaml next to kustomization.yaml
//   - remoteRef.key is "<secret name>/<key>" (1Password item/field)
//   - kustomization.yaml in the same directory is updated; original Secret
//     files are kept, their entries and generators are commented out
//   - files mixing Secrets with other kinds are converted, but their
//     kustomization.yaml is left alone and they are reported
//   - an existing ExternalSecret output file is never overwritten
//   - kubernetes.io/service-account-token Secrets are skipped and reported
//
// Any unreadable or unwritable file stops the run before anything is written.
// Progress goes to stderr, the report to stdout.
//
// Usage: k8s-sec-to-eso-es [--dry-run] [--exclude PATTERN]... DIR
//
//	--dry-run          print the Secrets found and the plan, write nothing
//	--exclude PATTERN  ignore files and directories matching PATTERN, a glob
//	                   on the path relative to DIR (*, ?, ** for any depth).
//	                   A pattern without "/" also matches the base name.
//	                   Repeatable. Excluded Secret files are not converted.
//	                   An excluded kustomization.yaml is never edited and its
//	                   secretGenerators are not converted.
//
// Env:      ESO_CLUSTER_SECRET_STORE_NAME (required unless --dry-run)
// Requires: kustomize in PATH for the final build check (optional)
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"

	"gopkg.in/yaml.v3"
)

const (
	refreshInterval = "12h"
	storeEnv        = "ESO_CLUSTER_SECRET_STORE_NAME"
)

// functionalKeys are labels/annotations that change behaviour when they land
// on the ExternalSecret instead of the generated Secret.
var functionalKeys = map[string]bool{
	"argocd.argoproj.io/secret-type":     true,
	"kubernetes.io/service-account.name": true,
	"kubernetes.io/service-account.uid":  true,
}

var secretKindRe = regexp.MustCompile(`(?m)^kind:\s*Secret\s*$`)

type esRow struct{ name, path string }

type app struct {
	root   string
	dryRun bool
	store  string
	out    io.Writer
	log    io.Writer

	yamlFiles []string
	manifests []*manifestFile
	kusts     []*kustomization
	kustByDir map[string]*kustomization
	gens      []*generator
	notes     []string

	skipped  []esRow // service-account-token Secrets
	excludes []*exclude
	excluded []string // relative paths, report lines

	files   map[string][]byte // planned writes
	esRows  []esRow
	changed map[string]bool // dirs with written files
}

func main() {
	dryRun := false
	root := ""
	var excludes []*exclude
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--dry-run":
			dryRun = true
		case arg == "--exclude" || strings.HasPrefix(arg, "--exclude="):
			pat, ok := strings.CutPrefix(arg, "--exclude=")
			if !ok {
				if i+1 >= len(args) {
					fmt.Fprintln(os.Stderr, "error: --exclude needs a pattern")
					usage(2)
				}
				i++
				pat = args[i]
			}
			if pat == "" {
				fmt.Fprintln(os.Stderr, "error: empty --exclude pattern")
				usage(2)
			}
			excludes = append(excludes, newExclude(pat))
		case arg == "-h" || arg == "--help":
			usage(0)
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(os.Stderr, "error: unknown option %s\n", arg)
			usage(2)
		case root != "":
			usage(2)
		default:
			root = arg
		}
	}
	if root == "" {
		usage(2)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		die(err)
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		die(fmt.Errorf("'%s' is not a directory", root))
	}
	store := os.Getenv(storeEnv)
	if store == "" {
		if !dryRun {
			die(fmt.Errorf("%s is not set", storeEnv))
		}
		store = "<" + storeEnv + ">"
	}
	a := &app{root: abs, dryRun: dryRun, store: store, excludes: excludes, out: os.Stdout, log: os.Stderr}
	if err := a.run(); err != nil {
		die(err)
	}
}

func usage(code int) {
	fmt.Fprintf(os.Stderr, "usage: %s [--dry-run] [--exclude PATTERN]... DIR\nenv: %s\n", filepath.Base(os.Args[0]), storeEnv)
	os.Exit(code)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func (a *app) rel(p string) string {
	r, err := filepath.Rel(a.root, p)
	if err != nil {
		return p
	}
	return r
}

func (a *app) logf(format string, args ...any) { fmt.Fprintf(a.log, format+"\n", args...) }

func (a *app) run() error {
	a.logf("scanning %s", a.root)
	if err := a.discover(); err != nil {
		return err
	}
	if !a.printFound() {
		return nil
	}
	if err := a.plan(); err != nil {
		return err
	}
	if !a.dryRun {
		if err := a.checkWritable(); err != nil {
			return err
		}
		if err := a.write(); err != nil {
			return err
		}
	}
	a.report()
	if !a.dryRun {
		a.build()
	}
	a.printESTable()
	return nil
}

// discover finds Secret manifests, kustomizations and secretGenerators.
func (a *app) discover() error {
	var denied []string
	a.kustByDir = map[string]*kustomization{}
	walkErr := filepath.WalkDir(a.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied = append(denied, a.rel(p))
				return nil
			}
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			if p != a.root && a.isExcluded(p) {
				a.excluded = append(a.excluded, a.rel(p)+"/")
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		ext := filepath.Ext(name)
		kust := isKustomization(name)
		if !kust && ext != ".yaml" && ext != ".yml" {
			return nil
		}
		excluded := a.isExcluded(p)
		if excluded && !kust {
			a.excluded = append(a.excluded, a.rel(p))
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied = append(denied, a.rel(p))
				return nil
			}
			return err
		}
		a.yamlFiles = append(a.yamlFiles, p)
		if kust {
			k := &kustomization{path: p, text: string(data), excluded: excluded}
			if excluded {
				a.excluded = append(a.excluded, a.rel(p)+" (not edited, secretGenerators not converted)")
			}
			if k.root, err = parseRoot(k.text); err != nil {
				a.notes = append(a.notes, fmt.Sprintf("%s: cannot parse: %v", a.rel(p), err))
			}
			a.kusts = append(a.kusts, k)
			a.kustByDir[filepath.Dir(p)] = k
			return nil
		}
		if !secretKindRe.Match(data) {
			return nil
		}
		mf, err := parseManifest(p, data)
		if err != nil {
			a.notes = append(a.notes, fmt.Sprintf("%s: cannot parse, skipped: %v", a.rel(p), err))
			return nil
		}
		for _, name := range mf.skipped {
			a.skipped = append(a.skipped, esRow{name, a.rel(p)})
		}
		if len(mf.secrets) > 0 {
			a.manifests = append(a.manifests, mf)
		}
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	for _, k := range a.kusts {
		if k.root == nil || k.excluded {
			continue
		}
		gens, err := parseGenerators(k, &a.notes, a.rel)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied = append(denied, err.Error())
				continue
			}
			return err
		}
		k.gens = gens
		a.gens = append(a.gens, gens...)
	}
	if len(denied) > 0 {
		return fmt.Errorf("permission denied, stopping. Fix access and rerun:\n  %s", strings.Join(denied, "\n  "))
	}
	return nil
}

// printFound prints the Secrets table and reports whether there is work.
func (a *app) printFound() bool {
	type row struct{ name, source, path string }
	var rows []row
	for _, mf := range a.manifests {
		for _, s := range mf.secrets {
			rows = append(rows, row{s.name, "manifest", a.rel(mf.path)})
		}
	}
	for _, g := range a.gens {
		rows = append(rows, row{g.sec.name, "secretGenerator", a.rel(g.kust.path)})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].path != rows[j].path {
			return rows[i].path < rows[j].path
		}
		return rows[i].name < rows[j].name
	})
	defer a.printSkipped()
	defer a.printExcluded()
	a.section("Secrets found")
	if len(rows) == 0 {
		fmt.Fprintln(a.out, "none")
		a.printNotes()
		return false
	}
	tw := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SECRET\tSOURCE\tPATH")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.name, r.source, r.path)
	}
	tw.Flush()
	return true
}

func (a *app) isExcluded(p string) bool {
	rel := filepath.ToSlash(a.rel(p))
	hit := false
	for _, e := range a.excludes {
		if e.match(rel) {
			e.used = true
			hit = true
		}
	}
	return hit
}

func (a *app) printExcluded() {
	var unused []string
	for _, e := range a.excludes {
		if !e.used {
			unused = append(unused, e.pattern)
		}
	}
	if len(a.excluded) == 0 && len(unused) == 0 {
		return
	}
	a.section("Excluded by --exclude")
	for _, p := range a.excluded {
		fmt.Fprintln(a.out, "- "+p)
	}
	for _, p := range unused {
		fmt.Fprintf(a.out, "- pattern %q matched nothing\n", p)
	}
}

func (a *app) printSkipped() {
	if len(a.skipped) == 0 {
		return
	}
	a.section("Skipped: " + saTokenType + " (Kubernetes fills the token)")
	fmt.Fprintln(a.out, "Not converted. Their files and kustomization entries are left alone.")
	tw := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SECRET\tPATH")
	for _, r := range a.skipped {
		fmt.Fprintf(tw, "%s\t%s\n", r.name, r.path)
	}
	tw.Flush()
}

// plan renders every output file and kustomization edit in memory.
func (a *app) plan() error {
	a.files = map[string][]byte{}
	a.changed = map[string]bool{}
	claim := func(out string) string {
		if _, ok := a.files[out]; ok {
			return "skipped: " + a.rel(out) + " is produced by another source"
		}
		if _, err := os.Lstat(out); err == nil {
			return "skipped: " + a.rel(out) + " already exists"
		}
		return ""
	}

	for _, mf := range a.manifests {
		if mf.status = claim(mf.out); mf.status != "" {
			continue
		}
		var docs []*yaml.Node
		for _, s := range mf.secrets {
			docs = append(docs, s.externalSecret(a.store))
		}
		data, err := encodeDocs(docs)
		if err != nil {
			return fmt.Errorf("%s: %w", a.rel(mf.path), err)
		}
		a.files[mf.out] = data
		mf.converted = true
		mf.status = "-> " + a.rel(mf.out)
	}
	for _, g := range a.gens {
		if g.status = claim(g.out); g.status != "" {
			continue
		}
		data, err := encodeDocs([]*yaml.Node{g.sec.externalSecret(a.store)})
		if err != nil {
			return fmt.Errorf("%s: %w", a.rel(g.kust.path), err)
		}
		a.files[g.out] = data
		g.converted = true
		g.status = "-> " + a.rel(g.out)
	}

	for _, k := range a.kusts {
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
				g.status += "; generator NOT commented out: " + err.Error()
				continue
			}
			commentOut(lines, start, end, dash)
			g.start, g.end, g.commented = start, end, true
			added = append(added, filepath.Base(g.out))
			g.status += "; generator commented out"
		}
		text = joinLines(lines)
		if len(added) > 0 {
			t, err := addResources(text, added)
			if err != nil {
				a.notes = append(a.notes, fmt.Sprintf("%s: add %s to resources manually: %v",
					a.rel(k.path), strings.Join(added, ", "), err))
			} else {
				text = t
				for _, g := range k.gens {
					if g.converted && g.commented {
						g.status += ", added to resources"
					}
				}
			}
		}
		for _, mf := range a.manifests {
			if !mf.converted || mf.mixed || filepath.Dir(mf.path) != filepath.Dir(k.path) {
				continue
			}
			text, mf.kustStatus = replaceResource(text, filepath.Base(mf.path), filepath.Base(mf.out))
		}
		if text != k.text {
			a.files[k.path] = []byte(text)
		}
	}

	for _, mf := range a.manifests {
		switch {
		case !mf.converted:
		case mf.mixed:
			mf.kustStatus = "MIXED KINDS: kustomization not edited, split the file manually"
		case mf.kustStatus == "":
			mf.kustStatus = "no kustomization in its directory"
		}
		if mf.converted {
			for _, s := range mf.secrets {
				a.esRows = append(a.esRows, esRow{s.name, a.rel(mf.out)})
			}
		}
	}
	for _, g := range a.gens {
		if g.converted {
			a.esRows = append(a.esRows, esRow{g.sec.name, a.rel(g.out)})
		}
	}
	for p := range a.files {
		a.changed[filepath.Dir(p)] = true
	}
	return nil
}

func (a *app) checkWritable() error {
	var bad []string
	for p := range a.files {
		target := p
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			target = filepath.Dir(p)
		}
		if err := syscall.Access(target, 0x2 /* W_OK */); err != nil {
			bad = append(bad, a.rel(target)+": "+err.Error())
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("not writable, stopping. Nothing was written:\n  %s", strings.Join(bad, "\n  "))
	}
	return nil
}

func (a *app) write() error {
	paths := make([]string, 0, len(a.files))
	for p := range a.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		mode := fs.FileMode(0o644)
		if st, err := os.Stat(p); err == nil {
			mode = st.Mode().Perm()
		}
		if err := os.WriteFile(p, a.files[p], mode); err != nil {
			return err
		}
		a.logf("wrote %s", a.rel(p))
	}
	return nil
}

func (a *app) section(title string) {
	fmt.Fprintf(a.out, "\n== %s\n", title)
}

func (a *app) printNotes() {
	if len(a.notes) == 0 {
		return
	}
	a.section("Notes")
	for _, n := range a.notes {
		fmt.Fprintln(a.out, "- "+n)
	}
}

func (a *app) report() {
	verb := "Changes"
	if a.dryRun {
		verb = "Planned changes (dry run, nothing written)"
	}
	a.section(verb)
	for _, mf := range a.manifests {
		fmt.Fprintf(a.out, "- %s %s", a.rel(mf.path), mf.status)
		if mf.kustStatus != "" {
			fmt.Fprintf(a.out, "; %s", mf.kustStatus)
		}
		fmt.Fprintln(a.out)
	}
	for _, g := range a.gens {
		fmt.Fprintf(a.out, "- %s secretGenerator %s %s\n", a.rel(g.kust.path), g.sec.name, g.status)
		if g.behavior != "" && g.behavior != "create" {
			fmt.Fprintf(a.out, "  behavior: %s, it modifies a Secret from a base. Check the result.\n", g.behavior)
		}
	}
	var kpaths []string
	for p := range a.files {
		if isKustomization(filepath.Base(p)) {
			kpaths = append(kpaths, a.rel(p))
		}
	}
	sort.Strings(kpaths)
	for _, p := range kpaths {
		fmt.Fprintf(a.out, "- %s updated\n", p)
	}

	a.reportUnreferenced()
	a.reportHashed()
	a.reportTransformers()
	a.reportBase64()
	a.reportDuplicates()
	a.printNotes()
}

func (a *app) reportUnreferenced() {
	var lines []string
	for _, mf := range a.manifests {
		if !mf.converted || mf.mixed || mf.kustStatus == resReplaced || mf.kustStatus == resCommented || mf.kustStatus == resAlready {
			continue
		}
		var by []string
		for _, k := range a.kusts {
			for _, r := range k.resourcePaths() {
				if r == mf.path {
					by = append(by, a.rel(k.path))
				}
			}
		}
		where := "not referenced by any kustomization.yaml"
		if len(by) > 0 {
			where = "referenced only by " + strings.Join(by, ", ") + " (not edited)"
		}
		lines = append(lines, fmt.Sprintf("%s: %s", a.rel(mf.path), where))
	}
	if len(lines) == 0 {
		return
	}
	a.section("Secrets not referenced by a kustomization.yaml in their directory")
	for _, l := range lines {
		fmt.Fprintln(a.out, "- "+l)
	}
}

// reportHashed lists likely references to generators that had a name hash.
func (a *app) reportHashed() {
	var hashed []*generator
	for _, g := range a.gens {
		if g.converted && g.hashed {
			hashed = append(hashed, g)
		}
	}
	if len(hashed) == 0 {
		return
	}
	a.section("Name suffix hash: references Kustomize used to rewrite")
	fmt.Fprintln(a.out, "These generators had no disableNameSuffixHash. The ExternalSecret has no hash.")
	for _, g := range hashed {
		re := regexp.MustCompile(`(:|-)\s+["']?` + regexp.QuoteMeta(g.sec.name) + `["']?\s*(#.*)?$`)
		fmt.Fprintf(a.out, "- %s (%s)\n", g.sec.name, a.rel(g.kust.path))
		found := false
		for _, p := range a.yamlFiles {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			for i, l := range splitLines(string(data)) {
				if isBlankOrComment(l) || !re.MatchString(l) {
					continue
				}
				if p == g.kust.path && i >= g.start && i <= g.end {
					continue
				}
				fmt.Fprintf(a.out, "    %s:%d: %s\n", a.rel(p), i+1, strings.TrimSpace(l))
				found = true
			}
		}
		if !found {
			fmt.Fprintln(a.out, "    no references found")
		}
	}
}

// reportTransformers flags Kustomize labels/annotations that will land on the
// ExternalSecret rather than the Secret once template.metadata is set.
func (a *app) reportTransformers() {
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
		if mf.converted {
			for _, s := range mf.secrets {
				if s.hasTemplateMeta() {
					add(filepath.Dir(mf.path), s.name)
				}
			}
		}
	}
	for _, g := range a.gens {
		if g.converted && g.sec.hasTemplateMeta() {
			add(filepath.Dir(g.kust.path), g.sec.name)
		}
	}
	var out []string
	for _, k := range a.kusts {
		names, ok := affected[k]
		if !ok {
			continue
		}
		meta := k.transformerMeta()
		if len(meta) == 0 {
			continue
		}
		out = append(out, fmt.Sprintf("%s (affects %s):", a.rel(k.path), strings.Join(names, ", ")))
		for _, m := range meta {
			out = append(out, "    "+m)
		}
	}
	if len(out) == 0 {
		return
	}
	a.section("Kustomize labels/annotations landing on the ExternalSecret, not the Secret")
	fmt.Fprintln(a.out, "Not fixed. FUNCTIONAL ones need template.metadata entries.")
	for _, l := range out {
		if !strings.HasPrefix(l, "    ") {
			l = "- " + l
		}
		fmt.Fprintln(a.out, l)
	}
}

func (a *app) reportBase64() {
	var names []string
	for _, mf := range a.manifests {
		for _, s := range mf.secrets {
			if mf.converted && s.usesData {
				names = append(names, fmt.Sprintf("%s (%s)", s.name, a.rel(mf.path)))
			}
		}
	}
	if len(names) == 0 {
		return
	}
	a.section("Secrets using base64 data")
	fmt.Fprintln(a.out, "1Password must hold the raw, decoded values:")
	for _, n := range names {
		fmt.Fprintln(a.out, "- "+n)
	}
}

func (a *app) reportDuplicates() {
	where := map[string][]string{}
	for _, mf := range a.manifests {
		for _, s := range mf.secrets {
			where[s.name] = append(where[s.name], a.rel(mf.path))
		}
	}
	for _, g := range a.gens {
		where[g.sec.name] = append(where[g.sec.name], a.rel(g.kust.path)+" (secretGenerator)")
	}
	var names []string
	for n, w := range where {
		if len(w) > 1 {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	a.section("Same Secret name in multiple places (shared 1Password item)")
	for _, n := range names {
		fmt.Fprintf(a.out, "- %s: %s\n", n, strings.Join(where[n], ", "))
	}
}

// build runs kustomize build on every changed dir and its parents.
func (a *app) build() {
	a.section("kustomize build")
	if _, err := exec.LookPath("kustomize"); err != nil {
		fmt.Fprintln(a.out, "kustomize not found in PATH, skipped")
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
	if len(sorted) == 0 {
		fmt.Fprintln(a.out, "no kustomization in changed directories")
		return
	}
	tw := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "DIR\tRESULT\tExternalSecret\tSecret")
	for _, d := range sorted {
		es, sec, err := kustomizeBuild(d)
		if err != nil {
			fmt.Fprintf(tw, "%s\tFAILED: %s\t-\t-\n", a.rel(d), firstLine(err.Error()))
			continue
		}
		fmt.Fprintf(tw, "%s\tok\t%d\t%d\n", a.rel(d), es, sec)
	}
	tw.Flush()
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

func (a *app) printESTable() {
	title := "ExternalSecrets"
	if a.dryRun {
		title += " (planned)"
	}
	a.section(title)
	if len(a.esRows) == 0 {
		fmt.Fprintln(a.out, "none")
		return
	}
	sort.SliceStable(a.esRows, func(i, j int) bool {
		if a.esRows[i].path != a.esRows[j].path {
			return a.esRows[i].path < a.esRows[j].path
		}
		return a.esRows[i].name < a.esRows[j].name
	})
	tw := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tPATH")
	for _, r := range a.esRows {
		fmt.Fprintf(tw, "%s\t%s\n", r.name, r.path)
	}
	tw.Flush()
}
