// Command k8s-to-1pass moves Kubernetes Secrets to 1Password and rewires the
// manifests to External Secrets Operator, in three ordered steps:
//
//  1. migrate  every Secret to a 1Password item (k8s-sec-to-1pass-it)
//  2. convert  every migrated Secret to an ExternalSecret (k8s-sec-to-eso-es)
//  3. delete   every converted Secret from the files (k8s-sec-del)
//
// Sources: documents with kind: Secret (multi-document files supported) and
// kustomize secretGenerator entries (literals, files, envs, env). Files with
// neither are skipped completely, e.g. a kubernetes.io/service-account-token
// Secret.
//
// A Secret moves on to step 2 and 3 only when its 1Password item is CREATED
// or EXISTS (PLANNED in a dry run). Anything else is kept untouched and
// reported.
//
// 1Password item title: <namespace>_<secret name>. The namespace is the one of
// the Secret, else the namespace: of the kustomization.yaml in its directory
// or above, else of the only kustomization.yaml referencing its directory.
// A Secret without a namespace is skipped and reported.
//
// Vault and ClusterSecretStore, per Secret:
//   - OP_VAULT_SINGLE / ESO_CLUSTER_SECRET_STORE_SINGLE set: used for every
//     Secret, overlays/<env> is ignored.
//   - otherwise the first overlays/<env> in the path of the Secret (relative
//     to DIR) picks OP_VAULT_MULTI_<ENV> / ESO_CLUSTER_SECRET_STORE_MULTI_<ENV>
//     (env upper case, other characters become _).
//   - a Secret outside overlays/<env> uses OP_VAULT_MULTI_DEFAULT /
//     ESO_CLUSTER_SECRET_STORE_MULTI_DEFAULT.
//   - no such variable: NO_VAULT or NO_STORE, nothing is done for the Secret.
//
// Startup needs OP_VAULT_SINGLE or at least one OP_VAULT_MULTI_<ENV>, and the
// same for ESO_CLUSTER_SECRET_STORE_* (also for --dry-run). ExternalSecret
// remoteRef.key is <item title>/<field label>.
//
// Logs go to stderr. The results table and totals go to stdout.
//
// Usage: k8s-to-1pass [--dry-run] [--debug] [--import-ssh-key] [--only-first]
//
//	[--exclude PATTERN]... DIR
//
//	--dry-run          read the vault, print the plan, write nothing
//	--debug            log every op call, a redacted view of its input
//	                   (labels, types, value lengths; never values) and op's stderr
//	--import-ssh-key   create SSH Key items anyway: private key as a concealed
//	                   field, public key, fingerprint and key type from ssh-keygen
//	--only-first       do all steps, but only for the first Secret found
//	--exclude PATTERN  ignore files and directories matching PATTERN, a glob
//	                   on the path relative to DIR (*, ?, ** for any depth).
//	                   A pattern without "/" also matches the base name.
//	                   Repeatable. An excluded kustomization.yaml is never
//	                   edited and its secretGenerators are not handled.
//
// Env:      OP_ACCOUNT, OP_VAULT_SINGLE | OP_VAULT_MULTI_<ENV>|DEFAULT,
// ESO_CLUSTER_SECRET_STORE_SINGLE | ESO_CLUSTER_SECRET_STORE_MULTI_<ENV>|DEFAULT
// Requires: op 2.x, ssh-keygen (with --import-ssh-key), kustomize (optional,
// final build check)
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
)

const (
	refreshInterval = "12h"
	// noNamespacePrefix replaces the namespace in the item title of a Secret
	// without one.
	noNamespacePrefix = "base"
	vaultSingle       = "OP_VAULT_SINGLE"
	vaultMulti        = "OP_VAULT_MULTI_"
	storeSingle       = "ESO_CLUSTER_SECRET_STORE_SINGLE"
	storeMulti        = "ESO_CLUSTER_SECRET_STORE_MULTI_"
)

type options struct {
	dryRun, debug, importSSH, onlyFirst bool
	excludes                            []*exclude
	root                                string
}

type app struct {
	options
	store string
	vault string
	out   io.Writer
	log   io.Writer
	op    *opCLI
	tmp   string

	vaultTitles map[string]map[string]bool // per vault
	runTitles   map[string]*runItem

	manifests []*manifestFile
	kusts     []*kustomization
	kustByDir map[string]*kustomization
	gens      []*generator
	secrets   []*secret
	notes     []string
	excluded  []string
	skipped   int // Secrets left out by --only-first

	files   map[string][]byte // step 2 writes
	ktext   map[string]string // kustomization text after step 2
	changed map[string]bool   // dirs with written or deleted files
	failed  bool
	builds  []string
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		usage(2)
	}
	if opts == nil {
		usage(0)
	}
	abs, err := filepath.Abs(opts.root)
	if err != nil {
		die(err)
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		die(fmt.Errorf("'%s' is not a directory", opts.root))
	}
	opts.root = abs
	a := &app{options: *opts, out: os.Stdout, log: os.Stderr}
	a.store = os.Getenv(storeSingle)
	a.vault = os.Getenv(vaultSingle)
	if err := a.checkEnv(); err != nil {
		die(err)
	}
	if err := a.run(); err != nil {
		die(err)
	}
	if a.failed {
		a.logf("Some steps failed. Rerun with --debug for op calls and errors.")
		os.Exit(1)
	}
}

func parseArgs(args []string) (*options, error) {
	o := &options{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--dry-run":
			o.dryRun = true
		case arg == "--debug":
			o.debug = true
		case arg == "--import-ssh-key":
			o.importSSH = true
		case arg == "--only-first":
			o.onlyFirst = true
		case arg == "--exclude" || strings.HasPrefix(arg, "--exclude="):
			pat, ok := strings.CutPrefix(arg, "--exclude=")
			if !ok {
				if i+1 >= len(args) {
					return nil, errors.New("--exclude needs a pattern")
				}
				i++
				pat = args[i]
			}
			if pat == "" {
				return nil, errors.New("empty --exclude pattern")
			}
			o.excludes = append(o.excludes, newExclude(pat))
		case arg == "-h" || arg == "--help":
			return nil, nil
		case strings.HasPrefix(arg, "-"):
			return nil, fmt.Errorf("unknown option %s", arg)
		case o.root != "":
			return nil, errors.New("only one DIR allowed")
		default:
			o.root = arg
		}
	}
	if o.root == "" {
		return nil, errors.New("DIR is missing")
	}
	return o, nil
}

func usage(code int) {
	fmt.Fprintf(os.Stderr, "usage: %s [--dry-run] [--debug] [--import-ssh-key] [--only-first] [--exclude PATTERN]... DIR\n"+
		"env: OP_ACCOUNT, %s or %s<ENV>|DEFAULT, %s or %s<ENV>|DEFAULT\n",
		filepath.Base(os.Args[0]), vaultSingle, vaultMulti, storeSingle, storeMulti)
	os.Exit(code)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func (a *app) logf(format string, args ...any) { fmt.Fprintf(a.log, format+"\n", args...) }

func (a *app) dbg(format string, args ...any) {
	if a.debug {
		a.logf("[debug] "+format, args...)
	}
}

func (a *app) rel(p string) string {
	r, err := filepath.Rel(a.root, p)
	if err != nil {
		return p
	}
	return r
}

func (a *app) checkEnv() error {
	if _, err := exec.LookPath("op"); err != nil {
		return errors.New("op not found in PATH")
	}
	if a.importSSH {
		if _, err := exec.LookPath("ssh-keygen"); err != nil {
			return errors.New("ssh-keygen not found in PATH (needed by --import-ssh-key)")
		}
	}
	if os.Getenv("OP_ACCOUNT") == "" {
		return errors.New("OP_ACCOUNT is not set")
	}
	if a.vault == "" && !anyEnv(vaultMulti) {
		return fmt.Errorf("set %s, or at least one %s<ENV>", vaultSingle, vaultMulti)
	}
	if !a.storeConfigured() {
		return fmt.Errorf("set %s, or at least one %s<ENV>", storeSingle, storeMulti)
	}
	if a.vault != "" && anyEnv(vaultMulti) {
		a.logf("%s is set, %s* is ignored", vaultSingle, vaultMulti)
	}
	if a.store != "" && anyEnv(storeMulti) {
		a.logf("%s is set, %s* is ignored", storeSingle, storeMulti)
	}
	return nil
}

// anyEnv reports whether a variable with the prefix is set and not empty.
func anyEnv(prefix string) bool {
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, prefix) && v != "" {
			return true
		}
	}
	return false
}

func (a *app) storeConfigured() bool { return a.store != "" || anyEnv(storeMulti) }

func (a *app) run() error {
	tmp, err := os.MkdirTemp("", "k8s-to-1pass")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	a.tmp = tmp
	if a.op == nil {
		a.op = &opCLI{debug: a.debug, logf: a.logf}
	}
	a.runTitles = map[string]*runItem{}

	mode := ""
	if a.dryRun {
		mode = " (dry run, nothing is written)"
	}
	a.logf("scanning %s%s", a.root, mode)
	if err := a.discover(); err != nil {
		return err
	}
	a.prepareSecrets()
	todo := 0
	for _, s := range a.secrets {
		if s.selected && s.opStatus == "" {
			todo++
		}
	}
	only := ""
	if a.onlyFirst {
		only = fmt.Sprintf(", only the first is processed (%d left out)", a.skipped)
	}
	a.logf("found %d Secret(s)%s", len(a.secrets)+a.skipped, only)

	if todo > 0 {
		if !a.dryRun {
			if err := a.checkWritable(); err != nil {
				return err
			}
		}
		a.vaultTitles = map[string]map[string]bool{}
		for _, v := range a.vaultsInUse() {
			a.logf("loading vault '%s'", v)
			if a.vaultTitles[v], err = a.op.vaultTitles(v); err != nil {
				return err
			}
			a.logf("  %d existing items", len(a.vaultTitles[v]))
		}
	}

	a.logf("== step 1/3: migrate Secrets to 1Password items")
	a.migrate()
	a.logf("== step 2/3: convert Secrets to ExternalSecrets")
	if err := a.convert(); err != nil {
		return err
	}
	a.logf("== step 3/3: delete Secrets")
	if err := a.deleteSecrets(); err != nil {
		return err
	}
	if !a.dryRun {
		a.build()
	}
	a.printNotes()
	a.printResults()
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
		hint := secretHint.Match(data)
		if kust {
			a.dbg("file %s", a.rel(p))
			k := &kustomization{path: p, text: string(data), excluded: excluded}
			if excluded {
				a.excluded = append(a.excluded, a.rel(p)+" (not edited, secretGenerators not handled)")
			}
			if k.root, err = parseRoot(k.text); err != nil && hint {
				a.notes = append(a.notes, fmt.Sprintf("%s: cannot parse: %v", a.rel(p), err))
			}
			a.kusts = append(a.kusts, k)
			a.kustByDir[filepath.Dir(p)] = k
			return nil
		}
		if !hint {
			a.dbg("file %s: no Secret, skipped", a.rel(p))
			return nil
		}
		a.dbg("file %s", a.rel(p))
		mf, err := parseManifest(p, data, a.logf)
		if err != nil {
			a.secrets = append(a.secrets, &secret{name: "-", src: a.rel(p), relPath: a.rel(p),
				opStatus: "PARSE_ERROR", opNote: firstLine(err.Error())})
			return nil
		}
		for i, s := range mf.secrets {
			s.src, s.relPath, s.dir, s.index = a.rel(p), a.rel(p), filepath.Dir(p), i
		}
		if len(mf.secrets) > 0 {
			a.manifests = append(a.manifests, mf)
			a.secrets = append(a.secrets, mf.secrets...)
		}
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	patches := map[string]string{}
	for _, k := range a.kusts {
		for p, by := range k.patchPaths() {
			patches[p] = by
		}
	}
	for _, mf := range a.manifests {
		if by, ok := patches[mf.path]; ok {
			for _, s := range mf.secrets {
				s.opStatus = "PATCH"
				s.opNote = "listed as a patch by " + a.rel(by) + ", not a full Secret"
			}
		}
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
		for _, g := range gens {
			a.secrets = append(a.secrets, g.sec)
		}
	}
	if len(denied) > 0 {
		return fmt.Errorf("permission denied, stopping. Fix access and rerun:\n  %s", strings.Join(denied, "\n  "))
	}
	return nil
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

// prepareSecrets sorts the Secrets, resolves namespaces, applies --only-first.
func (a *app) prepareSecrets() {
	sort.SliceStable(a.secrets, func(i, j int) bool {
		x, y := a.secrets[i], a.secrets[j]
		if x.relPath != y.relPath {
			return x.relPath < y.relPath
		}
		if x.order != y.order {
			return x.order < y.order
		}
		return x.index < y.index
	})
	if a.onlyFirst && len(a.secrets) > 1 {
		a.skipped = len(a.secrets) - 1
		a.secrets = a.secrets[:1]
	}
	for _, s := range a.secrets {
		s.selected = true
		if s.opStatus == "" && s.name == "" {
			s.opStatus, s.opNote = "NO_NAME", "missing metadata.name"
		}
		if s.opStatus == "" && s.namespace == "" {
			ns, note := a.namespaceFor(s)
			if ns == "" {
				ns = noNamespacePrefix
				s.preNote = "no namespace found, item title starts with " + noNamespacePrefix
				if note != "" {
					s.preNote = note + ", item title starts with " + noNamespacePrefix
				}
			}
			s.namespace = ns
		}
		if s.opStatus == "" {
			s.vault, s.opNote = a.pickEnv(s, a.vault, vaultMulti)
			if s.vault == "" {
				s.opStatus = "NO_VAULT"
			}
		}
		if s.opStatus == "" {
			if s.store, s.opNote = a.pickEnv(s, a.store, storeMulti); s.store == "" {
				s.opStatus = "NO_STORE"
			}
		}
	}
	a.applyNameAffixes()
}

// applyNameAffixes handles Secrets that would get the same item title in the
// same vault, from different sources. Their title uses the name as Kustomize
// builds it: namePrefix of the kustomizations above the Secret, else their
// nameSuffix. Without either, the title stays and the migration reports a
// conflict when the values differ.
func (a *app) applyNameAffixes() {
	groups := map[string][]*secret{}
	for _, s := range a.secrets {
		if s.opStatus == "" {
			k := s.vault + "\x00" + s.namespace + "_" + s.name
			groups[k] = append(groups[k], s)
		}
	}
	for _, g := range groups {
		srcs := map[string]bool{}
		for _, s := range g {
			srcs[s.src] = true
		}
		if len(srcs) < 2 {
			continue
		}
		for _, s := range g {
			pre, suf := a.nameAffixes(s)
			switch {
			case pre != "":
				s.titleName = pre + s.name
				s.preNote = joinNote(s.preNote, "same title as another Secret, namePrefix "+pre+" applied")
			case suf != "":
				s.titleName = s.name + suf
				s.preNote = joinNote(s.preNote, "same title as another Secret, nameSuffix "+suf+" applied")
			}
		}
	}
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// nameAffixes collects namePrefix and nameSuffix from the kustomizations of
// the Secret's directory and its parents, the way Kustomize composes them:
// outer prefixes first, inner suffixes first.
func (a *app) nameAffixes(s *secret) (string, string) {
	var pre, suf []string
	for d := s.dir; ; d = filepath.Dir(d) {
		if k := a.kustByDir[d]; k != nil && k.root != nil {
			if v := scalarOf(k.root, "namePrefix"); v != "" {
				pre = append([]string{v}, pre...)
			}
			if v := scalarOf(k.root, "nameSuffix"); v != "" {
				suf = append(suf, v)
			}
		}
		if d == a.root || d == filepath.Dir(d) {
			break
		}
	}
	return strings.Join(pre, ""), strings.Join(suf, "")
}

// namespaceFor looks for namespace: in the kustomization of the Secret's
// directory and its parents, then in the kustomizations that list it.
func (a *app) namespaceFor(s *secret) (string, string) {
	for d := s.dir; ; d = filepath.Dir(d) {
		if k := a.kustByDir[d]; k != nil {
			if ns := scalarOf(k.root, "namespace"); ns != "" {
				return ns, ""
			}
		}
		if d == a.root || d == filepath.Dir(d) {
			break
		}
	}
	file := ""
	if s.mf != nil {
		file = filepath.Join(s.dir, filepath.Base(s.mf.path))
	}
	found := map[string]bool{}
	for _, k := range a.kusts {
		ns := scalarOf(k.root, "namespace")
		if ns == "" {
			continue
		}
		kdir := filepath.Dir(k.path)
		for _, field := range []string{"resources", "bases", "components"} {
			for _, n := range seqItems(valueOf(k.root, field)) {
				p := filepath.Clean(filepath.Join(kdir, n.Value))
				if p == s.dir || (file != "" && p == file) {
					found[ns] = true
				}
			}
		}
	}
	var l []string
	for ns := range found {
		l = append(l, ns)
	}
	sort.Strings(l)
	switch len(l) {
	case 0:
		return "", ""
	case 1:
		return l[0], ""
	}
	return "", "namespace is ambiguous, kustomizations listing it use: " + strings.Join(l, ", ")
}

// checkWritable fails before anything is written when a file or directory
// that a later step may change is not writable.
func (a *app) checkWritable() error {
	paths := map[string]bool{}
	add := func(p string) {
		paths[p] = true
		paths[filepath.Dir(p)] = true
	}
	for _, mf := range a.manifests {
		add(mf.path)
		add(mf.out)
	}
	for _, k := range a.kusts {
		if !k.excluded {
			add(k.path)
		}
	}
	for _, g := range a.gens {
		add(g.out)
		for _, r := range g.refs {
			add(r)
		}
	}
	var bad []string
	for p := range paths {
		target := p
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			continue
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

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

func (a *app) printNotes() {
	var lines []string
	lines = append(lines, a.notes...)
	for _, p := range a.excluded {
		lines = append(lines, "excluded: "+p)
	}
	for _, e := range a.excludes {
		if !e.used {
			lines = append(lines, fmt.Sprintf("--exclude pattern %q matched nothing", e.pattern))
		}
	}
	if len(lines) == 0 {
		return
	}
	a.logf("== notes")
	for _, l := range lines {
		a.logf("- %s", l)
	}
}

var overlayRe = regexp.MustCompile(`(?:^|/)overlays/([^/]+)/`)

// envSuffix turns an overlay env into a variable suffix: gke-test -> GKE_TEST.
func envSuffix(env string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 32
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		}
		return '_'
	}, env)
}

// pickEnv returns the single value when set. Otherwise it reads the variable
// prefix+<ENV> of the first overlays/<env> in the Secret's path, or
// prefix+DEFAULT when there is none. It returns the note to show when the
// variable is not set.
func (a *app) pickEnv(s *secret, single, prefix string) (string, string) {
	if single != "" {
		return single, ""
	}
	name, env := prefix+"DEFAULT", "no overlays/<env> in path"
	if m := overlayRe.FindStringSubmatch(filepath.ToSlash(s.relPath)); m != nil {
		name, env = prefix+envSuffix(m[1]), "env "+m[1]
	}
	if v := os.Getenv(name); v != "" {
		return v, ""
	}
	return "", name + " is not set (" + env + ")"
}

// vaultsInUse lists the vaults of the Secrets that will be migrated.
func (a *app) vaultsInUse() []string {
	set := map[string]bool{}
	for _, s := range a.secrets {
		if s.opStatus == "" && s.vault != "" {
			set[s.vault] = true
		}
	}
	var out []string
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
