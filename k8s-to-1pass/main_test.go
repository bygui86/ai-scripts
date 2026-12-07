package main

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// useStub puts a fake "op" first in PATH. It never talks to 1Password.
func useStub(t *testing.T) string {
	t.Helper()
	stub, err := filepath.Abs("op-stub/op")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := "#!/bin/bash\nexec bash \"" + stub + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "op"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	log := filepath.Join(t.TempDir(), "op.log")
	t.Setenv("STUB_LOG", log)
	return log
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			m[p] = read(t, p)
		}
		return nil
	})
	return m
}

func mustContain(t *testing.T, name, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s: missing %q in:\n%s", name, w, got)
		}
	}
}

func mustNotContain(t *testing.T, name, got string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		if strings.Contains(got, b) {
			t.Errorf("%s: unexpected %q in:\n%s", name, b, got)
		}
	}
}

type result struct {
	a        *app
	out, log string
}

func runApp(t *testing.T, root string, mut func(*app)) result {
	t.Helper()
	var out, log bytes.Buffer
	a := &app{options: options{root: root}, store: "onepassword", vault: "v", out: &out, log: &log}
	if mut != nil {
		mut(a)
	}
	if err := a.run(); err != nil {
		t.Fatalf("run: %v\n%s", err, log.String())
	}
	return result{a, out.String(), log.String()}
}

// tree is a small repo: a Secret file, a generator, a ConfigMap and a
// service-account-token Secret. The namespace comes from kustomization.yaml.
var tree = map[string]string{
	"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: ns1
resources:
- cm.yaml
- secret.yaml
- sa.yaml
secretGenerator:
- name: gen1
  literals:
  - L1=v1
  envs:
  - app.env
  files:
  - ca.pem
  options:
    disableNameSuffixHash: true
`,
	"app.env": "# c\nE1=e1\nE2=e2\n",
	"ca.pem":  "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  a: b\n",
	"secret.yaml": `apiVersion: v1
kind: Secret
metadata:
  name: creds
stringData:
  username: u
  password: p
---
apiVersion: v1
kind: Secret
metadata:
  name: apitok
data:
  token: dG9r
`,
	"sa.yaml":          "apiVersion: v1\nkind: Secret\nmetadata:\n  name: sa\ntype: kubernetes.io/service-account-token\n",
	"plain/other.yaml": "apiVersion: v1\nkind: Deployment\nmetadata:\n  name: d\n",
}

func TestEndToEnd(t *testing.T) {
	oplog := useStub(t)
	root := t.TempDir()
	writeTree(t, root, tree)
	r := runApp(t, root, nil)
	t.Log("\n" + r.out)

	// Step 1: items named <namespace>_<name>, labels from the categorisation.
	ops := read(t, oplog)
	mustContain(t, "op log", ops, "ns1_creds", "ns1_apitok", "ns1_gen1", `"category":"LOGIN"`, `"category":"API_CREDENTIAL"`)
	mustContain(t, "op log (document)", ops, "document create")
	mustNotContain(t, "op log", ops, "ns1_sa", "ns1_cm")

	// Step 2: ExternalSecrets point at the item and the field label.
	es := read(t, filepath.Join(root, "externalsecret.yaml"))
	mustContain(t, "externalsecret.yaml", es,
		"name: creds", "name: apitok", "kind: ExternalSecret",
		"key: ns1_creds/username", "key: ns1_creds/password", "key: ns1_apitok/credential",
		"name: onepassword")
	ges := read(t, filepath.Join(root, "gen1-externalsecret.yaml"))
	mustContain(t, "gen1-externalsecret.yaml", ges, "secretKey: L1", "secretKey: E1", "secretKey: ca.pem", "ns1_gen1/")

	// Step 3: Secrets, generator and its files are gone.
	if exists(filepath.Join(root, "secret.yaml")) || exists(filepath.Join(root, "app.env")) || exists(filepath.Join(root, "ca.pem")) {
		t.Errorf("Secret files should be deleted")
	}
	k := read(t, filepath.Join(root, "kustomization.yaml"))
	mustContain(t, "kustomization.yaml", k, "- externalsecret.yaml", "- gen1-externalsecret.yaml", "- sa.yaml", "- cm.yaml")
	mustNotContain(t, "kustomization.yaml", k, "secretGenerator", "- secret.yaml", "# -", "name: gen1")
	if !exists(filepath.Join(root, "sa.yaml")) {
		t.Errorf("service-account-token Secret must stay")
	}

	// Logs on stderr, table and totals on stdout.
	mustContain(t, "stdout", r.out, "Totals:", "Reconciliation:", "SECRET", "ns1/creds", "ns1/apitok", "ns1/gen1")
	mustContain(t, "stderr", r.log, "step 1/3", "step 2/3", "step 3/3")
	mustNotContain(t, "stdout", r.out, "step 1/3", "scanning")
	mustNotContain(t, "stderr", r.log, "Totals:")
	mustNotContain(t, "stdout", r.out, "ns1/sa", "cm")
	if strings.Count(r.out, "CREATED") < 3 || strings.Count(r.out, "DELETED") < 3 {
		t.Errorf("want 3 CREATED and 3 DELETED rows:\n%s", r.out)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	oplog := useStub(t)
	root := t.TempDir()
	writeTree(t, root, tree)
	before := snapshot(t, root)
	r := runApp(t, root, func(a *app) { a.dryRun = true })
	after := snapshot(t, root)
	if len(before) != len(after) {
		t.Errorf("file count changed: %d -> %d", len(before), len(after))
	}
	for p, c := range before {
		if after[p] != c {
			t.Errorf("%s changed in dry run", p)
		}
	}
	mustContain(t, "stdout", r.out, "PLANNED", "dry run")
	mustContain(t, "stderr", r.log, "[dry-run]")
	ops := read(t, oplog)
	mustNotContain(t, "op log", ops, "item create", "document create")
}

func TestOnlyFirst(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, tree)
	r := runApp(t, root, func(a *app) { a.onlyFirst = true })
	// Sorted: kustomization.yaml (generator) comes before secret.yaml.
	mustContain(t, "stdout", r.out, "ns1/gen1", "Not processed (--only-first): 2")
	mustNotContain(t, "stdout", r.out, "ns1/creds", "ns1/apitok")
	if !exists(filepath.Join(root, "secret.yaml")) {
		t.Errorf("secret.yaml must stay with --only-first")
	}
	if exists(filepath.Join(root, "app.env")) || !exists(filepath.Join(root, "gen1-externalsecret.yaml")) {
		t.Errorf("first Secret should be fully processed")
	}
}

func TestExclude(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, tree)
	r := runApp(t, root, func(a *app) { a.excludes = []*exclude{newExclude("secret.yaml")} })
	mustNotContain(t, "stdout", r.out, "ns1/creds")
	if !exists(filepath.Join(root, "secret.yaml")) {
		t.Errorf("excluded file must stay")
	}
	mustContain(t, "stderr", r.log, "excluded: secret.yaml")
}

func TestExcludedKustomizationIsNotEdited(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, tree)
	before := read(t, filepath.Join(root, "kustomization.yaml"))
	r := runApp(t, root, func(a *app) { a.excludes = []*exclude{newExclude("kustomization.yaml")} })
	if got := read(t, filepath.Join(root, "kustomization.yaml")); got != before {
		t.Errorf("excluded kustomization edited:\n%s", got)
	}
	// Secret.yaml cannot be deleted: the kustomization still lists it.
	if !exists(filepath.Join(root, "secret.yaml")) {
		t.Errorf("secret.yaml is still listed, must be kept")
	}
	mustContain(t, "stdout", r.out, "KEPT", "still listed by kustomization.yaml")
	// The namespace still comes from the excluded kustomization.
	mustContain(t, "stdout", r.out, "ns1/creds")
}

func TestFailedItemKeepsSecret(t *testing.T) {
	useStub(t)
	t.Setenv("STUB_FAIL_ON", "ns1_creds")
	root := t.TempDir()
	writeTree(t, root, tree)
	r := runApp(t, root, nil)
	if !r.a.failed {
		t.Errorf("failure not recorded")
	}
	s := read(t, filepath.Join(root, "secret.yaml"))
	mustContain(t, "secret.yaml", s, "name: creds")
	mustNotContain(t, "secret.yaml", s, "name: apitok")
	k := read(t, filepath.Join(root, "kustomization.yaml"))
	// File not fully converted: kustomization keeps listing it.
	mustContain(t, "kustomization.yaml", k, "- secret.yaml")
	mustContain(t, "stdout", r.out, "FAILED")
}

func TestExistingItemIsReused(t *testing.T) {
	oplog := useStub(t)
	t.Setenv("STUB_LIST", `[{"title":"ns1_creds"}]`)
	root := t.TempDir()
	writeTree(t, root, tree)
	r := runApp(t, root, nil)
	mustContain(t, "stdout", r.out, "EXISTS")
	mustNotContain(t, "op log", read(t, oplog), `"title":"ns1_creds"`)
	mustContain(t, "externalsecret.yaml", read(t, filepath.Join(root, "externalsecret.yaml")), "ns1_creds/username")
}

func TestNamespaceSources(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		// Namespace in the Secret itself.
		"a/secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s1\n  namespace: own\nstringData:\n  password: x\n",
		// Namespace from the kustomization above.
		"b/c/secret.yaml":      "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s2\nstringData:\n  password: y\n",
		"b/kustomization.yaml": "namespace: fromkust\nresources:\n- c\n",
		// No namespace anywhere.
		"d/secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s3\nstringData:\n  password: z\n",
		// Namespace from the kustomization that lists the directory.
		"base/secret.yaml":           "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s4\nstringData:\n  password: w\n",
		"overlay/kustomization.yaml": "namespace: ov\nresources:\n- ../base\n",
	})
	r := runApp(t, root, func(a *app) { a.dryRun = true })
	mustContain(t, "stdout", r.out, "own/s1", "fromkust/s2", "ov/s4")
	mustContain(t, "stdout", r.out, "base_s3")
	mustNotContain(t, "stdout", r.out, "NO_NAMESPACE")
	// An ExternalSecret keeps the namespace only when the Secret had one.
	r2 := runApp(t, root, nil)
	_ = r2
	mustContain(t, "a/externalsecret.yaml", read(t, filepath.Join(root, "a/externalsecret.yaml")), "namespace: own", "key: own_s1/password")
	mustNotContain(t, "b/c/externalsecret.yaml", read(t, filepath.Join(root, "b/c/externalsecret.yaml")), "namespace:")
	mustContain(t, "d/externalsecret.yaml", read(t, filepath.Join(root, "d/externalsecret.yaml")), "key: base_s3/password")
	mustNotContain(t, "d/externalsecret.yaml", read(t, filepath.Join(root, "d/externalsecret.yaml")), "namespace:")
}

func TestSameTitleDifferentValuesConflicts(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"kustomization.yaml": "namespace: ns\n",
		"p/secret.yaml":      "apiVersion: v1\nkind: Secret\nmetadata:\n  name: same\nstringData:\n  password: one\n",
		"q/secret.yaml":      "apiVersion: v1\nkind: Secret\nmetadata:\n  name: same\nstringData:\n  password: two\n",
		"r/secret.yaml":      "apiVersion: v1\nkind: Secret\nmetadata:\n  name: same\nstringData:\n  password: one\n",
	})
	r := runApp(t, root, nil)
	mustContain(t, "stdout", r.out, "CONFLICT")
	if !exists(filepath.Join(root, "q/secret.yaml")) {
		t.Errorf("conflicting Secret must be kept")
	}
	// Same values share the item and both are converted.
	if exists(filepath.Join(root, "p/secret.yaml")) || exists(filepath.Join(root, "r/secret.yaml")) {
		t.Errorf("Secrets with the same values should be deleted")
	}
}

func TestCategories(t *testing.T) {
	cases := []struct {
		name string
		typ  string
		fs   []field
		want string
	}{
		{"tls", "kubernetes.io/tls", []field{{key: "tls.crt", value: "x"}}, "DOCUMENT"},
		{"cert", "", []field{{key: "a", value: "-----BEGIN CERTIFICATE-----\nx\n"}}, "DOCUMENT"},
		{"pgp", "", []field{{key: "a", value: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n"}}, "DOCUMENT"},
		{"ssh", "", []field{{key: "k", value: "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n"}}, "SSH_KEY"},
		{"ssh type", "kubernetes.io/ssh-auth", []field{{key: "k", value: "x"}}, "SSH_KEY"},
		{"json key is a note", "", []field{{key: "k", value: `{"private_key":"-----BEGIN PRIVATE KEY-----"}`}}, "SECURE_NOTE"},
		{"multiline", "", []field{{key: "k", value: "a\nb\n"}}, "SECURE_NOTE"},
		{"file", "", []field{{key: "k", value: "a", file: true}}, "SECURE_NOTE"},
		{"docker", "kubernetes.io/dockerconfigjson", []field{{key: ".dockerconfigjson", value: "x"}}, "SECURE_NOTE"},
		{"login", "", []field{{key: "user", value: "a"}, {key: "pass", value: "b"}}, "LOGIN"},
		{"basic", "kubernetes.io/basic-auth", []field{{key: "x", value: "a"}}, "LOGIN"},
		{"token", "", []field{{key: "API_KEY", value: "a"}}, "API_CREDENTIAL"},
		{"password", "", []field{{key: "x", value: "a"}}, "PASSWORD"},
	}
	for _, c := range cases {
		if got := category(c.typ, c.fs); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestSecureNoteSplit(t *testing.T) {
	s := &secret{name: "n", typ: "Opaque", fields: []field{
		{key: "a.txt", value: "1\n2\n"}, {key: "b.txt", value: "3\n4\n"}, {key: "plain", value: "x"}}}
	recs := splitRecords(s)
	if len(recs) != 3 || recs[0].name != "n-a.txt" || recs[1].name != "n-b.txt" || recs[2].name != "n" {
		t.Fatalf("unexpected split: %+v", recs)
	}
}

func TestDocumentIsNotParsedWithoutSecret(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"patch.yaml": "- op: add\n  path: /a\n  value: {{ not yaml\n",
		"sa.yaml":    "apiVersion: v1\nkind: Secret\nmetadata:\n  name: sa\ntype: kubernetes.io/service-account-token\n",
	})
	r := runApp(t, root, func(a *app) { a.dryRun = true })
	mustNotContain(t, "stdout", r.out, "PARSE_ERROR", "sa.yaml")
	mustContain(t, "stdout", r.out, "none", "Totals: secrets=0")
}

// The testdata of the two older scripts must run through all three steps.
func TestOldTestdata(t *testing.T) {
	for _, dir := range []string{"testdata/repo", "testdata/flat"} {
		t.Run(dir, func(t *testing.T) {
			useStub(t)
			root := t.TempDir()
			copyTree(t, dir, root)
			// A root kustomization gives every Secret without namespace one.
			if !exists(filepath.Join(root, "kustomization.yaml")) {
				writeTree(t, root, map[string]string{"kustomization.yaml": "namespace: tns\n"})
			} else {
				k := read(t, filepath.Join(root, "kustomization.yaml"))
				writeTree(t, root, map[string]string{"kustomization.yaml": "namespace: tns\n" + k})
			}
			dry := runApp(t, root, func(a *app) { a.dryRun = true })
			mustContain(t, "dry stdout", dry.out, "Totals:")
			wet := runApp(t, root, nil)
			mustContain(t, "wet stdout", wet.out, "Totals:", "Reconciliation:")
			t.Log("\n" + wet.out)
			for _, s := range wet.a.secrets {
				if okStatus(s.opStatus) && !s.esConverted && s.esStatus != "SKIPPED" {
					t.Errorf("%s stored but not converted: %s", s.src, s.esStatus)
				}
				if s.esConverted && !s.deleted && s.delStatus != "KEPT" {
					t.Errorf("%s converted but neither deleted nor kept: %s", s.src, s.delStatus)
				}
			}
		})
	}
}

func TestDebugRedaction(t *testing.T) {
	got := redactArgs([]string{"item", "edit", "id", "pw[password]=secret", "f[file]=/tmp/x"})
	mustNotContain(t, "args", got, "secret")
	mustContain(t, "args", got, "pw[password]=<6 chars>", "f[file]=/tmp/x")
	in := redactStdin([]byte(`{"title":"t","category":"LOGIN","fields":[{"id":"password","type":"CONCEALED","label":"password","value":"hunter2"}]}`))
	mustNotContain(t, "stdin", in, "hunter2")
	mustContain(t, "stdin", in, "password(CONCEALED,7 chars)")
}

func TestDebugLogsOpCalls(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, tree)
	r := runApp(t, root, func(a *app) { a.debug = true })
	mustContain(t, "stderr", r.log, "[debug] op item create", "[debug]   stdin: LOGIN ns1_creds")
	mustNotContain(t, "stderr", r.log, `"value":"p"`)
	mustNotContain(t, "stdout", r.out, "[debug]")
}

func sshTree(t *testing.T) map[string]string {
	t.Helper()
	key := filepath.Join(t.TempDir(), "k")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen: %v %s", err, out)
	}
	priv := read(t, key)
	return map[string]string{
		"kustomization.yaml": "namespace: ns\n",
		"ssh.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: deploy\ntype: kubernetes.io/ssh-auth\nstringData:\n  ssh-privatekey: |\n" +
			indent(priv, "    "),
	}
}

func indent(s, p string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(strings.TrimSuffix(s, "\n"), "\n") {
		b.WriteString(p + l)
	}
	return b.String() + "\n"
}

func TestSSHKeyNeedsFlag(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, sshTree(t))
	r := runApp(t, root, nil)
	mustContain(t, "stdout", r.out, "IMPORT_MANUALLY")
	if !exists(filepath.Join(root, "ssh.yaml")) || exists(filepath.Join(root, "ssh-externalsecret.yaml")) {
		t.Errorf("SSH Secret must be left alone without --import-ssh-key")
	}
}

func TestSSHKeyImport(t *testing.T) {
	oplog := useStub(t)
	root := t.TempDir()
	writeTree(t, root, sshTree(t))
	r := runApp(t, root, func(a *app) { a.importSSH = true })
	mustContain(t, "stdout", r.out, "SSH_KEY", "CREATED")
	mustContain(t, "op log", read(t, oplog), `"label":"fingerprint"`, `"label":"key type","value":"Ed25519"`)
	mustContain(t, "ssh-externalsecret.yaml", read(t, filepath.Join(root, "ssh-externalsecret.yaml")), "key: ns_deploy/private key")
	if exists(filepath.Join(root, "ssh.yaml")) {
		t.Errorf("ssh.yaml should be deleted")
	}
}

var envTree = map[string]string{
	"kustomization.yaml":            "namespace: ns\n",
	"app/overlays/prod/secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  password: prod-pw\n",
	"app/overlays/test/secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  password: test-pw\n",
	"app/overlays/dev/secret.yaml":  "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  password: dev-pw\n",
	"app/base/secret.yaml":          "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  password: base-pw\n",
}

func TestVaultPerOverlayEnv(t *testing.T) {
	oplog := useStub(t)
	t.Setenv("OP_VAULT_MULTI_PROD", "vault-prod")
	t.Setenv("OP_VAULT_MULTI_TEST", "vault-test")
	root := t.TempDir()
	writeTree(t, root, envTree)
	r := runApp(t, root, func(a *app) { a.vault = "" })
	t.Log("\n" + r.out)

	ops := read(t, oplog)
	mustContain(t, "op log", ops, "--vault vault-prod", "--vault vault-test")
	// Same title in two vaults is two items: no conflict.
	mustNotContain(t, "stdout", r.out, "CONFLICT")
	// No OP_VAULT_DEV and no env: NO_VAULT, nothing is done.
	if got := strings.Count(r.out, "NO_VAULT  "); got != 2 {
		t.Errorf("want 2 NO_VAULT rows, got %d:\n%s", got, r.out)
	}
	mustContain(t, "stdout", r.out, "OP_VAULT_MULTI_DEV is not set", "OP_VAULT_MULTI_DEFAULT is not set (no overlays/<env> in path)")
	for _, p := range []string{"app/overlays/dev/secret.yaml", "app/base/secret.yaml"} {
		if !exists(filepath.Join(root, p)) {
			t.Errorf("%s must stay", p)
		}
		if exists(filepath.Join(root, strings.TrimSuffix(p, "secret.yaml")+"externalsecret.yaml")) {
			t.Errorf("%s: no ExternalSecret expected", p)
		}
	}
	for _, p := range []string{"app/overlays/prod/secret.yaml", "app/overlays/test/secret.yaml"} {
		if exists(filepath.Join(root, p)) {
			t.Errorf("%s should be deleted", p)
		}
	}
	mustContain(t, "stdout", r.out, "vault-prod", "vault-test")
	mustNotContain(t, "op log", ops, "--vault vault-dev")
}

func TestOPVaultOverridesOverlays(t *testing.T) {
	oplog := useStub(t)
	t.Setenv("OP_VAULT_MULTI_PROD", "vault-prod")
	root := t.TempDir()
	writeTree(t, root, envTree)
	r := runApp(t, root, func(a *app) { a.vault = "one" })
	ops := read(t, oplog)
	mustContain(t, "op log", ops, "--vault one")
	mustNotContain(t, "op log", ops, "vault-prod")
	mustNotContain(t, "stdout", r.out, "NO_VAULT")
	// All four share ns_s in one vault: first wins, the others conflict.
	if got := strings.Count(r.out, "CONFLICT  "); got != 3 {
		t.Errorf("want 3 CONFLICT rows, got %d:\n%s", got, r.out)
	}
}

func TestEnvSuffix(t *testing.T) {
	for in, want := range map[string]string{"prod": "PROD", "gke-test.1": "GKE_TEST_1"} {
		if got := envSuffix(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

func TestDefaultVaultOutsideOverlays(t *testing.T) {
	oplog := useStub(t)
	t.Setenv("OP_VAULT_MULTI_PROD", "vault-prod")
	t.Setenv("OP_VAULT_MULTI_DEFAULT", "vault-def")
	root := t.TempDir()
	writeTree(t, root, envTree)
	r := runApp(t, root, func(a *app) { a.vault = "" })
	mustContain(t, "op log", read(t, oplog), "--vault vault-def", "--vault vault-prod")
	if got := strings.Count(r.out, "NO_VAULT  "); got != 2 {
		t.Errorf("want 2 NO_VAULT rows (dev, test), got %d:\n%s", got, r.out)
	}
	if exists(filepath.Join(root, "app/base/secret.yaml")) {
		t.Errorf("base Secret should be handled with the default vault")
	}
}

func TestStorePerEnv(t *testing.T) {
	useStub(t)
	t.Setenv("OP_VAULT_MULTI_PROD", "vault-prod")
	t.Setenv("OP_VAULT_MULTI_TEST", "vault-test")
	t.Setenv("OP_VAULT_MULTI_DEFAULT", "vault-def")
	t.Setenv("ESO_CLUSTER_SECRET_STORE_MULTI_PROD", "store-prod")
	t.Setenv("ESO_CLUSTER_SECRET_STORE_MULTI_DEFAULT", "store-def")
	root := t.TempDir()
	writeTree(t, root, envTree)
	r := runApp(t, root, func(a *app) { a.vault, a.store = "", "" })
	t.Log("\n" + r.out)
	mustContain(t, "prod ES", read(t, filepath.Join(root, "app/overlays/prod/externalsecret.yaml")), "name: store-prod")
	mustContain(t, "base ES", read(t, filepath.Join(root, "app/base/externalsecret.yaml")), "name: store-def")
	// test has a vault but no store: nothing is done, so no item is created.
	mustContain(t, "stdout", r.out, "NO_STORE", "ESO_CLUSTER_SECRET_STORE_MULTI_TEST is not set")
	if !exists(filepath.Join(root, "app/overlays/test/secret.yaml")) {
		t.Errorf("test Secret must stay")
	}
}

func TestStoreSingleOverridesMulti(t *testing.T) {
	useStub(t)
	t.Setenv("ESO_CLUSTER_SECRET_STORE_MULTI_PROD", "store-prod")
	root := t.TempDir()
	writeTree(t, root, envTree)
	runApp(t, root, func(a *app) { a.vault, a.store = "one", "store-one" })
	// All Secrets share ns_s in one vault: the first (base) is converted.
	es := read(t, filepath.Join(root, "app/base/externalsecret.yaml"))
	mustContain(t, "base ES", es, "name: store-one")
	mustNotContain(t, "base ES", es, "store-prod")
}

func TestStartupNeedsVaultAndStore(t *testing.T) {
	useStub(t)
	t.Setenv("OP_ACCOUNT", "x")
	for _, k := range []string{"OP_VAULT_SINGLE", "ESO_CLUSTER_SECRET_STORE_SINGLE"} {
		t.Setenv(k, "")
	}
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); strings.HasPrefix(k, "OP_VAULT_MULTI_") || strings.HasPrefix(k, "ESO_CLUSTER_SECRET_STORE_MULTI_") {
			t.Setenv(k, "")
		}
	}
	a := &app{}
	if err := a.checkEnv(); err == nil || !strings.Contains(err.Error(), "OP_VAULT_SINGLE") {
		t.Errorf("want vault error, got %v", err)
	}
	t.Setenv("OP_VAULT_MULTI_PROD", "v")
	if err := a.checkEnv(); err == nil || !strings.Contains(err.Error(), "ESO_CLUSTER_SECRET_STORE_SINGLE") {
		t.Errorf("want store error, got %v", err)
	}
	t.Setenv("ESO_CLUSTER_SECRET_STORE_MULTI_PROD", "s")
	if err := a.checkEnv(); err != nil {
		t.Errorf("unexpected: %v", err)
	}
	// A dry run needs the store too, so it matches the real run.
	b := &app{options: options{dryRun: true}}
	t.Setenv("ESO_CLUSTER_SECRET_STORE_MULTI_PROD", "")
	if err := b.checkEnv(); err == nil || !strings.Contains(err.Error(), "ESO_CLUSTER_SECRET_STORE_SINGLE") {
		t.Errorf("dry run must need the store, got %v", err)
	}
}

func TestMixedFileGetsExternalSecretListed(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"kustomization.yaml": "namespace: ns\nresources:\n- mixed.yaml\n",
		"mixed.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  a: b\n---\n" +
			"apiVersion: v1\nkind: Secret\nmetadata:\n  name: s1\nstringData:\n  password: p\n",
	})
	r := runApp(t, root, nil)
	k := read(t, filepath.Join(root, "kustomization.yaml"))
	mustContain(t, "kustomization.yaml", k, "- mixed.yaml", "- mixed-externalsecret.yaml")
	m := read(t, filepath.Join(root, "mixed.yaml"))
	mustContain(t, "mixed.yaml", m, "kind: ConfigMap")
	mustNotContain(t, "mixed.yaml", m, "kind: Secret")
	mustContain(t, "stdout", r.out, "ExternalSecret added to resources")
	mustNotContain(t, "stdout", r.out, "kustomization not edited")
}

func TestPatchFileIsSkipped(t *testing.T) {
	oplog := useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"kustomization.yaml": "namespace: ns\nresources:\n- ../base\npatches:\n- path: patch-secret.yaml\n",
		"patch-secret.yaml":  "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s1\nstringData:\n  password: p\n",
	})
	r := runApp(t, root, nil)
	mustContain(t, "stdout", r.out, "PATCH", "listed as a patch")
	if !exists(filepath.Join(root, "patch-secret.yaml")) || exists(filepath.Join(root, "patch-secret-externalsecret.yaml")) {
		t.Errorf("patch file must stay and get no ExternalSecret")
	}
	if b, _ := os.ReadFile(oplog); strings.Contains(string(b), "ns_s1") {
		t.Errorf("no item should be created for a patch")
	}
}

func secretYAML(name, pw string) string {
	return "apiVersion: v1\nkind: Secret\nmetadata:\n  name: " + name + "\nstringData:\n  password: " + pw + "\n"
}

func TestNamePrefixResolvesTitleCollision(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"kustomization.yaml":   "namespace: ns\n",
		"a/kustomization.yaml": "namePrefix: a-\nresources:\n- secret.yaml\n",
		"a/secret.yaml":        secretYAML("key", "one"),
		"b/kustomization.yaml": "namePrefix: b-\nnameSuffix: -sfx\nresources:\n- secret.yaml\n",
		"b/secret.yaml":        secretYAML("key", "two"),
	})
	r := runApp(t, root, nil)
	mustContain(t, "stdout", r.out, "ns_a-key", "ns_b-key")
	mustNotContain(t, "stdout", r.out, "CONFLICT", "-sfx")
	mustContain(t, "a/externalsecret.yaml", read(t, filepath.Join(root, "a/externalsecret.yaml")), "name: key", "key: ns_a-key/password")
	mustNotContain(t, "a/externalsecret.yaml", read(t, filepath.Join(root, "a/externalsecret.yaml")), "target:\n    name:")
	mustContain(t, "b/externalsecret.yaml", read(t, filepath.Join(root, "b/externalsecret.yaml")), "key: ns_b-key/password")
}

func TestNameSuffixWhenNoPrefix(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"kustomization.yaml":   "namespace: ns\n",
		"a/kustomization.yaml": "nameSuffix: -a\nresources:\n- secret.yaml\n",
		"a/secret.yaml":        secretYAML("key", "one"),
		"b/kustomization.yaml": "nameSuffix: -b\nresources:\n- secret.yaml\n",
		"b/secret.yaml":        secretYAML("key", "two"),
	})
	r := runApp(t, root, nil)
	mustContain(t, "stdout", r.out, "ns_key-a", "ns_key-b")
	mustNotContain(t, "stdout", r.out, "CONFLICT")
}

func TestNoAffixKeepsTitleAndNoCollisionNoAffix(t *testing.T) {
	useStub(t)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"kustomization.yaml":   "namespace: ns\n",
		"a/kustomization.yaml": "namePrefix: a-\nresources:\n- secret.yaml\n",
		"a/secret.yaml":        secretYAML("solo", "one"),
		"b/secret.yaml":        secretYAML("same", "one"),
		"c/secret.yaml":        secretYAML("same", "two"),
	})
	r := runApp(t, root, nil)
	// No collision: the prefix is not used.
	mustContain(t, "stdout", r.out, "ns_solo")
	mustNotContain(t, "stdout", r.out, "ns_a-solo")
	// Collision without any affix: still a conflict.
	mustContain(t, "stdout", r.out, "CONFLICT")
}
