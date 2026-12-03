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

func runApp(t *testing.T, root string, dry bool) string {
	t.Helper()
	var out, log bytes.Buffer
	a := &app{root: root, dryRun: dry, store: "onepassword", out: &out, log: &log}
	if err := a.run(); err != nil {
		t.Fatalf("run: %v\n%s", err, log.String())
	}
	return out.String()
}

func TestEndToEnd(t *testing.T) {
	root := t.TempDir()
	copyTree(t, "testdata/repo", root)
	report := runApp(t, root, false)
	t.Log("\n" + report)

	es := read(t, filepath.Join(root, "app-a/externalsecret.yaml"))
	t.Log("app-a/externalsecret.yaml\n" + es)
	mustContain(t, "app-a/externalsecret.yaml", es,
		"apiVersion: external-secrets.io/v1",
		"kind: ExternalSecret",
		"  name: app-a-db\n",
		"refreshInterval: 12h",
		"kind: ClusterSecretStore",
		"name: onepassword",
		"creationPolicy: Orphan",
		"# owner team",
		"team: a # inline label",
		"note: keep",
		"# the password",
		"secretKey: password # base64",
		"key: app-a-db/password",
		"key: app-a-db/user",
		"\n---\n",
		"type: kubernetes.io/basic-auth",
		"key: app-a-basic/username",
	)
	mustNotContain(t, "app-a/externalsecret.yaml", es,
		"File header comment", "namespace:", "type: Opaque", "property:")

	gen := read(t, filepath.Join(root, "app-a/app-a-gen-externalsecret.yaml"))
	t.Log("app-a/app-a-gen-externalsecret.yaml\n" + gen)
	mustContain(t, "generator ES", gen,
		"key: app-a-gen/USER", "# db user", "secretKey: USER # inline",
		"key: app-a-gen/PASS", "key: app-a-gen/tls.crt", "key: app-a-gen/ca.crt",
		"key: app-a-gen/API_KEY", "key: app-a-gen/REGION",
		"team: a", "note: generated")

	ka := read(t, filepath.Join(root, "app-a/kustomization.yaml"))
	t.Log("app-a/kustomization.yaml\n" + ka)
	mustContain(t, "app-a kustomization", ka,
		"- externalsecret.yaml # custom\n# - secret.yaml # custom\n",
		"# - old-secret-externalsecret.yaml\n# - old-secret.yaml\n",
		"# - name: app-a-gen\n",
		"#   literals:\n",
		"  # db user\n",
		"#   - USER=admin # inline\n",
		"#     labels:\n",
		"- app-a-gen-externalsecret.yaml\n",
		"generatorOptions:\n",
	)

	kb := read(t, filepath.Join(root, "app-b/kustomization.yaml"))
	mustContain(t, "app-b kustomization", kb,
		"- argocd-secret-externalsecret.yaml\n# - argocd-secret.yaml\n", "- ./mixed.yaml\n")
	if _, err := os.Stat(filepath.Join(root, "app-b/mixed-externalsecret.yaml")); err != nil {
		t.Error("mixed file not converted")
	}
	if _, err := os.Stat(filepath.Join(root, "app-a/secret.yaml")); err != nil {
		t.Error("original Secret file removed")
	}

	mustContain(t, "report", report,
		"MIXED KINDS",
		"orphan/secret.yaml: not referenced by any kustomization.yaml",
		"app-a/deployment.yaml:17: name: app-a-gen",
		"argocd.argoproj.io/secret-type: repository  <-- FUNCTIONAL",
		"app-a-db (app-a/secret.yaml)",
		"app-a-db: app-a/secret.yaml, orphan/secret.yaml",
		"repo-creds    app-b/argocd-secret-externalsecret.yaml",
	)
	if _, err := exec.LookPath("kustomize"); err == nil {
		// root: 4 ExternalSecrets (app-a: 3, app-b: 1; mixed.yaml is not wired in), 1 Secret (mixed.yaml)
		mustContain(t, "report", report, "\n.      ok      4               1\n")
		mustNotContain(t, "report", report, "FAILED")
	}

	// Rerun is idempotent: nothing overwritten, kustomizations unchanged.
	report2 := runApp(t, root, false)
	mustContain(t, "rerun", report2, "already exists")
	if read(t, filepath.Join(root, "app-a/kustomization.yaml")) != ka {
		t.Error("rerun changed app-a/kustomization.yaml")
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	root := t.TempDir()
	copyTree(t, "testdata/repo", root)
	before := read(t, filepath.Join(root, "app-a/kustomization.yaml"))
	runApp(t, root, true)
	if read(t, filepath.Join(root, "app-a/kustomization.yaml")) != before {
		t.Error("dry run changed kustomization.yaml")
	}
	if _, err := os.Stat(filepath.Join(root, "app-a/externalsecret.yaml")); err == nil {
		t.Error("dry run wrote an ExternalSecret")
	}
}

func TestUnreadableStops(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	root := t.TempDir()
	copyTree(t, "testdata/repo", root)
	p := filepath.Join(root, "app-b/argocd-secret.yaml")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(p, 0o644)
	var out, log bytes.Buffer
	a := &app{root: root, store: "x", out: &out, log: &log}
	err := a.run()
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("want permission error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "app-a/externalsecret.yaml")); err == nil {
		t.Error("files written despite permission error")
	}
}

func TestUnwritableStops(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	root := t.TempDir()
	copyTree(t, "testdata/repo", root)
	p := filepath.Join(root, "app-b/kustomization.yaml")
	if err := os.Chmod(p, 0o444); err != nil {
		t.Fatal(err)
	}
	var out, log bytes.Buffer
	a := &app{root: root, store: "x", out: &out, log: &log}
	err := a.run()
	if err == nil || !strings.Contains(err.Error(), "not writable") {
		t.Fatalf("want not writable error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "app-a/externalsecret.yaml")); err == nil {
		t.Error("files written despite permission error")
	}
}

func TestReplaceResource(t *testing.T) {
	cases := []struct{ in, want, status string }{
		{"resources:\n  - secret.yaml\n", "resources:\n  - externalsecret.yaml\n  # - secret.yaml\n", resReplaced},
		{"resources:\n- './secret.yaml' # x\n", "resources:\n- './externalsecret.yaml' # x\n# - './secret.yaml' # x\n", resReplaced},
		{"resources:\n#- secret.yaml\n", "resources:\n# - externalsecret.yaml\n#- secret.yaml\n", resCommented},
		{"resources:\n- externalsecret.yaml\n# - secret.yaml\n", "", resAlready},
		{"patches:\n- secret.yaml\n", "", resNotReferred},
	}
	for _, c := range cases {
		got, st := replaceResource(c.in, "secret.yaml", "externalsecret.yaml")
		if st != c.status {
			t.Errorf("%q: status %q, want %q", c.in, st, c.status)
		}
		if c.want != "" && got != c.want {
			t.Errorf("%q:\ngot  %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestAddResources(t *testing.T) {
	cases := []struct{ in, want string }{
		{"kind: Kustomization\n", "kind: Kustomization\nresources:\n- a.yaml\n"},
		{"resources:\n", "resources:\n- a.yaml\n"},
		{"resources:\n  - x.yaml\nkind: K\n", "resources:\n  - x.yaml\n  - a.yaml\nkind: K\n"},
		{"resources:\n- a.yaml\n", "resources:\n- a.yaml\n"},
	}
	for _, c := range cases {
		got, err := addResources(c.in, []string{"a.yaml"})
		if err != nil || got != c.want {
			t.Errorf("%q:\ngot  %q (%v)\nwant %q", c.in, got, err, c.want)
		}
	}
	if _, err := addResources("resources: [x.yaml]\n", []string{"a.yaml"}); err == nil {
		t.Error("flow list: want error")
	}
}
