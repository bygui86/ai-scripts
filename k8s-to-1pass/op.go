package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// opCLI runs the 1Password CLI. Secret values travel through stdin, not
// argv, except for the field assignments of Document edits.
type opCLI struct {
	debug bool
	logf  func(string, ...any)
}

func oneline(s string) string { return strings.Join(strings.Fields(s), " ") }

func (o *opCLI) dbg(format string, args ...any) {
	if o.debug {
		o.logf("[debug] "+format, args...)
	}
}

// redactArgs hides the values of "label[type]=value" assignments.
func redactArgs(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.Contains(a, "]=") && !strings.Contains(a, "[file]=") {
			head, _, _ := strings.Cut(a, "]=")
			out[i] = fmt.Sprintf("%s]=<%d chars>", head, len(a)-len(head)-2)
		} else {
			out[i] = a
		}
	}
	return strings.Join(out, " ")
}

// redactStdin shows labels, types and value lengths of an op JSON input.
func redactStdin(in []byte) string {
	var t struct {
		Title    string `json:"title"`
		Category string `json:"category"`
		Fields   []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
			Type  string `json:"type"`
			Value any    `json:"value"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(in, &t); err != nil || t.Category == "" {
		return fmt.Sprintf("non-JSON, %d bytes", len(in))
	}
	var fs []string
	for _, f := range t.Fields {
		l := f.Label
		if l == "" {
			l = f.ID
		}
		fs = append(fs, fmt.Sprintf("%s(%s,%d chars)", l, f.Type, len(fmt.Sprint(f.Value))))
	}
	return fmt.Sprintf("%s %s [%s]", t.Category, t.Title, strings.Join(fs, " "))
}

// run calls op. A nil stdin means /dev/null: op parses any piped stdin as
// JSON, so every call states its stdin explicitly.
func (o *opCLI) run(stdin []byte, args ...string) ([]byte, error) {
	o.dbg("op %s", redactArgs(args))
	cmd := exec.Command("op", args...)
	if stdin != nil {
		o.dbg("  stdin: %s", redactStdin(stdin))
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	msg := oneline(errb.String())
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		o.dbg("  failed: %s", msg)
		name := args[0]
		if len(args) > 1 {
			name += " " + args[1]
		}
		return nil, fmt.Errorf("op %s: %s", name, msg)
	}
	if msg != "" {
		o.dbg("  stderr: %s", msg)
	}
	return out.Bytes(), nil
}

// vaultTitles checks the vault and lists the titles of its items.
func (o *opCLI) vaultTitles(vault string) (map[string]bool, error) {
	if _, err := o.run(nil, "vault", "get", vault); err != nil {
		return nil, fmt.Errorf("cannot access vault '%s' (OP_VAULT_SINGLE or OP_VAULT_MULTI_<ENV>): %w", vault, err)
	}
	out, err := o.run(nil, "item", "list", "--vault", vault, "--format", "json")
	if err != nil {
		return nil, fmt.Errorf("cannot list items in vault '%s': %w", vault, err)
	}
	var items []struct {
		Title string `json:"title"`
	}
	if err := json.Unmarshal(out, &items); err != nil {
		return nil, fmt.Errorf("cannot read item list: %w", err)
	}
	titles := map[string]bool{}
	for _, it := range items {
		titles[it.Title] = true
	}
	return titles, nil
}

// createItem creates a non-Document item from a template.
func (o *opCLI) createItem(vault string, p *plan) error {
	in, err := json.Marshal(p.Template)
	if err != nil {
		return err
	}
	_, err = o.run(in, "item", "create", "--vault", vault, "--title", p.Template.Title, "-")
	return err
}

// opEscape escapes a label for an op assignment statement.
func opEscape(k string) string {
	k = strings.ReplaceAll(k, `\`, `\\`)
	k = strings.ReplaceAll(k, `.`, `\.`)
	return strings.ReplaceAll(k, `=`, `\=`)
}

// createDocument uploads the main file, then adds files and fields with one
// edit using assignment statements: op ignores fields and drops attachments
// when a Document is edited from JSON. Field values are on op's command line
// for that one call. The saved item is checked for every field and file.
// incomplete is true when the item exists but misses parts.
func (o *opCLI) createDocument(vault, title string, rec record, p *plan, tmp string) (incomplete bool, step string, err error) {
	val := func(key string) string {
		for _, f := range rec.fields {
			if f.key == key {
				return f.value
			}
		}
		return ""
	}
	step = "upload " + p.Main
	out, err := o.run([]byte(val(p.Main)), "document", "create", "-", "--file-name", p.Main,
		"--title", title, "--vault", vault, "--format", "json")
	if err != nil {
		return false, step, err
	}
	var created struct {
		UUID string `json:"uuid"`
		ID   string `json:"id"`
	}
	_ = json.Unmarshal(out, &created)
	id := created.UUID
	if id == "" {
		id = created.ID
	}
	if id == "" {
		return false, step, fmt.Errorf("op document create: no id in answer")
	}
	o.dbg("  document id: %s", id)

	// One temp dir per attachment, named after the key, so 1Password shows
	// the original file name.
	var assigns []string
	for i, key := range p.Attach {
		dir := filepath.Join(tmp, fmt.Sprintf("att.%d", i+1))
		if err := os.Mkdir(dir, 0o700); err != nil {
			return true, "prepare files", err
		}
		path := filepath.Join(dir, key)
		if err := os.WriteFile(path, []byte(val(key)), 0o600); err != nil {
			return true, "prepare files", err
		}
		assigns = append(assigns, opEscape(key)+"[file]="+path)
	}
	for _, f := range p.Extra {
		kind := "text"
		if f.Type == "CONCEALED" {
			kind = "password"
		}
		assigns = append(assigns, opEscape(f.Label)+"["+kind+"]="+f.Value)
	}
	step = "add files and fields"
	args := append([]string{"item", "edit", id, "--vault", vault, "--format", "json"}, assigns...)
	out, err = o.run(nil, args...)
	for i := range p.Attach {
		os.RemoveAll(filepath.Join(tmp, fmt.Sprintf("att.%d", i+1)))
	}
	if err != nil {
		return true, step, err
	}
	var saved struct {
		Fields []struct {
			Label string `json:"label"`
		} `json:"fields"`
		Files []struct {
			Name string `json:"name"`
		} `json:"files"`
	}
	_ = json.Unmarshal(out, &saved)
	have := map[string]bool{}
	for _, f := range saved.Fields {
		have[f.Label] = true
	}
	for _, f := range saved.Files {
		have["file "+f.Name] = true
	}
	var missing []string
	for _, f := range p.Extra {
		if !have[f.Label] {
			missing = append(missing, f.Label)
		}
	}
	for _, k := range p.Attach {
		if !have["file "+k] {
			missing = append(missing, "file "+k)
		}
	}
	if len(missing) > 0 {
		return true, step, fmt.Errorf("op item edit: exited 0 but did not keep: %s", strings.Join(missing, ", "))
	}
	return false, step, nil
}

// sshInfo derives public key, fingerprint and key type with ssh-keygen.
// The key sits in a 0600 temp file only while ssh-keygen reads it.
func readSSHInfo(tmp, priv string) (sshInfo, error) {
	key := filepath.Join(tmp, "sshkey")
	if !strings.HasSuffix(priv, "\n") {
		priv += "\n"
	}
	if err := os.WriteFile(key, []byte(priv), 0o600); err != nil {
		return sshInfo{}, err
	}
	defer os.Remove(key)
	pub, err := exec.Command("ssh-keygen", "-y", "-P", "", "-f", key).Output()
	if err != nil {
		return sshInfo{}, err
	}
	l, err := exec.Command("ssh-keygen", "-l", "-E", "sha256", "-f", key).Output()
	if err != nil {
		return sshInfo{}, err
	}
	// "2048 SHA256:abc... comment (RSA)"
	line := strings.TrimSpace(string(l))
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return sshInfo{}, fmt.Errorf("unexpected ssh-keygen output: %s", line)
	}
	typ := line[strings.LastIndex(line, "(")+1:]
	typ = strings.TrimSuffix(typ, ")")
	kt := typ + ", " + parts[0] + "-bit"
	if typ == "ED25519" {
		kt = "Ed25519"
	}
	return sshInfo{Public: strings.TrimSpace(string(pub)), Fingerprint: parts[1], KeyType: kt}, nil
}
