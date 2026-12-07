package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type kustomization struct {
	path     string
	text     string
	root     *yaml.Node // top-level mapping, nil if unparsable
	gens     []*generator
	excluded bool // matched --exclude: never edited, generators ignored
}

func isKustomization(name string) bool {
	return name == "kustomization.yaml" || name == "kustomization.yml" || name == "Kustomization"
}

func parseRoot(text string) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("not a YAML mapping")
	}
	return doc.Content[0], nil
}

// resourcePaths returns the absolute paths listed in resources.
func (k *kustomization) resourcePaths() []string {
	var out []string
	for _, n := range seqItems(valueOf(k.root, "resources")) {
		out = append(out, filepath.Clean(filepath.Join(filepath.Dir(k.path), n.Value)))
	}
	return out
}

// patchPaths returns the absolute paths of files listed as patches, mapped to
// the kustomization that lists them.
func (k *kustomization) patchPaths() map[string]string {
	out := map[string]string{}
	if k.root == nil {
		return out
	}
	add := func(n *yaml.Node) {
		if n == nil || n.Kind != yaml.ScalarNode || n.Value == "" ||
			strings.ContainsAny(n.Value, "\n:") {
			return // inline patch or URL
		}
		out[filepath.Clean(filepath.Join(filepath.Dir(k.path), n.Value))] = k.path
	}
	for _, it := range seqItems(valueOf(k.root, "patchesStrategicMerge")) {
		add(it)
	}
	for _, f := range []string{"patches", "patchesJson6902"} {
		for _, it := range seqItems(valueOf(k.root, f)) {
			if it.Kind == yaml.MappingNode {
				add(valueOf(it, "path"))
			}
		}
	}
	return out
}

// transformerMeta lists commonLabels, commonAnnotations and labels[].pairs.
func (k *kustomization) transformerMeta() []string {
	var out []string
	add := func(field string, m *yaml.Node) {
		if m == nil || m.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			key, val := m.Content[i].Value, m.Content[i+1].Value
			flag := ""
			if functionalKeys[key] {
				flag = "  <-- FUNCTIONAL"
			}
			out = append(out, fmt.Sprintf("%s %s: %s%s", field, key, val, flag))
		}
	}
	add("commonLabels", valueOf(k.root, "commonLabels"))
	add("commonAnnotations", valueOf(k.root, "commonAnnotations"))
	for _, item := range seqItems(valueOf(k.root, "labels")) {
		add("labels", valueOf(item, "pairs"))
	}
	return out
}

func splitLines(text string) []string { return strings.Split(text, "\n") }
func joinLines(lines []string) string { return strings.Join(lines, "\n") }

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

func isBlankOrComment(line string) bool {
	t := strings.TrimSpace(line)
	return t == "" || strings.HasPrefix(t, "#")
}

// itemRange finds the 0-based line range and dash column of a block
// sequence item. Trailing blank and comment lines are not part of it.
func itemRange(lines []string, item *yaml.Node) (start, end, dash int, err error) {
	start = item.Line - 1
	if start < 0 || start >= len(lines) {
		return 0, 0, 0, fmt.Errorf("line %d out of range", item.Line)
	}
	dash = strings.Index(lines[start], "-")
	if dash < 0 || dash >= item.Column-1 || strings.TrimSpace(lines[start][:dash]) != "" {
		// "-" alone on the line above.
		if start > 0 && strings.TrimSpace(lines[start-1]) == "-" {
			start--
			dash = strings.Index(lines[start], "-")
		} else {
			return 0, 0, 0, fmt.Errorf("cannot locate list item at line %d", item.Line)
		}
	}
	end = start
	for j := start + 1; j < len(lines); j++ {
		if isBlankOrComment(lines[j]) {
			continue
		}
		if indentOf(lines[j]) <= dash {
			break
		}
		end = j
	}
	return start, end, dash, nil
}

// commentOut prefixes "# " at the dash column on every content line.
func commentOut(lines []string, start, end, dash int) {
	for j := start; j <= end; j++ {
		if isBlankOrComment(lines[j]) {
			continue
		}
		at := min(dash, indentOf(lines[j]))
		lines[j] = lines[j][:at] + "# " + lines[j][at:]
	}
}

// addResources appends files to the resources list of a kustomization.
func addResources(text string, files []string) (string, error) {
	root, err := parseRoot(text)
	if err != nil {
		return text, err
	}
	var todo []string
	have := map[string]bool{}
	for _, n := range seqItems(valueOf(root, "resources")) {
		have[strings.TrimPrefix(n.Value, "./")] = true
	}
	for _, f := range files {
		if !have[f] {
			todo = append(todo, f)
		}
	}
	if len(todo) == 0 {
		return text, nil
	}
	lines := splitLines(text)
	insert := func(at int, prefix string) string {
		var add []string
		for _, f := range todo {
			add = append(add, prefix+"- "+f)
		}
		out := append([]string{}, lines[:at]...)
		out = append(out, add...)
		return joinLines(append(out, lines[at:]...))
	}
	key, val := pairOf(root, "resources")
	switch {
	case key == nil:
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += "resources:\n"
		for _, f := range todo {
			text += "- " + f + "\n"
		}
		return text, nil
	case val.Kind == yaml.ScalarNode && val.Tag == "!!null":
		return insert(key.Line, strings.Repeat(" ", key.Column-1)), nil
	case val.Kind == yaml.SequenceNode && val.Style&yaml.FlowStyle == 0 && len(val.Content) > 0:
		last := val.Content[len(val.Content)-1]
		start, end, dash, err := itemRange(lines, last)
		if err != nil {
			return text, err
		}
		return insert(end+1, lines[start][:dash]), nil
	}
	return text, errors.New("resources is not a block list")
}

var topKeyRe = regexp.MustCompile(`^([A-Za-z0-9_]+)\s*:`)

func resourceEntryRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`^(\s*)(#\s*)?-\s+(["']?)(\./)?` + regexp.QuoteMeta(name) + `["']?\s*(#.*)?$`)
}

// Resource edit outcomes.
const (
	resReplaced    = "kustomization: entry replaced, Secret entry commented out"
	resCommented   = "kustomization: Secret entry was commented out, added ExternalSecret commented out"
	resAlready     = "kustomization: ExternalSecret already listed, unchanged"
	resAdded       = "kustomization: ExternalSecret added to resources, file keeps its other documents"
	resNotReferred = "NOT REFERENCED by the kustomization in its directory"
)

// replaceResource swaps oldName for newName in the resources list and
// comments out the old entry right below. Inline comments are kept.
func replaceResource(text, oldName, newName string) (string, string) {
	lines := splitLines(text)
	oldRe, newRe := resourceEntryRe(oldName), resourceEntryRe(newName)
	section := ""
	active, commented := -1, -1
	var am, cm []string
	for i, l := range lines {
		if m := topKeyRe.FindStringSubmatch(l); m != nil {
			section = m[1]
			continue
		}
		if section != "resources" {
			continue
		}
		if newRe.MatchString(l) {
			return text, resAlready
		}
		m := oldRe.FindStringSubmatch(l)
		switch {
		case m == nil:
		case m[2] == "" && active < 0:
			active, am = i, m
		case m[2] != "" && commented < 0:
			commented, cm = i, m
		}
	}
	entry := func(m []string) string {
		s := m[3] + m[4] + newName + m[3]
		if m[5] != "" {
			s += " " + m[5]
		}
		return s
	}
	var out []string
	switch {
	case active >= 0:
		out = append(out, lines[:active]...)
		out = append(out, am[1]+"- "+entry(am))
		out = append(out, am[1]+"# "+strings.TrimLeft(lines[active], " \t"))
		out = append(out, lines[active+1:]...)
		return joinLines(out), resReplaced
	case commented >= 0:
		out = append(out, lines[:commented]...)
		out = append(out, cm[1]+"# - "+entry(cm))
		out = append(out, lines[commented:]...)
		return joinLines(out), resCommented
	}
	return text, resNotReferred
}

// kustomizeBuild runs kustomize build and counts ExternalSecrets and Secrets.
func kustomizeBuild(dir string) (es, sec int, err error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("kustomize", "build", dir)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return 0, 0, errors.New(msg)
	}
	dec := yaml.NewDecoder(&stdout)
	for {
		var doc struct {
			Kind string `yaml:"kind"`
		}
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return es, sec, err
		}
		switch doc.Kind {
		case "ExternalSecret":
			es++
		case "Secret":
			sec++
		}
	}
	return es, sec, nil
}

func lookKustomize() (string, error) { return exec.LookPath("kustomize") }
