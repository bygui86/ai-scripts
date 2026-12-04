package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// keyEntry is one Secret key plus the comments attached to it.
type keyEntry struct {
	name, head, line, foot string
}

// secret is the part of a Secret (or secretGenerator entry) an ExternalSecret needs.
type secret struct {
	name        string
	typ         string
	labels      *yaml.Node // mapping or nil
	annotations *yaml.Node // mapping or nil
	keys        []keyEntry
	usesData    bool // has base64 "data"
}

func (s *secret) addKey(e keyEntry) {
	for _, k := range s.keys {
		if k.name == e.name {
			return
		}
	}
	s.keys = append(s.keys, e)
}

func (s *secret) hasTemplateMeta() bool {
	return nonEmpty(s.labels) || nonEmpty(s.annotations)
}

// externalSecret renders s as an external-secrets.io/v1 ExternalSecret.
func (s *secret) externalSecret(store string) *yaml.Node {
	target := mapping("name", str(s.name), "creationPolicy", str("Orphan"))
	tmpl := mapping()
	if s.typ != "" && s.typ != "Opaque" {
		appendPair(tmpl, "type", str(s.typ))
	}
	if s.hasTemplateMeta() {
		meta := mapping()
		if nonEmpty(s.labels) {
			appendPair(meta, "labels", blockCopy(s.labels))
		}
		if nonEmpty(s.annotations) {
			appendPair(meta, "annotations", blockCopy(s.annotations))
		}
		appendPair(tmpl, "metadata", meta)
	}
	if len(tmpl.Content) > 0 {
		appendPair(target, "template", tmpl)
	}

	spec := mapping(
		"refreshInterval", str(refreshInterval),
		"secretStoreRef", mapping("kind", str("ClusterSecretStore"), "name", str(store)),
		"target", target,
	)
	if len(s.keys) > 0 {
		data := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, k := range s.keys {
			sk := str(k.name)
			sk.LineComment = k.line
			ref := mapping("key", str(s.name+"/"+k.name))
			item := mapping("secretKey", sk, "remoteRef", ref)
			item.HeadComment = k.head
			item.Content[2].FootComment = k.foot
			data.Content = append(data.Content, item)
		}
		appendPair(spec, "data", data)
	}

	return mapping(
		"apiVersion", str("external-secrets.io/v1"),
		"kind", str("ExternalSecret"),
		"metadata", mapping("name", str(s.name)),
		"spec", spec,
	)
}

const saTokenType = "kubernetes.io/service-account-token"

// manifestFile is a YAML file holding at least one kind: Secret document.
type manifestFile struct {
	path    string // absolute
	out     string // ExternalSecret file
	secrets []*secret
	mixed   bool     // also holds other kinds or skipped Secrets
	skipped []string // service-account-token Secrets, not converted

	converted  bool
	status     string
	kustStatus string
}

func parseManifest(path string, data []byte) (*manifestFile, error) {
	mf := &manifestFile{path: path, out: esFileName(path)}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if len(doc.Content) == 0 {
			continue
		}
		m := doc.Content[0]
		if m.Kind == yaml.ScalarNode && m.Tag == "!!null" {
			continue
		}
		if m.Kind != yaml.MappingNode || scalarOf(m, "kind") != "Secret" {
			mf.mixed = true
			continue
		}
		s, err := secretFromManifest(m)
		if err != nil {
			return nil, err
		}
		if s.typ == saTokenType {
			// Kubernetes fills the token. Not converted, and the file
			// keeps a Secret, so its kustomization entry must stay.
			mf.skipped = append(mf.skipped, s.name)
			mf.mixed = true
			continue
		}
		mf.secrets = append(mf.secrets, s)
	}
	return mf, nil
}

func secretFromManifest(m *yaml.Node) (*secret, error) {
	meta := valueOf(m, "metadata")
	name := scalarOf(meta, "name")
	if name == "" {
		return nil, fmt.Errorf("Secret at line %d has no metadata.name", m.Line)
	}
	s := &secret{
		name:        name,
		typ:         scalarOf(m, "type"),
		labels:      valueOf(meta, "labels"),
		annotations: valueOf(meta, "annotations"),
	}
	for _, field := range []string{"data", "stringData"} {
		d := valueOf(m, field)
		if d == nil || d.Kind != yaml.MappingNode {
			continue
		}
		if field == "data" && len(d.Content) > 0 {
			s.usesData = true
		}
		for i := 0; i+1 < len(d.Content); i += 2 {
			k, v := d.Content[i], d.Content[i+1]
			s.addKey(keyEntry{
				name: k.Value,
				head: k.HeadComment,
				line: joinComments(k.LineComment, v.LineComment),
				foot: joinComments(k.FootComment, v.FootComment),
			})
		}
	}
	return s, nil
}

// esFileName: secret.yaml -> externalsecret.yaml, x.yaml -> x-externalsecret.yaml.
func esFileName(p string) string {
	dir, base := filepath.Split(p)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "secret" {
		return filepath.Join(dir, "externalsecret"+ext)
	}
	return filepath.Join(dir, stem+"-externalsecret"+ext)
}

// generator is one kustomize secretGenerator entry.
type generator struct {
	kust     *kustomization
	node     *yaml.Node // the sequence item
	out      string
	behavior string
	hashed   bool
	sec      *secret

	converted  bool
	status     string
	commented  bool
	start, end int // 0-based line range of the commented-out entry
}

// parseGenerators reads the secretGenerator entries of k. Permission errors
// are returned; other problems become notes.
func parseGenerators(k *kustomization, notes *[]string, rel func(string) string) ([]*generator, error) {
	gens := valueOf(k.root, "secretGenerator")
	if gens == nil {
		return nil, nil
	}
	if gens.Kind != yaml.SequenceNode || gens.Style&yaml.FlowStyle != 0 {
		*notes = append(*notes, fmt.Sprintf("%s: secretGenerator is not a block list, skipped", rel(k.path)))
		return nil, nil
	}
	opts := valueOf(k.root, "generatorOptions")
	dir := filepath.Dir(k.path)
	var out []*generator
	for _, item := range gens.Content {
		name := scalarOf(item, "name")
		if name == "" {
			*notes = append(*notes, fmt.Sprintf("%s:%d: secretGenerator entry without name, skipped", rel(k.path), item.Line))
			continue
		}
		o := valueOf(item, "options")
		s := &secret{
			name:        name,
			typ:         scalarOf(item, "type"),
			labels:      mergeMaps(valueOf(opts, "labels"), valueOf(o, "labels")),
			annotations: mergeMaps(valueOf(opts, "annotations"), valueOf(o, "annotations")),
		}
		for _, n := range seqItems(valueOf(item, "literals")) {
			key, _, _ := strings.Cut(n.Value, "=")
			s.addKey(entryOf(strings.TrimSpace(key), n))
		}
		for _, n := range seqItems(valueOf(item, "files")) {
			key, path, ok := strings.Cut(n.Value, "=")
			if !ok {
				key = filepath.Base(n.Value)
			} else if key == "" {
				key = filepath.Base(path)
			}
			s.addKey(entryOf(strings.TrimSpace(key), n))
		}
		envs := seqItems(valueOf(item, "envs"))
		if e := valueOf(item, "env"); e != nil && e.Kind == yaml.ScalarNode {
			envs = append(envs, e)
		}
		bad := false
		for _, n := range envs {
			keys, err := readEnvKeys(filepath.Join(dir, n.Value))
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					return nil, err
				}
				*notes = append(*notes, fmt.Sprintf("%s: secretGenerator %s: %v, skipped", rel(k.path), name, err))
				bad = true
				break
			}
			for _, key := range keys {
				s.addKey(keyEntry{name: key})
			}
		}
		if bad {
			continue
		}
		out = append(out, &generator{
			kust:     k,
			node:     item,
			out:      filepath.Join(dir, name+"-externalsecret.yaml"),
			behavior: scalarOf(item, "behavior"),
			hashed:   !isTrue(valueOf(opts, "disableNameSuffixHash")) && !isTrue(valueOf(o, "disableNameSuffixHash")),
			sec:      s,
		})
	}
	return out, nil
}

// readEnvKeys returns the keys of a KEY=value env file.
func readEnvKeys(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var keys []string
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
			first = false
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, _, _ := strings.Cut(line, "=")
		keys = append(keys, strings.TrimSpace(key))
	}
	return keys, sc.Err()
}

// YAML node helpers.

func str(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}

func mapping(kv ...any) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(kv); i += 2 {
		appendPair(n, kv[i].(string), kv[i+1].(*yaml.Node))
	}
	return n
}

func appendPair(m *yaml.Node, key string, v *yaml.Node) {
	m.Content = append(m.Content, str(key), v)
}

func pairOf(m *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], m.Content[i+1]
		}
	}
	return nil, nil
}

func valueOf(m *yaml.Node, key string) *yaml.Node {
	_, v := pairOf(m, key)
	return v
}

func scalarOf(m *yaml.Node, key string) string {
	if v := valueOf(m, key); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}

func seqItems(n *yaml.Node) []*yaml.Node {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

func nonEmpty(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.MappingNode && len(n.Content) > 0
}

func isTrue(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.Value == "true"
}

func entryOf(key string, n *yaml.Node) keyEntry {
	return keyEntry{name: key, head: n.HeadComment, line: n.LineComment, foot: n.FootComment}
}

func joinComments(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + " " + b
}

func deepCopy(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	c := *n
	c.Content = nil
	for _, ch := range n.Content {
		c.Content = append(c.Content, deepCopy(ch))
	}
	return &c
}

// blockCopy deep-copies a mapping and forces block style on it.
func blockCopy(n *yaml.Node) *yaml.Node {
	c := deepCopy(n)
	c.Style &^= yaml.FlowStyle
	return c
}

// mergeMaps returns base overlaid with over, or nil when both are empty.
func mergeMaps(base, over *yaml.Node) *yaml.Node {
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, m := range []*yaml.Node{base, over} {
		if m == nil || m.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			k, v := deepCopy(m.Content[i]), deepCopy(m.Content[i+1])
			if _, old := pairOf(out, k.Value); old != nil {
				*old = *v
				continue
			}
			out.Content = append(out.Content, k, v)
		}
	}
	if len(out.Content) == 0 {
		return nil
	}
	return out
}

func encodeDocs(docs []*yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, d := range docs {
		if err := enc.Encode(d); err != nil {
			return nil, err
		}
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
