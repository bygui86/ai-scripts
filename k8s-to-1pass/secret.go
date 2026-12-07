package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// functionalKeys are labels/annotations that change behaviour when they land
// on the ExternalSecret instead of the generated Secret.
var functionalKeys = map[string]bool{
	"argocd.argoproj.io/secret-type":     true,
	"kubernetes.io/service-account.name": true,
	"kubernetes.io/service-account.uid":  true,
}

const saTokenType = "kubernetes.io/service-account-token"

// secretHint decides whether a file is parsed at all: files with neither a
// Secret nor a secretGenerator are skipped completely.
var secretHint = regexp.MustCompile(`kind.{0,3}:[ \t]*.?Secret([^A-Za-z0-9]|$)|secretGenerator`)

// field is one key of a Secret plus the comments attached to it.
type field struct {
	key, value       string
	file             bool
	head, line, foot string
}

// secret is one K8s Secret: a kind: Secret document or a secretGenerator entry.
type secret struct {
	name, namespace, typ string
	labels, annotations  *yaml.Node
	fields               []field
	usesData             bool
	binary               []string
	nsOwn                bool   // namespace came from the Secret itself
	titleName            string // name used in item titles, when it differs from name
	preNote              string // notes from title decisions, kept in the result

	vault   string // 1Password vault for its items
	store   string // ClusterSecretStore of its ExternalSecret
	src     string // path relative to DIR, "#<generator>" appended for generators
	relPath string // file the Secret lives in, relative to DIR
	dir     string // absolute directory, for the namespace lookup
	order   int    // 0 manifest, 1 generator
	index   int

	mf  *manifestFile
	seg *segment
	gen *generator

	selected bool // false when --only-first left it out
	eligible bool // stored in 1Password, so ES and delete may follow

	items                []*item
	opStatus, opNote     string
	esStatus, esNote     string
	delStatus, delNote   string
	esConverted, deleted bool
	refs                 map[string]string // field key -> "<item>/<field label>"
}

func (s *secret) hasTemplateMeta() bool {
	return nonEmpty(s.labels) || nonEmpty(s.annotations)
}

// externalSecret renders s as an external-secrets.io/v1 ExternalSecret.
func (s *secret) externalSecret(store string) *yaml.Node {
	// No target.name: the Secret then takes the name of the ExternalSecret,
	// which Kustomize renames (namePrefix, nameSuffix) like the Secret it replaces.
	target := mapping("creationPolicy", str("Orphan"))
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
	if len(s.fields) > 0 {
		data := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, k := range s.fields {
			sk := str(k.key)
			sk.LineComment = k.line
			ref := mapping("key", str(s.refs[k.key]))
			item := mapping("secretKey", sk, "remoteRef", ref)
			item.HeadComment = k.head
			item.Content[2].FootComment = k.foot
			data.Content = append(data.Content, item)
		}
		appendPair(spec, "data", data)
	}

	meta := mapping("name", str(s.name))
	if s.namespace != "" && s.nsFromSecret() {
		appendPair(meta, "namespace", str(s.namespace))
	}
	return mapping(
		"apiVersion", str("external-secrets.io/v1"),
		"kind", str("ExternalSecret"),
		"metadata", meta,
		"spec", spec,
	)
}

// nsFromSecret reports whether the Secret itself carried the namespace.
// A namespace taken from a kustomization is applied by Kustomize again.
func (s *secret) nsFromSecret() bool { return s.nsOwn }

// segment is one YAML document of a file, as text.
type segment struct {
	text    string
	secret  *secret // set for converted-candidate Secrets
	kept    bool    // a document that is not one of our Secrets
	removed bool
}

// manifestFile is a YAML file holding at least one kind: Secret document.
type manifestFile struct {
	path    string // absolute
	out     string // ExternalSecret file
	segs    []*segment
	secrets []*secret
	mixed   bool // also holds other documents or skipped Secrets

	converted  bool
	status     string
	kustStatus string
}

var docSepRe = regexp.MustCompile(`^---(\s|$)`)

func splitSegments(text string) []string {
	var segs []string
	var cur strings.Builder
	for _, l := range strings.SplitAfter(text, "\n") {
		if docSepRe.MatchString(l) && cur.Len() > 0 {
			segs = append(segs, cur.String())
			cur.Reset()
		}
		cur.WriteString(l)
	}
	if cur.Len() > 0 {
		segs = append(segs, cur.String())
	}
	return segs
}

// parseManifest splits a file into documents and reads its Secrets.
// Service-account-token Secrets are not ours: the document stays as it is.
func parseManifest(path string, data []byte, logf func(string, ...any)) (*manifestFile, error) {
	mf := &manifestFile{path: path, out: esFileName(path)}
	for _, text := range splitSegments(string(data)) {
		seg := &segment{text: text}
		mf.segs = append(mf.segs, seg)
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			return nil, err
		}
		if len(doc.Content) == 0 {
			continue
		}
		m := doc.Content[0]
		if m.Kind == yaml.ScalarNode && m.Tag == "!!null" {
			continue
		}
		seg.kept = true
		if m.Kind != yaml.MappingNode || scalarOf(m, "kind") != "Secret" {
			mf.mixed = true
			continue
		}
		if scalarOf(m, "type") == saTokenType {
			logf("skip %s: %s Secret, left alone", filepath.Base(path), saTokenType)
			mf.mixed = true
			continue
		}
		s, err := secretFromManifest(m)
		if err != nil {
			return nil, err
		}
		s.mf, s.seg = mf, seg
		seg.kept = false
		seg.secret = s
		mf.secrets = append(mf.secrets, s)
	}
	return mf, nil
}

func decodeB64(v string) ([]byte, error) {
	v = strings.Join(strings.Fields(v), "")
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	}
	return b, err
}

func secretFromManifest(m *yaml.Node) (*secret, error) {
	meta := valueOf(m, "metadata")
	s := &secret{
		name:        scalarOf(meta, "name"),
		namespace:   scalarOf(meta, "namespace"),
		typ:         scalarOf(m, "type"),
		labels:      valueOf(meta, "labels"),
		annotations: valueOf(meta, "annotations"),
	}
	s.nsOwn = s.namespace != ""
	if s.typ == "" {
		s.typ = "Opaque"
	}
	stringData := valueOf(m, "stringData")
	hasString := func(key string) bool {
		_, v := pairOf(stringData, key)
		return v != nil
	}
	for _, f := range []string{"data", "stringData"} {
		d := valueOf(m, f)
		if d == nil || d.Kind != yaml.MappingNode {
			continue
		}
		if f == "data" && len(d.Content) > 0 {
			s.usesData = true
		}
		for i := 0; i+1 < len(d.Content); i += 2 {
			k, v := d.Content[i], d.Content[i+1]
			if f == "data" && hasString(k.Value) {
				continue // stringData wins over data
			}
			value := v.Value
			if f == "data" {
				b, err := decodeB64(value)
				if err != nil || !utf8.Valid(b) {
					s.binary = append(s.binary, k.Value)
					continue
				}
				value = string(b)
			}
			s.fields = append(s.fields, field{
				key:   k.Value,
				value: value,
				head:  k.HeadComment,
				line:  joinComments(k.LineComment, v.LineComment),
				foot:  joinComments(k.FootComment, v.FootComment),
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
	refs     []string // absolute paths of files:, envs: and env: files

	converted  bool
	status     string
	commented  bool
	start, end int      // 0-based line range of the commented-out entry
	block      []string // the commented-out lines, for the delete step
}

// parseGenerators reads the secretGenerator entries of k, with their values.
// Permission errors are returned; other problems become row statuses.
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
	for idx, item := range gens.Content {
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
			src:         rel(k.path) + "#" + name,
			relPath:     rel(k.path),
			dir:         dir,
			order:       1,
			index:       idx,
		}
		if s.typ == "" {
			s.typ = "Opaque"
		}
		g := &generator{
			kust:     k,
			node:     item,
			out:      filepath.Join(dir, name+"-externalsecret.yaml"),
			behavior: scalarOf(item, "behavior"),
			hashed:   !isTrue(valueOf(opts, "disableNameSuffixHash")) && !isTrue(valueOf(o, "disableNameSuffixHash")),
			sec:      s,
		}
		s.gen = g
		var missing []string
		addFile := func(key, ref string, n *yaml.Node, asFile bool) error {
			p := ref
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			g.refs = append(g.refs, p)
			data, err := os.ReadFile(p)
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					return err
				}
				missing = append(missing, ref)
				return nil
			}
			if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
				s.binary = append(s.binary, key)
				return nil
			}
			if asFile {
				e := field{key: key, value: string(data), file: true}
				e.head, e.line, e.foot = n.HeadComment, n.LineComment, n.FootComment
				s.fields = append(s.fields, e)
				return nil
			}
			return nil
		}
		for _, n := range seqItems(valueOf(item, "literals")) {
			key, val, ok := strings.Cut(n.Value, "=")
			if !ok {
				*notes = append(*notes, fmt.Sprintf("%s: secretGenerator %s: literal %q has no '='", rel(k.path), name, n.Value))
				continue
			}
			s.addField(field{key: strings.TrimSpace(key), value: val, head: n.HeadComment, line: n.LineComment, foot: n.FootComment})
		}
		for _, n := range seqItems(valueOf(item, "files")) {
			key, path, ok := strings.Cut(n.Value, "=")
			if !ok {
				path = n.Value
				key = filepath.Base(path)
			} else if key == "" {
				key = filepath.Base(path)
			}
			if err := addFile(strings.TrimSpace(key), path, n, true); err != nil {
				return nil, err
			}
		}
		envs := seqItems(valueOf(item, "envs"))
		if e := valueOf(item, "env"); e != nil && e.Kind == yaml.ScalarNode {
			envs = append(envs, e)
		}
		for _, n := range envs {
			p := n.Value
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			g.refs = append(g.refs, p)
			kvs, err := readEnv(p)
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					return nil, err
				}
				missing = append(missing, n.Value)
				continue
			}
			for _, kv := range kvs {
				s.addField(field{key: kv[0], value: kv[1]})
			}
		}
		if len(missing) > 0 {
			s.opStatus = "MISSING_FILE"
			s.opNote = "missing: " + strings.Join(missing, " ")
		}
		out = append(out, g)
	}
	return out, nil
}

func (s *secret) addField(e field) {
	for _, k := range s.fields {
		if k.key == e.key {
			return
		}
	}
	s.fields = append(s.fields, e)
}

// readEnv returns the KEY=value pairs of an env file. Lines without "=" and
// comments are ignored.
func readEnv(path string) ([][2]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if i == 0 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out = append(out, [2]string{strings.TrimSpace(key), val})
	}
	return out, nil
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

// itemName is the name used in 1Password item titles.
func (s *secret) itemName() string {
	if s.titleName != "" {
		return s.titleName
	}
	return s.name
}
