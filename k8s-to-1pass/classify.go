package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Categorisation, ported from k8s-sec-to-1pass-it.sh (JQ_DEFS, SPLIT, BUILD).

var (
	rePGP      = regexp.MustCompile(`-----BEGIN PGP (PRIVATE|PUBLIC) KEY BLOCK`)
	rePrivKey  = regexp.MustCompile(`^\s*-----BEGIN ((OPENSSH|RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----`)
	reUser     = regexp.MustCompile(`^(user|username|login)$`)
	rePass     = regexp.MustCompile(`^(pass|password|passwd)$`)
	reToken    = regexp.MustCompile(`token|api[_-]?key`)
	reDocker   = regexp.MustCompile(`dockerconfigjson|dockercfg`)
	reCrtKey   = regexp.MustCompile(`\.crt$`)
	rePassLike = regexp.MustCompile(`pass|secret|key`)
	rePrivLike = regexp.MustCompile(`private`)
)

func multiline(v string) bool { return strings.Contains(strings.TrimSuffix(v, "\n"), "\n") }
func isCert(v string) bool    { return strings.Contains(v, "-----BEGIN CERTIFICATE") }
func isPGP(v string) bool     { return rePGP.MatchString(v) }
func isPrivKey(v string) bool { return rePrivKey.MatchString(v) }

func isJSON(v string) bool {
	t := strings.TrimSpace(v)
	if !strings.HasPrefix(t, "{") {
		return false
	}
	var m map[string]any
	return json.Unmarshal([]byte(t), &m) == nil
}

func filelike(f field) bool { return f.file || multiline(f.value) || isJSON(f.value) }

// pick returns the first field whose lowercased key matches re.
func pick(fs []field, re *regexp.Regexp) *field {
	for i := range fs {
		if re.MatchString(strings.ToLower(fs[i].key)) {
			return &fs[i]
		}
	}
	return nil
}

func firstWhere(fs []field, f func(field) bool) *field {
	for i := range fs {
		if f(fs[i]) {
			return &fs[i]
		}
	}
	return nil
}

func anyField(fs []field, f func(field) bool) bool { return firstWhere(fs, f) != nil }

// record is one future 1Password item.
type record struct {
	name   string
	typ    string
	fields []field
}

func category(typ string, fs []field) string {
	val := func(f func(string) bool) func(field) bool { return func(x field) bool { return f(x.value) } }
	key := func(re *regexp.Regexp) func(field) bool {
		return func(x field) bool { return re.MatchString(strings.ToLower(x.key)) }
	}
	switch {
	case typ == "kubernetes.io/tls" || anyField(fs, val(isCert)) || anyField(fs, val(isPGP)):
		return "DOCUMENT"
	case typ == "kubernetes.io/ssh-auth" || anyField(fs, val(isPrivKey)):
		return "SSH_KEY"
	case anyField(fs, func(x field) bool { return x.file }) || anyField(fs, val(multiline)) ||
		anyField(fs, val(isJSON)) || reDocker.MatchString(typ):
		return "SECURE_NOTE"
	case typ == "kubernetes.io/basic-auth" || (anyField(fs, key(reUser)) && anyField(fs, key(rePass))):
		return "LOGIN"
	case anyField(fs, key(reToken)):
		return "API_CREDENTIAL"
	}
	return "PASSWORD"
}

// splitRecords: a Secure Note Secret with several files becomes one record
// per file ("<name>-<key>"), plus "<name>" for the remaining non-file keys.
func splitRecords(s *secret) []record {
	whole := record{name: s.itemName(), typ: s.typ, fields: s.fields}
	var files, rest []field
	for _, f := range s.fields {
		if filelike(f) {
			files = append(files, f)
		} else {
			rest = append(rest, f)
		}
	}
	if category(s.typ, s.fields) != "SECURE_NOTE" || len(files) <= 1 || len(s.binary) > 0 {
		return []record{whole}
	}
	var out []record
	for _, f := range files {
		f.file = true
		out = append(out, record{name: s.itemName() + "-" + f.key, typ: s.typ, fields: []field{f}})
	}
	if len(rest) > 0 {
		out = append(out, record{name: s.itemName(), typ: s.typ, fields: rest})
	}
	return out
}

type sshInfo struct{ Public, Fingerprint, KeyType string }

type opField struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Label   string `json:"label"`
	Value   string `json:"value"`
	Purpose string `json:"purpose,omitempty"`
}

type template struct {
	Title    string    `json:"title"`
	Category string    `json:"category"`
	Fields   []opField `json:"fields"`
}

// plan says how a record maps to an item.
type plan struct {
	Category string
	Template template
	Main     string    // DOCUMENT: main file key
	Attach   []string  // DOCUMENT: attached file keys
	Extra    []opField // DOCUMENT: fields set after the upload
	LabelOf  map[string]string
	Desc     []string
}

func concealed(f field) opField { return opField{Type: "CONCEALED", Label: f.key, Value: f.value} }

// keypart: "ssh-rsa AAAA... comment" -> "ssh-rsa AAAA..."
func keypart(v string) string {
	p := strings.Split(strings.TrimSuffix(v, "\n"), " ")
	if len(p) > 2 {
		p = p[:2]
	}
	return strings.Join(p, " ")
}

type slot struct {
	key                     *field
	id, typ, label, purpose string
}

func (r record) build(cat, source, title string, ssh sshInfo) *plan {
	src := opField{Type: "STRING", Label: "source", Value: source}
	p := &plan{Category: cat, LabelOf: map[string]string{}}
	fs := r.fields

	finish := func(slots []slot, more []opField) {
		used := map[string]bool{}
		var out []opField
		for _, s := range slots {
			if s.key == nil {
				continue
			}
			used[s.key.key] = true
			out = append(out, opField{ID: s.id, Type: s.typ, Label: s.label, Value: s.key.value, Purpose: s.purpose})
			p.LabelOf[s.key.key] = s.label
			p.Desc = append(p.Desc, s.key.key+"->"+s.id)
		}
		for _, f := range fs {
			if !used[f.key] {
				out = append(out, concealed(f))
				p.LabelOf[f.key] = f.key
				p.Desc = append(p.Desc, f.key+"->concealed")
			}
		}
		for _, m := range more {
			out = append(out, m)
			p.Desc = append(p.Desc, "+"+m.Label)
		}
		out = append(out, src)
		p.Template = template{Title: title, Category: cat, Fields: out}
	}

	switch cat {
	case "DOCUMENT":
		main := pick(fs, reCrtKey)
		if main == nil {
			main = firstWhere(fs, func(f field) bool { return isCert(f.value) })
		}
		if main == nil {
			main = firstWhere(fs, func(f field) bool { return isPGP(f.value) })
		}
		if main == nil {
			main = &fs[0]
		}
		p.Main = main.key
		p.LabelOf[main.key] = main.key
		p.Desc = append(p.Desc, main.key+"->document")
		for _, f := range fs {
			if f.key == main.key {
				continue
			}
			if f.file || multiline(f.value) || isPrivKey(f.value) || isPGP(f.value) {
				p.Attach = append(p.Attach, f.key)
				p.Desc = append(p.Desc, f.key+"->file")
			} else {
				p.Extra = append(p.Extra, concealed(f))
				p.Desc = append(p.Desc, f.key+"->concealed")
			}
			p.LabelOf[f.key] = f.key
		}
		p.Extra = append(p.Extra, src)
	case "SSH_KEY":
		k := firstWhere(fs, func(f field) bool { return isPrivKey(f.value) })
		if k == nil {
			k = pick(fs, rePrivLike)
		}
		if k == nil {
			k = &fs[0]
		}
		out := []opField{
			{Type: "CONCEALED", Label: "private key", Value: k.value},
			{Type: "STRING", Label: "public key", Value: ssh.Public},
			{Type: "STRING", Label: "fingerprint", Value: ssh.Fingerprint},
			{Type: "STRING", Label: "key type", Value: ssh.KeyType},
		}
		p.LabelOf[k.key] = "private key"
		p.Desc = append(p.Desc, k.key+"->private key", "+public key", "+fingerprint", "+key type")
		for _, f := range fs {
			if f.key == k.key {
				continue
			}
			if ssh.Public != "" && keypart(f.value) == keypart(ssh.Public) {
				p.LabelOf[f.key] = "public key"
				p.Desc = append(p.Desc, f.key+"->dropped (same as public key)")
				continue
			}
			out = append(out, concealed(f))
			p.LabelOf[f.key] = f.key
			p.Desc = append(p.Desc, f.key+"->concealed")
		}
		p.Template = template{Title: title, Category: cat, Fields: append(out, src)}
	case "SECURE_NOTE":
		k := firstWhere(fs, filelike)
		if k == nil {
			k = &fs[0]
		}
		finish([]slot{{k, "notesPlain", "STRING", "notesPlain", "NOTES"}},
			[]opField{{Type: "STRING", Label: "file name", Value: k.key}})
	case "LOGIN":
		finish([]slot{
			{pick(fs, reUser), "username", "STRING", "username", "USERNAME"},
			{pick(fs, rePass), "password", "CONCEALED", "password", "PASSWORD"},
		}, nil)
	case "API_CREDENTIAL":
		finish([]slot{{pick(fs, reToken), "credential", "CONCEALED", "credential", ""}}, nil)
	default:
		k := pick(fs, rePassLike)
		if k == nil {
			k = &fs[0]
		}
		finish([]slot{{k, "password", "CONCEALED", "password", "PASSWORD"}}, nil)
	}
	return p
}
