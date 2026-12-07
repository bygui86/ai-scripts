package main

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
)

// item is one 1Password item made from a record of a Secret.
type item struct {
	title, category string
	status, note    string
}

// runItem remembers the first record that used a title in this run.
type runItem struct {
	hash string
	src  string
	it   *item
}

func okStatus(st string) bool { return st == "CREATED" || st == "EXISTS" || st == "PLANNED" }

// recordHash identifies the content of a record, ignoring where it came from.
func recordHash(r record) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n", r.typ)
	fs := append([]field(nil), r.fields...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].key < fs[j].key })
	for _, f := range fs {
		fmt.Fprintf(h, "%q=%q %v\n", f.key, f.value, f.file)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// migrate is step 1: every Secret becomes one or more 1Password items.
func (a *app) migrate() {
	for _, s := range a.secrets {
		a.migrateSecret(s)
	}
}

func (a *app) migrateSecret(s *secret) {
	if s.opStatus != "" {
		a.logf("-- %s: skipped, %s%s", s.src, s.opStatus, noteSuffix(s.opNote))
		return
	}
	switch {
	case len(s.fields) == 0 && len(s.binary) == 0:
		s.opStatus, s.opNote = "EMPTY", "no data"
	case len(s.binary) > 0:
		s.opStatus, s.opNote = "BINARY", "non-text keys: "+strings.Join(s.binary, ",")
	}
	if s.opStatus != "" {
		a.logf("-- %s_%s: skipped, %s (%s)", s.namespace, s.itemName(), s.opStatus, s.opNote)
		return
	}
	s.refs = map[string]string{}
	recs := splitRecords(s)
	if len(recs) > 1 {
		a.logf("-- %s_%s: several files, split into %d items", s.namespace, s.itemName(), len(recs))
	}
	for _, r := range recs {
		it, p := a.migrateRecord(s, r)
		s.items = append(s.items, it)
		if p != nil {
			for k, l := range p.LabelOf {
				s.refs[k] = it.title + "/" + l
			}
		}
	}

	// Aggregate: the first item that is not fine decides, else CREATED wins.
	var created, planned bool
	for _, it := range s.items {
		if !okStatus(it.status) {
			s.opStatus, s.opNote = it.status, it.title+": "+it.note
			break
		}
		created = created || it.status == "CREATED"
		planned = planned || it.status == "PLANNED"
	}
	if s.opStatus == "" {
		switch {
		case planned:
			s.opStatus = "PLANNED"
		case created:
			s.opStatus = "CREATED"
		default:
			s.opStatus = "EXISTS"
		}
		var notes []string
		for _, it := range s.items {
			if it.note != "" {
				notes = append(notes, it.note)
			}
		}
		s.opNote = strings.Join(notes, "; ")
	}
	s.eligible = s.selected && okStatus(s.opStatus)
}

func noteSuffix(n string) string {
	if n == "" {
		return ""
	}
	return " (" + n + ")"
}

// migrateRecord classifies one record, checks for an existing item, then
// creates it or only logs the plan. The plan is returned for the ES field map.
func (a *app) migrateRecord(s *secret, r record) (*item, *plan) {
	title := s.namespace + "_" + r.name
	cat := category(r.typ, r.fields)
	it := &item{title: title, category: cat}
	hash := recordHash(r)

	if a.vaultTitles[s.vault][title] {
		it.status, it.note = "EXISTS", fmt.Sprintf("already in vault '%s'", s.vault)
		a.logf("-- %s: skipped, EXISTS (%s)", title, it.note)
		return it, r.build(cat, s.src, title, sshInfo{})
	}
	if prev := a.runTitles[s.vault+"\x00"+title]; prev != nil {
		switch {
		case prev.hash != hash:
			it.status = "CONFLICT"
			it.note = fmt.Sprintf("same title as %s with different values", prev.src)
			a.logf("-- %s: skipped, CONFLICT (%s)", title, it.note)
			return it, nil
		case okStatus(prev.it.status):
			it.status, it.note = "EXISTS", "same values as "+prev.src+", item shared"
		default:
			it.status, it.note = prev.it.status, "same values as "+prev.src+": "+prev.it.note
		}
		a.logf("-- %s: skipped, %s (%s)", title, it.status, it.note)
		return it, r.build(cat, s.src, title, sshInfo{})
	}
	a.runTitles[s.vault+"\x00"+title] = &runItem{hash: hash, src: s.src, it: it}

	var ssh sshInfo
	if cat == "SSH_KEY" {
		if !a.importSSH {
			it.status = "IMPORT_MANUALLY"
			it.note = "op CLI cannot import SSH keys: use the desktop app, or --import-ssh-key"
			a.logf("-- %s: skipped, %s", title, it.status)
			return it, nil
		}
		k := firstWhere(r.fields, func(f field) bool { return isPrivKey(f.value) })
		if k == nil {
			k = &r.fields[0]
		}
		var err error
		if ssh, err = readSSHInfo(a.tmp, k.value); err != nil {
			it.status, it.note = "FAILED", "ssh-keygen cannot read the private key (passphrase?)"
			a.failed = true
			a.logf("-- %s: FAILED, %s", title, it.note)
			return it, nil
		}
	}

	p := r.build(cat, s.src, title, ssh)
	desc := strings.Join(p.Desc, ", ")
	if a.dryRun {
		a.logf("[dry-run] %s: %s in vault '%s', fields: %s", title, cat, s.vault, desc)
		it.status = "PLANNED"
		return it, p
	}
	a.logf("-> %s: creating %s in vault '%s' (%s)", title, cat, s.vault, s.src)
	a.dbg("  fields: %s", desc)

	if cat == "DOCUMENT" {
		incomplete, step, err := a.op.createDocument(s.vault, title, r, p, a.tmp)
		switch {
		case err == nil:
			it.status = "CREATED"
		case incomplete:
			it.status, it.note = "FAILED", fmt.Sprintf("item created but incomplete, step '%s' failed: %v", step, err)
			a.failed = true
		default:
			it.status, it.note = "FAILED", fmt.Sprintf("not created: %v", err)
			a.failed = true
		}
	} else if err := a.op.createItem(s.vault, p); err != nil {
		it.status, it.note = "FAILED", fmt.Sprintf("not created: %v", err)
		a.failed = true
	} else {
		it.status = "CREATED"
	}
	if it.status == "FAILED" {
		a.logf("   FAILED: %s", it.note)
	} else {
		a.logf("   created")
	}
	return it, p
}
