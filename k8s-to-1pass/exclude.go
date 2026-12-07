package main

import (
	"regexp"
	"strings"
)

// exclude is one --exclude glob, matched against slash-separated paths
// relative to DIR. "*" and "?" stay within one path segment, "**" spans
// any number of segments. A pattern without "/" also matches base names.
type exclude struct {
	pattern string
	re      *regexp.Regexp
	base    bool
	used    bool
}

func newExclude(pattern string) *exclude {
	p := strings.TrimPrefix(pattern, "./")
	p = strings.TrimSuffix(p, "/")
	return &exclude{pattern: pattern, re: globRegexp(p), base: !strings.Contains(p, "/")}
}

func (e *exclude) match(rel string) bool {
	if e.re.MatchString(rel) {
		return true
	}
	if e.base {
		i := strings.LastIndex(rel, "/")
		return e.re.MatchString(rel[i+1:])
	}
	return false
}

func globRegexp(glob string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case strings.HasPrefix(glob[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 2
		case strings.HasPrefix(glob[i:], "**"):
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}
