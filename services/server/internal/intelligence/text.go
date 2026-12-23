package intelligence

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const maxText = 100_000

var hidden = map[atom.Atom]bool{atom.Script: true, atom.Style: true, atom.Iframe: true, atom.Object: true,
	atom.Noscript: true, atom.Template: true, atom.Svg: true, atom.Math: true, atom.Head: true}

// plain reduces untrusted markup to text. The site renders this text only, so
// scripts, handlers, frames and links in an article have no way to run.
func plain(markup string) string {
	var out strings.Builder
	z := html.NewTokenizer(strings.NewReader(markup))
	var skipped atom.Atom
	depth := 0
	for out.Len() < maxText {
		kind := z.Next()
		if kind == html.ErrorToken {
			break
		}
		token := z.Token()
		switch kind {
		case html.TextToken:
			if depth == 0 {
				out.WriteString(token.Data)
			}
		case html.StartTagToken:
			if depth > 0 && token.DataAtom == skipped {
				depth++
			} else if depth == 0 && hidden[token.DataAtom] {
				skipped, depth = token.DataAtom, 1
			}
		case html.EndTagToken:
			if depth > 0 && token.DataAtom == skipped {
				depth--
			}
		}
		if depth == 0 && kind != html.TextToken {
			switch token.DataAtom {
			case atom.P, atom.Br, atom.Div, atom.Li, atom.Tr, atom.H1, atom.H2, atom.H3, atom.H4, atom.Pre:
				out.WriteByte('\n')
			}
		}
	}
	return tidy(out.String())
}

// tidy keeps paragraphs, removes control characters and bounds the length.
func tidy(s string) string {
	lines := strings.Split(strings.ToValidUTF8(s, ""), "\n")
	kept := lines[:0]
	for _, line := range lines {
		line = strings.Join(strings.FieldsFunc(line, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
		if line != "" {
			kept = append(kept, line)
		}
	}
	s = strings.Join(kept, "\n")
	if len(s) > maxText {
		end := maxText
		for !utf8.RuneStart(s[end]) {
			end--
		}
		s = s[:end]
	}
	return s
}

func oneLine(s string, limit int) string {
	r := []rune(strings.ReplaceAll(tidy(s), "\n", " "))
	if len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return string(r)
}

var cveID = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,19}\b`)

func mentionedCVEs(texts ...string) []string {
	var found []string
	for _, text := range texts {
		for _, id := range cveID.FindAllString(text, 200) {
			if id = strings.ToUpper(id); !slices.Contains(found, id) {
				found = append(found, id)
			}
		}
	}
	return found
}

func isCVE(id string) bool { return cveID.FindString(id) == id && id != "" }

// segment spaces Han, Kana and Hangul runs into overlapping pairs. PostgreSQL
// has no dictionary for them and would otherwise index a whole phrase as one
// word. Queries pass through the same function.
func segment(s string) string {
	var out strings.Builder
	var previous rune
	for _, r := range s {
		if !unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) {
			if previous != 0 {
				out.WriteByte(' ')
			}
			previous = 0
			out.WriteRune(r)
			continue
		}
		out.WriteByte(' ')
		if previous != 0 {
			out.WriteRune(previous)
			out.WriteRune(r)
			out.WriteByte(' ')
		}
		out.WriteRune(r)
		previous = r
	}
	return out.String()
}

// Phrase prepares words that must stand together in a document. Pairs of
// Chinese characters are not neighbours in the index, so those texts and only
// those must be searched as separate words.
func Phrase(s string) (terms string, together bool) {
	terms = segment(oneLine(s, 200))
	for _, r := range terms {
		if r > 0x2e80 {
			return searchTerms(s), false
		}
	}
	return terms, true
}

// searchTerms segments a query. Pairs replace their single characters, which
// would add nothing but common words.
func searchTerms(q string) string {
	var terms []string
	for _, word := range strings.Fields(segment(q)) {
		if n := len(terms); n > 0 {
			last := []rune(terms[n-1])
			if r := []rune(word); len(r) == 2 && len(last) == 1 && last[0] == r[0] && last[0] > 0x2e80 {
				terms[n-1] = word
				continue
			} else if len(r) == 1 && len(last) == 2 && last[1] == r[0] && r[0] > 0x2e80 {
				continue
			}
		}
		terms = append(terms, word)
	}
	return strings.Join(terms, " ")
}
