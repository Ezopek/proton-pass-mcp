package core

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// FoldTitle is the caseless, accent-insensitive, compatibility-folded form of a title or a query word, used only by
// title_contains: NFKD, combining marks (category Mn) dropped, full case folding, NFKC. So "Café", "CAFE", "ＢＡＮＫ" and
// "Straße"/"STRASSE" meet. A search aid, not an identity. Port of fold_title in the Python server's core.py; the vectors in
// testdata/vectors/fold-title-vectors.json are the output of the Python reference.
func FoldTitle(text string) string {
	decomposed := norm.NFKD.String(text)
	stripped := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, decomposed)
	return norm.NFKC.String(strings.Map(cherokee, cases.Fold().String(stripped)))
}

// cherokee gives Cherokee its Unicode full case folding, which maps to the capital letters (CaseFolding.txt, status C); the
// folder of x/text maps them to the small ones, which would make a search for the same letters differ from the Python server's.
func cherokee(r rune) rune {
	switch {
	case r >= 0xAB70 && r <= 0xABBF:
		return r - 0x97D0 // U+13A0 .. U+13EF
	case r >= 0x13F8 && r <= 0x13FD:
		return r - 8 // U+13F0 .. U+13F5
	}
	return r
}

// pyFields splits like Python's str.split(): on every character str.isspace() accepts.
func pyFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
	})
}

// casefold is Python's str.casefold(): full case folding, nothing else.
func casefold(s string) string { return strings.Map(cherokee, cases.Fold().String(s)) }
