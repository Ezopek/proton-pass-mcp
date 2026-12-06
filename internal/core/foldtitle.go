package core

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// FoldTitle is the caseless, accent-insensitive, compatibility-folded form of a title or a query word, used only by
// title_contains: NFKD, combining marks (category Mn) dropped, full case folding, NFKC. So "Café", "CAFE", "ＢＡＮＫ" and
// "Straße"/"STRASSE" meet. A search aid, not an identity. Port of fold_title in protonpass_tools/core.py; the vectors in
// testdata/fold_title_vectors.json are read by both suites.
func FoldTitle(text string) string {
	decomposed := norm.NFKD.String(text)
	stripped := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, decomposed)
	return norm.NFKC.String(cases.Fold().String(stripped))
}

// pyFields splits like Python's str.split(): on every character str.isspace() accepts.
func pyFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
	})
}
