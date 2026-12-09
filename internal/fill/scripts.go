package fill

import (
	"embed"
	"strings"
)

// The page scripts are copied unchanged from the Python server's browser_fill.py (the same text, so that the page sees the same
// code in both servers) and assembled the way that module does: the code-field rules are pasted into the inspection and the final
// check, the DOM helpers into the inspection and the write script.
//
//go:embed js/*.js
var scripts embed.FS

func script(name string) string {
	b, err := scripts.ReadFile("js/" + name + ".js")
	if err != nil {
		panic(err) // the embedded file set is fixed at build time
	}
	return string(b)
}

var (
	codeRulesJS = script("coderules")
	domJS       = script("dom")

	// InspectJS finds the username, password and code fields and reports the shape of the page.
	InspectJS = strings.NewReplacer("/*CODE_RULES*/", codeRulesJS, "/*DOM*/", domJS).Replace(script("inspect"))
	// WriteJS writes the values and submits the form.
	WriteJS = strings.NewReplacer("/*DOM*/", domJS).Replace(script("write"))
	// ClearJS is the final check: it clears every password and code field and reads them back.
	ClearJS = strings.NewReplacer("/*CODE_RULES*/", codeRulesJS).Replace(script("clear"))
)

// CodeRulesJS is the code-field rules text that the inspection and the final check share.
func CodeRulesJS() string { return codeRulesJS }
