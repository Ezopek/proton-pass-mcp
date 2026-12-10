// Command backendwatch turns the two results of the weekly backend check into
// one action on the single GitHub issue that reports them. It does not talk to
// GitHub: the workflow gives it the pinned tag (by default the one in
// backend.lock.json), the latest release of the pinned repository, the JSON that
// `govulncheck -mode=binary -format json` wrote for the installed backend and
// whether the issue is open. It prints one word on stdout:
//
//	create  open the issue (the body is in --body-file)
//	update  the issue is open and still needed (the body is in --body-file)
//	close   the issue is open and both checks are clean
//	none    nothing to do
//
// Anything it cannot read is an error with exit code 1 and no action.
//
// With --issue-body-file (the body of the open issue) and --comment-file, an update whose latest release or
// vulnerability list differs from what that body records also writes a short comment to --comment-file.
// An unchanged result writes none.
//
//	backendwatch --latest-tag TAG --latest-url URL --govulncheck FILE
//	             --issue-open=BOOL --body-file FILE [--pinned-tag TAG] [--run-url URL]
//	             [--issue-body-file FILE --comment-file FILE]
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

// The four actions, as printed on stdout.
const (
	ActionCreate = "create"
	ActionUpdate = "update"
	ActionClose  = "close"
	ActionNone   = "none"
)

// Input is everything the decision depends on.
type Input struct {
	PinnedTag  string
	LatestTag  string
	LatestURL  string   // the release notes of LatestTag
	Findings   []string // vulnerability IDs, sorted and unique
	IssueOpen  bool
	RunURL     string // optional: the run that did the check
	PinnedRepo string // owner/repo, for the text only
}

// Decide returns the action and, for create and update, the issue body.
func Decide(in Input) (action, body string) {
	needed := in.PinnedTag != in.LatestTag || len(in.Findings) > 0
	switch {
	case needed && in.IssueOpen:
		return ActionUpdate, Body(in)
	case needed:
		return ActionCreate, Body(in)
	case in.IssueOpen:
		return ActionClose, ""
	}
	return ActionNone, ""
}

// Body is the text of the issue.
func Body(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "The weekly check of the pinned backend (`%s`) found something to act on.\n\n", in.PinnedRepo)
	fmt.Fprintf(&b, "- **Pinned release** (`backend.lock.json`): `%s`\n", in.PinnedTag)
	if in.PinnedTag == in.LatestTag {
		fmt.Fprintf(&b, "- **Latest release:** `%s`, the same as the pin ([release notes](%s))\n", in.LatestTag, in.LatestURL)
	} else {
		fmt.Fprintf(&b, "- **Latest release:** `%s`, differs from the pin ([release notes](%s))\n", in.LatestTag, in.LatestURL)
	}
	if len(in.Findings) == 0 {
		b.WriteString("- **Known vulnerabilities in the pinned executable** (`govulncheck -mode=binary`): none\n")
	} else {
		b.WriteString("- **Known vulnerabilities in the pinned executable** (`govulncheck -mode=binary`):\n")
		for _, id := range in.Findings {
			fmt.Fprintf(&b, "  - `%s` (https://pkg.go.dev/vuln/%s)\n", id, id)
		}
	}
	b.WriteString("\nWhat to do (see `docs/COMMUNITY-BACKEND.md`, section \"The weekly check\"): the pin is moved only by the operator.\n")
	b.WriteString("A newer release means following \"Upgrading the binary\". A vulnerability means checking whether a newer release of the pinned repository fixes it and filing the pin move.\n")
	if in.RunURL != "" {
		fmt.Fprintf(&b, "\nChecked by %s\n", in.RunURL)
	}
	return b.String()
}

var (
	recordedLatest = regexp.MustCompile("(?m)^- \\*\\*Latest release:\\*\\* `([^`]+)`")
	recordedVuln   = regexp.MustCompile("(?m)^  - `([^`]+)` \\(https://pkg.go.dev/vuln/")
)

// Recorded reads the latest release and the vulnerability IDs back from the
// body of an issue that Body wrote. ok is false when the body does not record a
// latest release (edited by hand, or not written by this tool).
func Recorded(body string) (latest string, ids []string, ok bool) {
	m := recordedLatest.FindStringSubmatch(body)
	if m == nil {
		return "", nil, false
	}
	for _, v := range recordedVuln.FindAllStringSubmatch(body, -1) {
		ids = append(ids, v[1])
	}
	slices.Sort(ids)
	return m[1], slices.Compact(ids), true
}

// Comment is the short note to post on the open issue when the result differs
// from what its body records, or "" when it does not differ. A body that
// records nothing readable counts as a different result.
func Comment(in Input, oldBody string) string {
	oldLatest, oldIDs, ok := Recorded(oldBody)
	var changes []string
	if !ok {
		changes = append(changes, "the issue did not record a readable result before")
	}
	if !ok || oldLatest != in.LatestTag {
		changes = append(changes, fmt.Sprintf("latest upstream release: `%s`", in.LatestTag))
	}
	added, removed := diff(oldIDs, in.Findings)
	if len(added) > 0 {
		changes = append(changes, "vulnerabilities added: "+codeList(added))
	}
	if len(removed) > 0 {
		changes = append(changes, "vulnerabilities removed: "+codeList(removed))
	}
	if ok && oldLatest == in.LatestTag && len(added) == 0 && len(removed) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("The weekly check has a new result; the issue body is updated.\n\n")
	for _, c := range changes {
		fmt.Fprintf(&b, "- %s\n", c)
	}
	if in.RunURL != "" {
		fmt.Fprintf(&b, "\nChecked by %s\n", in.RunURL)
	}
	return b.String()
}

func diff(old, now []string) (added, removed []string) {
	for _, id := range now {
		if !slices.Contains(old, id) {
			added = append(added, id)
		}
	}
	for _, id := range old {
		if !slices.Contains(now, id) {
			removed = append(removed, id)
		}
	}
	return added, removed
}

func codeList(ids []string) string {
	q := make([]string, len(ids))
	for i, id := range ids {
		q[i] = "`" + id + "`"
	}
	return strings.Join(q, ", ")
}

// Findings reads the JSON stream of `govulncheck -format json` and returns the
// IDs of the vulnerabilities it reports as findings, sorted and unique. It
// fails on a stream that is not complete govulncheck output, so that a scan
// that did not run cannot pass for a clean one.
func Findings(r io.Reader) ([]string, error) {
	dec := json.NewDecoder(r)
	var ids []string
	sawConfig := false
	for {
		var msg struct {
			Config  json.RawMessage `json:"config"`
			Finding *struct {
				OSV string `json:"osv"`
			} `json:"finding"`
		}
		err := dec.Decode(&msg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("govulncheck output: %w", err)
		}
		if msg.Config != nil {
			sawConfig = true
		}
		if msg.Finding != nil {
			if msg.Finding.OSV == "" {
				return nil, errors.New("govulncheck output: a finding without an osv id")
			}
			ids = append(ids, msg.Finding.OSV)
		}
	}
	if !sawConfig {
		return nil, errors.New("govulncheck output: no config message, the scan did not run")
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func main() {
	lock, err := backendlock.Embedded()
	if err != nil {
		fmt.Fprintf(os.Stderr, "backendwatch: %v\n", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, lock))
}

// run returns 0 when it printed an action, 1 when an input is unusable, 2 for
// a usage error.
func run(args []string, stdout, stderr io.Writer, lock *backendlock.Lock) int {
	fs := flag.NewFlagSet("backendwatch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pinned := fs.String("pinned-tag", lock.Tag, "tag of the pinned release (default: the lock)")
	latest := fs.String("latest-tag", "", "tag of the latest release of the pinned repository")
	latestURL := fs.String("latest-url", "", "release notes URL of the latest release")
	vulnFile := fs.String("govulncheck", "", "file with the output of govulncheck -mode=binary -format json")
	open := fs.Bool("issue-open", false, "whether the issue is open now")
	bodyFile := fs.String("body-file", "", "where to write the issue body (create and update)")
	runURL := fs.String("run-url", "", "URL of the run, for the text")
	issueBody := fs.String("issue-body-file", "", "file with the body of the open issue (enables the comment)")
	commentFile := fs.String("comment-file", "", "where to write the comment for a changed result (update only)")
	if err := fs.Parse(args); err != nil {
		return fail(stderr, 2, err.Error())
	}
	if fs.NArg() != 0 || *latest == "" || *latestURL == "" || *vulnFile == "" || *bodyFile == "" || *pinned == "" {
		return fail(stderr, 2, "--latest-tag, --latest-url, --govulncheck and --body-file are required and take no other arguments")
	}
	data, err := os.ReadFile(*vulnFile)
	if err != nil {
		return fail(stderr, 1, err.Error())
	}
	findings, err := Findings(bytes.NewReader(data))
	if err != nil {
		return fail(stderr, 1, err.Error())
	}
	in := Input{
		PinnedTag: *pinned, LatestTag: *latest, LatestURL: *latestURL, Findings: findings,
		IssueOpen: *open, RunURL: *runURL, PinnedRepo: lock.Repo,
	}
	action, body := Decide(in)
	if action == ActionUpdate && *issueBody != "" && *commentFile != "" {
		old, err := os.ReadFile(*issueBody)
		if err != nil {
			return fail(stderr, 1, err.Error())
		}
		if c := Comment(in, string(old)); c != "" {
			if err := os.WriteFile(*commentFile, []byte(c), 0o600); err != nil {
				return fail(stderr, 1, err.Error())
			}
		}
	}
	if body != "" {
		if err := os.WriteFile(*bodyFile, []byte(body), 0o600); err != nil {
			return fail(stderr, 1, err.Error())
		}
	}
	if _, err := fmt.Fprintln(stdout, action); err != nil {
		return fail(stderr, 1, err.Error())
	}
	return 0
}

func fail(stderr io.Writer, code int, msg string) int {
	_, _ = fmt.Fprintf(stderr, "backendwatch: %s\n", msg)
	return code
}
