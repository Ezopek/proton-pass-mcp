package secretrun

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// capture feeds the chunks and ends the stream.
func capture(secret string, chunks []string, limit int) *Capture {
	c := NewCapture([]byte(secret), limit)
	for _, chunk := range chunks {
		c.Feed([]byte(chunk))
	}
	c.Finish()
	return c
}

type observed struct {
	Text      string
	Count     int
	Truncated bool
}

func seen(c *Capture) observed { return observed{c.Text(), c.Count(), c.Truncated()} }

// Translation of Masking.* of tests/test_run_with_secret.py.

func TestEveryExactOccurrenceIsReplacedAndTheRestIsKept(t *testing.T) {
	if got := seen(capture("abc", []string{"xabcxabcabcx"}, 1000)); got != (observed{"x[masked]x[masked][masked]x", 3, false}) {
		t.Fatal(got)
	}
}

func TestAValueIsFoundWhereverTheReadsFall(t *testing.T) {
	data := "..abc..abc.abcabc.."
	for size := 1; size <= len(data); size++ {
		var chunks []string
		for i := 0; i < len(data); i += size {
			chunks = append(chunks, data[i:min(i+size, len(data))])
		}
		if got := seen(capture("abc", chunks, 1000)); got != (observed{"..[masked]..[masked].[masked][masked]..", 4, false}) {
			t.Errorf("size %d: %v", size, got)
		}
	}
}

func TestMatchesDoNotOverlapAndTheFirstOneWins(t *testing.T) {
	for _, chunks := range [][]string{{"aaa"}, {"a", "a", "a"}, {"aa", "a"}} {
		if got := seen(capture("aa", chunks, 1000)); got != (observed{"[masked]a", 1, false}) {
			t.Errorf("%q: %v", chunks, got)
		}
	}
	if got := capture("aa", []string{"aaaa"}, 1000).Text(); got != "[masked][masked]" {
		t.Error(got)
	}
	if got := capture("aba", []string{"ababa"}, 1000).Text(); got != "[masked]ba" {
		t.Error(got)
	}
}

func TestTheStartOfAValueThatNeverCompletesIsOutputAtTheEnd(t *testing.T) {
	if got := seen(capture("abcdef", []string{"xxabcde"}, 1000)); got != (observed{"xxabcde", 0, false}) {
		t.Error(got)
	}
	if got := capture("abcdef", []string{"xxab", "cd"}, 1000).Text(); got != "xxabcd" {
		t.Error(got)
	}
}

func TestEndingAStreamTwiceGivesTheHeldBytesOnce(t *testing.T) {
	c := NewCapture([]byte("abcdef"), 100)
	c.Feed([]byte("xxabc"))
	c.Finish()
	c.Finish()
	if c.Text() != "xxabc" {
		t.Fatal(c.Text())
	}
}

func TestAOneByteValueIsReplacedEverywhere(t *testing.T) {
	if got := capture("a", []string{"banana"}, 1000).Text(); got != "b[masked]n[masked]n[masked]" {
		t.Fatal(got)
	}
}

func TestAValueThatIsEmptyHidesNothingAndDoesNotLoop(t *testing.T) {
	if got := seen(capture("", []string{"some ", "text"}, 1000)); got != (observed{"some text", 0, false}) {
		t.Fatal(got)
	}
}

func TestTheCutComesAfterTheMask(t *testing.T) {
	for _, c := range []struct {
		limit int
		want  observed
	}{{7, observed{"ab[mask", 1, true}}, {12, observed{"ab[masked]cd", 1, false}}, {11, observed{"ab[masked]c", 1, true}}} {
		if got := seen(capture("0123456789", []string{"ab0123456789cd"}, c.limit)); got != c.want {
			t.Errorf("limit %d: %v", c.limit, got)
		}
	}
}

func TestTheLimitIsExact(t *testing.T) {
	for _, c := range []struct {
		secret string
		chunks []string
		limit  int
		want   observed
	}{
		{"s", []string{"abcd"}, 4, observed{"abcd", 0, false}},
		{"s", []string{"abcd"}, 3, observed{"abc", 0, true}},
		{"s", []string{"abcd"}, 0, observed{"", 0, true}},
		{"", []string{"abcd"}, 3, observed{"abc", 0, true}},
		{"s", nil, 0, observed{"", 0, false}},
	} {
		if got := seen(capture(c.secret, c.chunks, c.limit)); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestWhatIsOverTheLimitIsStillReadAndStillCountedButNeverKept(t *testing.T) {
	got := seen(capture("abc", []string{strings.Repeat("x", 10), "abc", "y", "abc"}, 5))
	if got != (observed{"xxxxx", 2, true}) {
		t.Fatal(got)
	}
}

func TestAHeldStartThatWouldBeCutIsNotShownBeyondTheLimit(t *testing.T) {
	if got := seen(capture("abcdef", []string{"xx", "abcde"}, 3)); got != (observed{"xxa", 0, true}) {
		t.Fatal(got)
	}
}

func TestOutputThatIsNotTextIsKeptAsReplacementCharactersNotDropped(t *testing.T) {
	if got := capture("s", []string{"ok \xff\xfe end"}, 100).Text(); got != "ok �� end" {
		t.Fatal(got)
	}
}

// The vectors are shared with the Python suite (tests/support/capture-vectors.json), which produced them.
func TestEveryVectorGivesTheRecordedTextCountAndCut(t *testing.T) {
	data, err := os.ReadFile("../../tests/support/capture-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name      string   `json:"name"`
		SecretHex string   `json:"secret_hex"`
		Chunks    []string `json:"chunks_hex"`
		Limit     int      `json:"limit"`
		Text      string   `json:"text"`
		Count     int      `json:"count"`
		Truncated bool     `json:"truncated"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 50 {
		t.Fatalf("only %d vectors", len(vectors))
	}
	for _, v := range vectors {
		secret, _ := hex.DecodeString(v.SecretHex)
		c := NewCapture(secret, v.Limit)
		for _, chunk := range v.Chunks {
			b, _ := hex.DecodeString(chunk)
			c.Feed(b)
		}
		c.Finish()
		if got := seen(c); got != (observed{v.Text, v.Count, v.Truncated}) {
			t.Errorf("%s: got %+v, want %+v", v.Name, got, observed{v.Text, v.Count, v.Truncated})
		}
	}
}
