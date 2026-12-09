package core

import (
	"encoding/json"
	"os"
	"testing"
)

// The vectors are the output of the Python reference (tests/test_fold_title_vectors.py reads the same file).
func TestFoldTitleVectorsAreSharedWithPython(t *testing.T) {
	data, err := os.ReadFile("../../testdata/vectors/fold-title-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct{ Input, Folded string }
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) < 50 {
		t.Fatalf("only %d vectors", len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		if got := FoldTitle(v.Input); got != v.Folded {
			t.Errorf("FoldTitle(%+q) = %+q, want %+q", v.Input, got, v.Folded)
		}
	}
}

func TestFoldTitleMeetsTheSpellingsOfOneWord(t *testing.T) {
	want := FoldTitle("cafe")
	for _, s := range []string{"Café", "CAFE", "café", "ＣＡＦＥ"} {
		if FoldTitle(s) != want {
			t.Errorf("%+q", s)
		}
	}
	if FoldTitle("Straße") != FoldTitle("STRASSE") {
		t.Error("sharp s")
	}
}
