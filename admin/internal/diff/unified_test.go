package diff

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestUnifiedIdentical(t *testing.T) {
	res := Unified("a.conf", "b.conf", "line1\nline2\n", "line1\nline2\n", Options{})
	if res.Changed || res.Truncated || res.AddedLines != 0 || res.RemovedLines != 0 {
		t.Fatalf("expected unchanged result, got %+v", res)
	}
	if res.UnifiedText != "" || res.Summary != "no changes" {
		t.Fatalf("unexpected text/summary: %+v", res)
	}
}

func TestUnifiedAddDeleteModify(t *testing.T) {
	oldText := "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n"
	newText := "line1\nline2-mod\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\nline11\n"

	res := Unified("old.conf\r\nInject", "new.conf", oldText, newText, Options{ContextLines: 2})
	if !res.Changed || res.Truncated {
		t.Fatalf("expected changed non-truncated result, got %+v", res)
	}
	if res.AddedLines != 2 || res.RemovedLines != 1 {
		t.Fatalf("got +%d -%d, want +2 -1 (text:\n%s)", res.AddedLines, res.RemovedLines, res.UnifiedText)
	}
	if strings.Contains(res.UnifiedText, "\r\nInject") {
		t.Fatalf("header name should sanitize control chars: %q", res.UnifiedText)
	}
	for _, want := range []string{
		"--- old.conf  Inject",
		"+++ new.conf",
		"-line2",
		"+line2-mod",
		"+line11",
		"@@ -",
	} {
		if !strings.Contains(res.UnifiedText, want) {
			t.Errorf("unified diff missing %q:\n%s", want, res.UnifiedText)
		}
	}

	// Empty -> non-empty
	ins := Unified("empty", "full", "", "alpha\nbeta\n", Options{})
	if !ins.Changed || ins.AddedLines != 2 || ins.RemovedLines != 0 {
		t.Fatalf("empty->full unexpected: %+v", ins)
	}
	if !strings.Contains(ins.UnifiedText, "@@ -0,0 +1,2 @@") {
		t.Fatalf("unexpected header for insert into empty:\n%s", ins.UnifiedText)
	}

	// Non-empty -> empty
	del := Unified("full", "empty", "alpha\nbeta\n", "", Options{})
	if !del.Changed || del.AddedLines != 0 || del.RemovedLines != 2 {
		t.Fatalf("full->empty unexpected: %+v", del)
	}
	if !strings.Contains(del.UnifiedText, "@@ -1,2 +0,0 @@") {
		t.Fatalf("unexpected header for delete all:\n%s", del.UnifiedText)
	}
}

func TestUnifiedBudgetsDegradeGracefully(t *testing.T) {
	// Exceed MaxLines.
	var oldB, newB strings.Builder
	for i := 0; i < MaxLines+5; i++ {
		fmt.Fprintf(&oldB, "old-%d\n", i)
		fmt.Fprintf(&newB, "new-%d\n", i)
	}
	lineRes := Unified("a", "b", oldB.String(), newB.String(), Options{})
	if !lineRes.Changed || !lineRes.Truncated || !strings.Contains(lineRes.Summary, "line budget") {
		t.Fatalf("expected line budget truncation, got %+v", lineRes)
	}

	// Exceed MaxLineBytes.
	longLine := strings.Repeat("x", MaxLineBytes+10)
	longRes := Unified("a", "b", longLine, "short", Options{})
	if !longRes.Changed || !longRes.Truncated || !strings.Contains(longRes.Summary, "single line") {
		t.Fatalf("expected single-line truncation, got %+v", longRes)
	}

	// Exceed MaxEditDistance (with lines well under MaxLines).
	var distA, distB strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&distA, "a-%d\n", i)
		fmt.Fprintf(&distB, "b-%d\n", i)
	}
	distRes := Unified("a", "b", distA.String(), distB.String(), Options{})
	if !distRes.Changed || !distRes.Truncated || !strings.Contains(distRes.Summary, "edit distance") {
		t.Fatalf("expected edit distance truncation, got %+v", distRes)
	}

	// Prefix/suffix trimming lets a large file with a small middle change succeed.
	var bigOld, bigNew strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&bigOld, "same-%d\n", i)
		if i == 1000 {
			bigNew.WriteString("changed-1000\n")
		} else {
			fmt.Fprintf(&bigNew, "same-%d\n", i)
		}
	}
	midRes := Unified("a", "b", bigOld.String(), bigNew.String(), Options{})
	if !midRes.Changed || midRes.Truncated || midRes.AddedLines != 1 || midRes.RemovedLines != 1 {
		t.Fatalf("expected trimmed diff to succeed with +1 -1, got %+v", midRes)
	}

	// Output byte truncation.
	var outOld, outNew strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&outOld, "old-line-%04d-%s\n", i, strings.Repeat("A", 100))
		fmt.Fprintf(&outNew, "new-line-%04d-%s\n", i, strings.Repeat("B", 100))
	}
	outRes := Unified("a", "b", outOld.String(), outNew.String(), Options{MaxOutputBytes: 1024})
	if !outRes.Changed || !outRes.Truncated || len(outRes.UnifiedText) > 1024 {
		t.Fatalf("expected output truncation <= 1024 bytes, got len=%d truncated=%v", len(outRes.UnifiedText), outRes.Truncated)
	}
}

func TestUnifiedConcurrencyCapAndCancellation(t *testing.T) {
	// Occupy all semaphore slots and verify UnifiedContext honors cancellation.
	for i := 0; i < maxConcurrentDiffs; i++ {
		diffSem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledRes := UnifiedContext(ctx, "a", "b", "x\n", "y\n", Options{})
	if !canceledRes.Truncated || !strings.Contains(canceledRes.Summary, "canceled") {
		for i := 0; i < maxConcurrentDiffs; i++ {
			<-diffSem
		}
		t.Fatalf("expected canceled fallback when semaphore full, got %+v", canceledRes)
	}
	for i := 0; i < maxConcurrentDiffs; i++ {
		<-diffSem
	}

	// Hammer Unified concurrently across 16 goroutines under -race.
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			oldS := fmt.Sprintf("h1\nh2\nline-%d\nh4\n", idx)
			newS := fmt.Sprintf("h1\nh2\nline-%d-new\nh4\n", idx)
			res := Unified("old", "new", oldS, newS, Options{})
			if res.Changed && !res.Truncated && res.AddedLines == 1 && res.RemovedLines == 1 {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := okCount.Load(); got != 16 {
		t.Fatalf("expected all 16 concurrent diffs to succeed, got %d", got)
	}
}

func TestUnifiedTrailingNewlineDiff(t *testing.T) {
	cases := []struct {
		name      string
		oldText   string
		newText   string
		wantLines []string
	}{
		{
			name:    "add_trailing_newline",
			oldText: "a",
			newText: "a\n",
			wantLines: []string{
				"-a\n\\ No newline at end of file\n",
				"+a\n",
			},
		},
		{
			name:    "remove_trailing_newline",
			oldText: "a\n",
			newText: "a",
			wantLines: []string{
				"-a\n",
				"+a\n\\ No newline at end of file\n",
			},
		},
		{
			name:    "no_newline_vs_added_line_with_newline",
			oldText: "a",
			newText: "a\nb\n",
			wantLines: []string{
				"-a\n\\ No newline at end of file\n",
				"+a\n",
				"+b\n",
			},
		},
		{
			name:    "equal_last_line_both_no_newline",
			oldText: "x\na",
			newText: "y\na",
			wantLines: []string{
				" a\n\\ No newline at end of file\n",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Unified("old", "new", tc.oldText, tc.newText, Options{})
			if !res.Changed {
				t.Fatalf("expected Changed=true, got %+v", res)
			}
			for _, want := range tc.wantLines {
				if !strings.Contains(res.UnifiedText, want) {
					t.Fatalf("missing %q in:\n%s", want, res.UnifiedText)
				}
			}
		})
	}
}
