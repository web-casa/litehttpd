// Package diff provides bounded, memory-safe Myers line-level unified diffs
// with strict input, edit-distance, output, and concurrency budgets.
package diff

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultContextLines is the default number of unchanged lines around each hunk.
	DefaultContextLines = 3
	// MaxEditDistance caps the Myers search depth (D) to avoid quadratic blowups.
	MaxEditDistance = 1024
	// MaxLines caps the number of lines accepted on either input side.
	MaxLines = 4000
	// MaxLineBytes caps the byte length of any single input line.
	MaxLineBytes = 8192
	// MaxOutputBytes caps the serialized UnifiedText byte length.
	MaxOutputBytes = 256 * 1024

	maxContextLines    = 20
	maxConcurrentDiffs = 4
)

var diffSem = make(chan struct{}, maxConcurrentDiffs)

// Options configures budgets for Unified. Zero values default to the package
// hard limits; values exceeding hard limits are clamped down.
type Options struct {
	ContextLines    int
	MaxEditDistance int
	MaxLines        int
	MaxLineBytes    int
	MaxOutputBytes  int
}

// Result holds a line-level unified diff and summary statistics.
type Result struct {
	UnifiedText  string `json:"unified_text"`
	AddedLines   int    `json:"added_lines"`
	RemovedLines int    `json:"removed_lines"`
	Changed      bool   `json:"changed"`
	Truncated    bool   `json:"truncated"`
	Summary      string `json:"summary"`
}

type resolvedOpts struct {
	contextLines    int
	maxEditDistance int
	maxLines        int
	maxLineBytes    int
	maxOutputBytes  int
}

func resolveOptions(opts Options) resolvedOpts {
	ctxLines := opts.ContextLines
	if ctxLines <= 0 {
		ctxLines = DefaultContextLines
	} else if ctxLines > maxContextLines {
		ctxLines = maxContextLines
	}
	return resolvedOpts{
		contextLines:    ctxLines,
		maxEditDistance: clampBudget(opts.MaxEditDistance, MaxEditDistance),
		maxLines:        clampBudget(opts.MaxLines, MaxLines),
		maxLineBytes:    clampBudget(opts.MaxLineBytes, MaxLineBytes),
		maxOutputBytes:  clampBudget(opts.MaxOutputBytes, MaxOutputBytes),
	}
}

func clampBudget(val, hardCap int) int {
	if val <= 0 || val > hardCap {
		return hardCap
	}
	return val
}

// Unified computes a bounded Myers line-level unified diff between oldText and newText.
// When input size, line length, edit distance, or output size exceeds budget,
// Unified degrades gracefully with Truncated=true and a human-readable Summary.
func Unified(oldName, newName, oldText, newText string, opts Options) Result {
	return UnifiedContext(context.Background(), oldName, newName, oldText, newText, opts)
}

// UnifiedContext is like Unified, except waiting for the bounded concurrency
// semaphore respects ctx cancellation.
func UnifiedContext(ctx context.Context, oldName, newName, oldText, newText string, opts Options) Result {
	oName := sanitizeHeaderName(oldName)
	nName := sanitizeHeaderName(newName)
	cfg := resolveOptions(opts)

	if oldText == newText {
		return Result{
			Changed: false,
			Summary: "no changes",
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case diffSem <- struct{}{}:
		defer func() { <-diffSem }()
	case <-ctx.Done():
		return truncatedFallback(oName, nName, "diff canceled while waiting for concurrency slot", cfg.maxOutputBytes)
	}

	oldLines, oldHasNL, oldTooMany, oldLineTooLong := splitBoundedLines(oldText, cfg.maxLines, cfg.maxLineBytes)
	newLines, newHasNL, newTooMany, newLineTooLong := splitBoundedLines(newText, cfg.maxLines, cfg.maxLineBytes)
	if oldLineTooLong || newLineTooLong {
		return truncatedFallback(
			oName,
			nName,
			fmt.Sprintf("diff truncated: single line exceeded budget (%d bytes)", cfg.maxLineBytes),
			cfg.maxOutputBytes,
		)
	}
	if oldTooMany || newTooMany {
		return truncatedFallback(
			oName,
			nName,
			fmt.Sprintf("diff truncated: input exceeded line budget (%d lines)", cfg.maxLines),
			cfg.maxOutputBytes,
		)
	}

	trailingMismatch := len(oldLines) > 0 && len(newLines) > 0 && oldHasNL != newHasNL && oldLines[len(oldLines)-1] == newLines[len(newLines)-1]
	cmpOld := oldLines
	cmpNew := newLines
	if trailingMismatch {
		cmpOld = oldLines[:len(oldLines)-1]
		cmpNew = newLines[:len(newLines)-1]
	}

	prefixLen := 0
	for prefixLen < len(cmpOld) && prefixLen < len(cmpNew) && cmpOld[prefixLen] == cmpNew[prefixLen] {
		prefixLen++
	}
	oldEnd := len(cmpOld)
	newEnd := len(cmpNew)
	for oldEnd > prefixLen && newEnd > prefixLen && cmpOld[oldEnd-1] == cmpNew[newEnd-1] {
		oldEnd--
		newEnd--
	}

	midOps, ok := myersDiff(cmpOld[prefixLen:oldEnd], cmpNew[prefixLen:newEnd], cfg.maxEditDistance)
	if !ok {
		return truncatedFallback(
			oName,
			nName,
			fmt.Sprintf("diff truncated: edit distance exceeded budget (%d) across %d old and %d new lines", cfg.maxEditDistance, len(oldLines), len(newLines)),
			cfg.maxOutputBytes,
		)
	}

	oldNoNL := func(idx int) bool { return !oldHasNL && idx == len(oldLines)-1 }
	newNoNL := func(idx int) bool { return !newHasNL && idx == len(newLines)-1 }

	ops := make([]editOp, 0, len(oldLines)+len(newLines))
	added := 0
	removed := 0
	appendEqual := func(oldIdx, newIdx int) {
		if oldNoNL(oldIdx) != newNoNL(newIdx) {
			ops = append(ops, editOp{kind: opDelete, oldIdx: oldIdx}, editOp{kind: opInsert, newIdx: newIdx})
			removed++
			added++
			return
		}
		ops = append(ops, editOp{kind: opEqual, oldIdx: oldIdx, newIdx: newIdx})
	}

	for i := 0; i < prefixLen; i++ {
		appendEqual(i, i)
	}
	for _, op := range midOps {
		switch op.kind {
		case opEqual:
			appendEqual(op.oldIdx+prefixLen, op.newIdx+prefixLen)
		case opDelete:
			op.oldIdx += prefixLen
			ops = append(ops, op)
			removed++
		case opInsert:
			op.newIdx += prefixLen
			ops = append(ops, op)
			added++
		}
	}
	tailCount := len(cmpOld) - oldEnd
	for i := 0; i < tailCount; i++ {
		appendEqual(oldEnd+i, newEnd+i)
	}
	if trailingMismatch {
		ops = append(ops, editOp{kind: opDelete, oldIdx: len(oldLines) - 1}, editOp{kind: opInsert, newIdx: len(newLines) - 1})
		removed++
		added++
	}

	if added == 0 && removed == 0 {
		return Result{
			Changed: false,
			Summary: "no changes",
		}
	}

	text, truncated := renderUnified(oName, nName, oldLines, newLines, oldHasNL, newHasNL, ops, cfg.contextLines, cfg.maxOutputBytes)
	summary := fmt.Sprintf("+%d -%d lines", added, removed)
	if truncated {
		summary += " (output truncated)"
	}
	return Result{
		UnifiedText:  text,
		AddedLines:   added,
		RemovedLines: removed,
		Changed:      true,
		Truncated:    truncated,
		Summary:      summary,
	}
}

func sanitizeHeaderName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "file"
	}
	var sb strings.Builder
	sb.Grow(min(len(trimmed), 256))
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			sb.WriteByte(' ')
		} else {
			sb.WriteRune(r)
		}
		if sb.Len() >= 256 {
			break
		}
	}
	return sb.String()
}

func splitBoundedLines(s string, maxLines, maxLineBytes int) (lines []string, hasTrailingNL, tooMany, lineTooLong bool) {
	if s == "" {
		return nil, true, false, false
	}
	hasTrailingNL = strings.HasSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\n")
	lines = make([]string, 0, min(maxLines, strings.Count(s, "\n")+1))
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '\n' {
			if i-start >= maxLineBytes {
				return nil, hasTrailingNL, false, true
			}
			continue
		}
		seg := s[start:i]
		if len(seg) > maxLineBytes {
			return nil, hasTrailingNL, false, true
		}
		if len(lines) >= maxLines {
			return nil, hasTrailingNL, true, false
		}
		lines = append(lines, seg)
		start = i + 1
	}
	return lines, hasTrailingNL, false, false
}

type opKind uint8

const (
	opEqual opKind = iota
	opDelete
	opInsert
)

type editOp struct {
	kind   opKind
	oldIdx int
	newIdx int
}

type traceStep struct {
	vals []int32 // vals[(k+d)/2] stores furthest-reaching x on diagonal k after step d
}

// myersDiff computes a shortest edit script between a and b bounded by maxD.
// It returns (nil, false) when the edit distance exceeds maxD.
func myersDiff(a, b []string, maxD int) ([]editOp, bool) {
	n := len(a)
	m := len(b)
	if n == 0 && m == 0 {
		return nil, true
	}
	if n == 0 {
		if m > maxD {
			return nil, false
		}
		ops := make([]editOp, m)
		for i := 0; i < m; i++ {
			ops[i] = editOp{kind: opInsert, newIdx: i}
		}
		return ops, true
	}
	if m == 0 {
		if n > maxD {
			return nil, false
		}
		ops := make([]editOp, n)
		for i := 0; i < n; i++ {
			ops[i] = editOp{kind: opDelete, oldIdx: i}
		}
		return ops, true
	}

	offset := maxD
	v := make([]int, 2*maxD+1)
	trace := make([]traceStep, 0, min(maxD+1, n+m+1))

	found := false
	for d := 0; d <= maxD; d++ {
		snap := make([]int32, d+1)
		for i := 0; i <= d; i++ {
			k := -d + 2*i
			var x int
			switch {
			case d == 0:
				x = 0
			case k == -d || (k != d && v[offset+k-1] < v[offset+k+1]):
				x = v[offset+k+1]
			default:
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[offset+k] = x
			// n and m are bounded by MaxLines (4000), well within int32.
			snap[i] = int32(x) //nolint:gosec // G115: bounded by MaxLines=4000
			if x >= n && y >= m {
				trace = append(trace, traceStep{vals: snap})
				found = true
				break
			}
		}
		if found {
			break
		}
		trace = append(trace, traceStep{vals: snap})
	}
	if !found {
		return nil, false
	}

	ops := make([]editOp, 0, n+m)
	x, y := n, m
	for d := len(trace) - 1; d > 0; d-- {
		prev := trace[d-1].vals
		k := x - y
		var prevK int
		if k == -d || (k != d && prev[(k-1+d-1)/2] < prev[(k+1+d-1)/2]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := int(prev[(prevK+d-1)/2])
		prevY := prevX - prevK

		for x > prevX && y > prevY {
			ops = append(ops, editOp{kind: opEqual, oldIdx: x - 1, newIdx: y - 1})
			x--
			y--
		}
		if x == prevX {
			ops = append(ops, editOp{kind: opInsert, newIdx: y - 1})
			y--
		} else {
			ops = append(ops, editOp{kind: opDelete, oldIdx: x - 1})
			x--
		}
	}
	for x > 0 && y > 0 {
		ops = append(ops, editOp{kind: opEqual, oldIdx: x - 1, newIdx: y - 1})
		x--
		y--
	}

	for l, r := 0, len(ops)-1; l < r; l, r = l+1, r-1 {
		ops[l], ops[r] = ops[r], ops[l]
	}
	return ops, true
}

type hunkRange struct {
	start int
	end   int // exclusive index into ops
}

func buildHunks(ops []editOp, contextLines int) []hunkRange {
	var hunks []hunkRange
	inHunk := false
	start := 0
	lastChange := 0

	for i, op := range ops {
		if op.kind == opEqual {
			if inHunk && i-lastChange > 2*contextLines {
				end := min(lastChange+contextLines+1, len(ops))
				hunks = append(hunks, hunkRange{start: start, end: end})
				inHunk = false
			}
			continue
		}
		if !inHunk {
			start = max(0, i-contextLines)
			inHunk = true
		}
		lastChange = i
	}
	if inHunk {
		end := min(lastChange+contextLines+1, len(ops))
		hunks = append(hunks, hunkRange{start: start, end: end})
	}
	return hunks
}

func renderUnified(oldName, newName string, oldLines, newLines []string, oldHasNL, newHasNL bool, ops []editOp, contextLines, maxOutputBytes int) (text string, truncated bool) {
	const noNewlineMarker = "\\ No newline at end of file\n"
	hunks := buildHunks(ops, contextLines)
	if len(hunks) == 0 {
		return "", false
	}

	var sb strings.Builder
	sb.WriteString("--- ")
	sb.WriteString(oldName)
	sb.WriteByte('\n')
	sb.WriteString("+++ ")
	sb.WriteString(newName)
	sb.WriteByte('\n')

	for _, h := range hunks {
		oldStart, oldCount, newStart, newCount := hunkHeader(ops[h.start:h.end])
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for _, op := range ops[h.start:h.end] {
			missingNL := false
			switch op.kind {
			case opEqual:
				sb.WriteByte(' ')
				sb.WriteString(oldLines[op.oldIdx])
				missingNL = !oldHasNL && op.oldIdx == len(oldLines)-1
			case opDelete:
				sb.WriteByte('-')
				sb.WriteString(oldLines[op.oldIdx])
				missingNL = !oldHasNL && op.oldIdx == len(oldLines)-1
			case opInsert:
				sb.WriteByte('+')
				sb.WriteString(newLines[op.newIdx])
				missingNL = !newHasNL && op.newIdx == len(newLines)-1
			}
			sb.WriteByte('\n')
			if missingNL {
				sb.WriteString(noNewlineMarker)
			}
			if sb.Len() > maxOutputBytes {
				return truncateUTF8(sb.String(), maxOutputBytes), true
			}
		}
		if sb.Len() > maxOutputBytes {
			return truncateUTF8(sb.String(), maxOutputBytes), true
		}
	}
	out := sb.String()
	if len(out) > maxOutputBytes {
		return truncateUTF8(out, maxOutputBytes), true
	}
	return out, false
}

func hunkHeader(slice []editOp) (oldStart, oldCount, newStart, newCount int) {
	oldFirst := -1
	newFirst := -1
	for _, op := range slice {
		switch op.kind {
		case opEqual:
			if oldFirst < 0 {
				oldFirst = op.oldIdx
			}
			if newFirst < 0 {
				newFirst = op.newIdx
			}
			oldCount++
			newCount++
		case opDelete:
			if oldFirst < 0 {
				oldFirst = op.oldIdx
			}
			oldCount++
		case opInsert:
			if newFirst < 0 {
				newFirst = op.newIdx
			}
			newCount++
		}
	}
	if oldCount > 0 {
		oldStart = oldFirst + 1
	} else if newFirst >= 0 {
		oldStart = newFirst
	}
	if newCount > 0 {
		newStart = newFirst + 1
	} else if oldFirst >= 0 {
		newStart = oldFirst
	}
	return oldStart, oldCount, newStart, newCount
}

func truncatedFallback(oldName, newName, summary string, maxOutputBytes int) Result {
	body := fmt.Sprintf("--- %s\n+++ %s\n@@ %s @@\n", oldName, newName, summary)
	if len(body) > maxOutputBytes {
		body = truncateUTF8(body, maxOutputBytes)
	}
	return Result{
		UnifiedText: body,
		Changed:     true,
		Truncated:   true,
		Summary:     summary,
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const marker = "\n... [diff truncated]\n"
	if maxBytes <= len(marker) {
		limit := maxBytes
		for limit > 0 && !utf8.RuneStart(s[limit]) {
			limit--
		}
		return s[:limit]
	}
	limit := maxBytes - len(marker)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + marker
}
