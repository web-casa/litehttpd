// Package olsconf provides a lossless, comment-and-unknown-preserving OLS block
// parser plus a 6-step zero-crash atomic apply transaction with auto-rollback.
package olsconf

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	MaxConfigBytes = 8 * 1024 * 1024
	olsLockName    = "olsconf.lock"
)

var (
	ErrUnbalancedBraces = errors.New("malformed OLS config: unbalanced braces")
	ErrRoundTripFailed  = errors.New("refusing write-back: lossless round-trip verification failed")
	ErrETagConflict     = errors.New("config file was modified externally (ETag mismatch)")
	ErrAuditBlocked     = errors.New("config blocked by litehttpd-audit")
	ErrRecoveryBlocked  = errors.New("OLS config writes blocked: pending multi-file transaction recovery failed")
)

// NodeKind identifies a lossless CST node.
type NodeKind int

const (
	NodeRaw       NodeKind = iota // comment, blank line, or whitespace-only line
	NodeDirective                 // single directive line: key value
	NodeBlock                     // header { ... }
)

// Node preserves exact raw text, leading indentation, and trailing newline semantics.
type Node struct {
	Kind       NodeKind
	Raw        string // exact original line(s) for NodeRaw / NodeDirective / untouched SingleLine NodeBlock
	Indent     string
	Key        string
	Value      string
	OpenLine   string // exact opening line up to and including '{' and trailing newline
	CloseLine  string // exact closing line including '}' and trailing newline
	Children   []*Node
	Newline    string // "\n" or "\r\n" or ""
	SingleLine bool
	Dirty      bool
}

// Document is the root AST/CST of an OLS config file.
type Document struct {
	Nodes []*Node
}

// Parse builds a lossless CST preserving comments, blank lines, indentation,
// heredocs, unknown directives, and nested blocks. Refuses malformed/unbalanced braces.
func Parse(src string) (*Document, error) {
	lines := splitLinesPreserveEOL(src)
	doc := &Document{}
	stack := []*[]*Node{&doc.Nodes}

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		body, eol := splitEOL(line)
		trimmed := strings.TrimSpace(body)
		indent := body[:len(body)-len(strings.TrimLeft(body, " \t"))]
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			*stack[len(stack)-1] = append(*stack[len(stack)-1], &Node{
				Kind:    NodeRaw,
				Raw:     line,
				Indent:  indent,
				Newline: eol,
			})
			continue
		}

		// Handle OLS heredoc directives, e.g., `rules <<<END_rules ... END_rules`
		if key, val := splitKV(trimmed); key != "" {
			if marker, ok := extractHeredocMarker(val); ok {
				node, consumed, err := consumeHeredoc(lines, i, indent, key, val, marker)
				if err != nil {
					return nil, err
				}
				*stack[len(stack)-1] = append(*stack[len(stack)-1], node)
				i = consumed
				continue
			}
		}

		scan := scanUnquotedBraces(body)
		openCount, closeCount := len(scan.opens), len(scan.closes)
		// Single-line block, e.g., `module foo { ls_enabled 1 }`
		if openCount == 1 && closeCount == 1 && scan.opens[0] < scan.closes[0] {
			blk, err := parseSingleLineBlock(line, indent, body, trimmed, eol)
			if err != nil {
				return nil, err
			}
			*stack[len(stack)-1] = append(*stack[len(stack)-1], blk)
			continue
		}

		if openCount > 1 || closeCount > 1 || (openCount > 0 && closeCount > 0) {
			return nil, fmt.Errorf("%w: ambiguous braces on line %q", ErrUnbalancedBraces, trimmed)
		}

		if openCount == 1 {
			blk, err := parseOpenBlock(line, indent, body, trimmed, eol)
			if err != nil {
				return nil, err
			}
			*stack[len(stack)-1] = append(*stack[len(stack)-1], blk)
			stack = append(stack, &blk.Children)
			continue
		}

		if closeCount == 1 {
			if stripInlineComment(trimmed) != "}" {
				return nil, fmt.Errorf("%w: closing brace line has unexpected content: %q", ErrUnbalancedBraces, trimmed)
			}
			if len(stack) <= 1 {
				return nil, fmt.Errorf("%w: stray closing brace", ErrUnbalancedBraces)
			}
			stack = stack[:len(stack)-1]
			parent := *stack[len(stack)-1]
			blk := parent[len(parent)-1]
			blk.CloseLine = line
			continue
		}

		key, val := splitKV(trimmed)
		*stack[len(stack)-1] = append(*stack[len(stack)-1], &Node{
			Kind:    NodeDirective,
			Raw:     line,
			Indent:  indent,
			Key:     key,
			Value:   val,
			Newline: eol,
		})
	}

	if len(stack) != 1 {
		return nil, fmt.Errorf("%w: %d unclosed block(s)", ErrUnbalancedBraces, len(stack)-1)
	}
	return doc, nil
}

func splitEOL(line string) (body, eol string) {
	if strings.HasSuffix(line, "\r\n") {
		return strings.TrimSuffix(line, "\r\n"), "\r\n"
	}
	if strings.HasSuffix(line, "\n") {
		return strings.TrimSuffix(line, "\n"), "\n"
	}
	return line, ""
}

func parseSingleLineBlock(line, indent, body, trimmed, eol string) (*Node, error) {
	noComment := stripInlineComment(body)
	if !strings.HasSuffix(noComment, "}") {
		return nil, fmt.Errorf("%w: unexpected trailing tokens on single-line block: %q", ErrUnbalancedBraces, trimmed)
	}
	scan := scanUnquotedBraces(noComment)
	if len(scan.opens) != 1 || len(scan.closes) != 1 || scan.opens[0] >= scan.closes[0] {
		return nil, fmt.Errorf("%w: ambiguous braces on single-line block: %q", ErrUnbalancedBraces, trimmed)
	}
	openIdx := scan.opens[0]
	closeIdx := scan.closes[0]
	header := strings.TrimSpace(noComment[:openIdx])
	inner := strings.TrimSpace(noComment[openIdx+1 : closeIdx])
	key, val := splitKV(header)
	if key == "" {
		return nil, fmt.Errorf("%w: empty block header: %q", ErrUnbalancedBraces, trimmed)
	}
	blockNL := eol
	if blockNL == "" {
		blockNL = "\n"
	}
	blk := &Node{
		Kind:       NodeBlock,
		Raw:        line,
		Indent:     indent,
		Key:        key,
		Value:      val,
		OpenLine:   indent + header + " {" + blockNL,
		CloseLine:  indent + "}" + blockNL,
		Newline:    eol,
		SingleLine: true,
	}
	if inner != "" {
		ik, iv := splitKV(inner)
		blk.Children = append(blk.Children, &Node{
			Kind:    NodeDirective,
			Raw:     indent + "  " + inner + blockNL,
			Indent:  indent + "  ",
			Key:     ik,
			Value:   iv,
			Newline: blockNL,
		})
	}
	return blk, nil
}

func parseOpenBlock(line, indent, body, trimmed, eol string) (*Node, error) {
	noComment := stripInlineComment(body)
	if !strings.HasSuffix(noComment, "{") {
		return nil, fmt.Errorf("%w: opening brace must end header line: %q", ErrUnbalancedBraces, trimmed)
	}
	scan := scanUnquotedBraces(noComment)
	if len(scan.opens) != 1 {
		return nil, fmt.Errorf("%w: ambiguous opening braces on line: %q", ErrUnbalancedBraces, trimmed)
	}
	header := strings.TrimSpace(noComment[:scan.opens[0]])
	key, val := splitKV(header)
	if key == "" {
		return nil, fmt.Errorf("%w: empty block header: %q", ErrUnbalancedBraces, trimmed)
	}
	return &Node{
		Kind:     NodeBlock,
		Indent:   indent,
		Key:      key,
		Value:    val,
		OpenLine: line,
		Newline:  eol,
	}, nil
}

func extractHeredocMarker(val string) (string, bool) {
	if !strings.HasPrefix(val, "<<<") {
		return "", false
	}
	marker := val[3:]
	if marker == "" {
		return "", false
	}
	for i := 0; i < len(marker); i++ {
		c := marker[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return "", false
	}
	return marker, true
}

func consumeHeredoc(lines []string, startIdx int, indent, key, openVal, marker string) (*Node, int, error) {
	var rawBuf strings.Builder
	var valBuf strings.Builder
	rawBuf.WriteString(lines[startIdx])
	valBuf.WriteString(openVal)
	_, openEOL := splitEOL(lines[startIdx])
	if openEOL == "" {
		return nil, 0, fmt.Errorf("%w: unterminated heredoc %s", ErrUnbalancedBraces, marker)
	}
	valBuf.WriteString(openEOL)

	for j := startIdx + 1; j < len(lines); j++ {
		rawBuf.WriteString(lines[j])
		body, eol := splitEOL(lines[j])
		valBuf.WriteString(body)
		if strings.TrimSpace(body) == marker {
			return &Node{
				Kind:    NodeDirective,
				Raw:     rawBuf.String(),
				Indent:  indent,
				Key:     key,
				Value:   valBuf.String(),
				Newline: eol,
			}, j, nil
		}
		valBuf.WriteString(eol)
	}
	return nil, 0, fmt.Errorf("%w: unterminated heredoc %s", ErrUnbalancedBraces, marker)
}

func parseHeredoc(val string) (marker, body string, ok bool) {
	firstNL := strings.IndexByte(val, '\n')
	if firstNL < 0 {
		return "", "", false
	}
	openLine := strings.TrimSuffix(val[:firstNL], "\r")
	marker, ok = extractHeredocMarker(strings.TrimSpace(openLine))
	if !ok {
		return "", "", false
	}
	rest := val[firstNL+1:]
	lastNL := strings.LastIndexByte(rest, '\n')
	if lastNL < 0 {
		if strings.TrimSpace(strings.TrimSuffix(rest, "\r")) == marker {
			return marker, "", true
		}
		return "", "", false
	}
	closing := strings.TrimSpace(strings.TrimSuffix(rest[lastNL+1:], "\r"))
	if closing != marker {
		return "", "", false
	}
	return marker, stripTrailingCRPerLine(rest[:lastNL]), true
}

func stripTrailingCRPerLine(s string) string {
	if !strings.ContainsRune(s, '\r') {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return strings.Join(lines, "\n")
}

// SafeHeredocMarker returns a heredoc terminator derived from base that does
// not collide with any trimmed line inside body.
func SafeHeredocMarker(base, body string) string {
	return safeHeredocMarker(base, body)
}

func safeHeredocMarker(base, body string) string {
	marker := base
	for suffix := 2; heredocContainsMarker(body, marker); suffix++ {
		marker = fmt.Sprintf("%s_%d", base, suffix)
	}
	return marker
}

func heredocContainsMarker(body, marker string) bool {
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(strings.TrimSuffix(line, "\r")) == marker {
			return true
		}
	}
	return false
}

func formatHeredocDirective(indent, key, baseMarker, body, nl string) (value, raw string, err error) {
	if strings.ContainsAny(body, "\x00\r") {
		return "", "", errors.New("heredoc body contains forbidden control character")
	}
	if nl == "" {
		nl = "\n"
	}
	marker := safeHeredocMarker(baseMarker, body)
	var valBuf strings.Builder
	valBuf.WriteString("<<<")
	valBuf.WriteString(marker)
	valBuf.WriteString(nl)
	if body != "" {
		valBuf.WriteString(body)
		valBuf.WriteString(nl)
	}
	valBuf.WriteString(indent)
	valBuf.WriteString(marker)

	raw = indent + key + " " + valBuf.String() + nl
	return valBuf.String(), raw, nil
}

// Render serializes the CST back to exact text.
func Render(doc *Document) string {
	var b strings.Builder
	renderNodes(&b, doc.Nodes)
	return b.String()
}

func renderNodes(b *strings.Builder, nodes []*Node) {
	for _, n := range nodes {
		switch n.Kind {
		case NodeRaw, NodeDirective:
			b.WriteString(n.Raw)
		case NodeBlock:
			if n.SingleLine && !n.Dirty {
				b.WriteString(n.Raw)
				continue
			}
			b.WriteString(n.OpenLine)
			renderNodes(b, n.Children)
			b.WriteString(n.CloseLine)
		}
	}
}

// VerifyRoundTrip parses src and confirms Render(Parse(src)) == src byte-for-byte.
func VerifyRoundTrip(src string) (*Document, error) {
	doc, err := Parse(src)
	if err != nil {
		return nil, err
	}
	if Render(doc) != src {
		return nil, ErrRoundTripFailed
	}
	return doc, nil
}

func splitLinesPreserveEOL(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

type braceScan struct {
	opens  []int
	closes []int
}

func scanUnquotedBraces(line string) braceScan {
	var scan braceScan
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '#':
			return scan
		case '"', '\'':
			quote = ch
		case '{':
			scan.opens = append(scan.opens, i)
		case '}':
			scan.closes = append(scan.closes, i)
		}
	}
	return scan
}

func stripInlineComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '#' {
			return strings.TrimSpace(line[:i])
		}
		if ch == '"' || ch == '\'' {
			quote = ch
		}
	}
	return strings.TrimSpace(line)
}

func splitKV(s string) (key, val string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimSpace(s[idx:])
}

// FindBlock returns the first top-level block matching key (case-insensitive) and optional val.
func (d *Document) FindBlock(key, val string) *Node {
	for _, n := range d.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, key) {
			if val == "" || strings.EqualFold(n.Value, val) {
				return n
			}
		}
	}
	return nil
}

// FindChildBlock returns the first direct child block matching key (and optional val).
func FindChildBlock(parent *Node, key, val string) *Node {
	for _, n := range parent.Children {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, key) {
			if val == "" || strings.EqualFold(n.Value, val) {
				return n
			}
		}
	}
	return nil
}

// GetDirective retrieves a direct directive value in nodes (case-insensitive key).
func GetDirective(nodes []*Node, key string) (string, bool) {
	for _, n := range nodes {
		if n.Kind == NodeDirective && strings.EqualFold(n.Key, key) {
			return n.Value, true
		}
	}
	return "", false
}

// ValidateDirectiveValue rejects control/delimiter characters and heredoc openers
// that could inject extra directives, comments, or blocks into OLS config files.
func ValidateDirectiveValue(val string) error {
	if strings.ContainsAny(val, "\n\r\x00{}#") || strings.Contains(val, "<<<") {
		return fmt.Errorf("invalid directive value %q: forbidden control or delimiter character", val)
	}
	return nil
}

// SetDirective updates an existing directive in place or appends a new formatted line.
func SetDirective(nodes *[]*Node, indent, key, value string) error {
	if err := ValidateDirectiveValue(key); err != nil {
		return err
	}
	if err := ValidateDirectiveValue(value); err != nil {
		return err
	}
	for _, n := range *nodes {
		if n.Kind != NodeDirective || !strings.EqualFold(n.Key, key) {
			continue
		}
		nl := n.Newline
		if nl == "" {
			nl = "\n"
		}
		pad := computePadding(n.Key, n.Indent, n.Raw)
		n.Value = value
		n.Raw = n.Indent + n.Key + pad + value + nl
		return nil
	}
	ensureLastNodeNewline(*nodes)
	line := indent + key + " " + value + "\n"
	*nodes = append(*nodes, &Node{
		Kind:    NodeDirective,
		Raw:     line,
		Indent:  indent,
		Key:     key,
		Value:   value,
		Newline: "\n",
	})
	return nil
}

func ensureLastNodeNewline(nodes []*Node) {
	if len(nodes) == 0 {
		return
	}
	const fallbackNL = "\n"
	last := nodes[len(nodes)-1]
	switch last.Kind {
	case NodeRaw, NodeDirective:
		if last.Raw != "" && !strings.HasSuffix(last.Raw, "\n") {
			nl := last.Newline
			if nl == "" {
				nl = fallbackNL
			}
			last.Raw += nl
			last.Newline = nl
		}
	case NodeBlock:
		if last.SingleLine && !last.Dirty {
			if last.Raw != "" && !strings.HasSuffix(last.Raw, "\n") {
				nl := last.Newline
				if nl == "" {
					nl = fallbackNL
				}
				last.Raw += nl
				last.Newline = nl
			}
			return
		}
		if last.CloseLine != "" && !strings.HasSuffix(last.CloseLine, "\n") {
			nl := last.Newline
			if nl == "" {
				nl = fallbackNL
			}
			last.CloseLine += nl
			last.Newline = nl
		}
	}
}

func (d *Document) clone() *Document {
	if d == nil {
		return nil
	}
	return &Document{Nodes: cloneNodes(d.Nodes)}
}

func cloneNodes(nodes []*Node) []*Node {
	if nodes == nil {
		return nil
	}
	out := make([]*Node, len(nodes))
	for i, n := range nodes {
		if n == nil {
			continue
		}
		cp := *n
		cp.Children = cloneNodes(n.Children)
		out[i] = &cp
	}
	return out
}

func setBlockDirective(blk *Node, key, value string) error {
	if err := SetDirective(&blk.Children, "  ", key, value); err != nil {
		return err
	}
	blk.Dirty = true
	return nil
}

func computePadding(key, indent, raw string) string {
	after := strings.TrimPrefix(raw, indent+key)
	ws := after[:len(after)-len(strings.TrimLeft(after, " \t"))]
	if ws == "" {
		return " "
	}
	return ws
}

func isSafeOLSName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-' || r == ':' {
			continue
		}
		return false
	}
	return true
}

func ensureTopBlock(d *Document, key, val string) *Node {
	if blk := d.FindBlock(key, val); blk != nil {
		return blk
	}
	open := "\n" + key + " {\n"
	if val != "" {
		open = "\n" + key + " " + val + " {\n"
	}
	blk := &Node{
		Kind:      NodeBlock,
		Key:       key,
		Value:     val,
		OpenLine:  open,
		CloseLine: "}\n",
		Newline:   "\n",
	}
	ensureLastNodeNewline(d.Nodes)
	d.Nodes = append(d.Nodes, blk)
	return blk
}

func setBlockDirectives(blk *Node, pairs [][2]string) error {
	for _, kv := range pairs {
		if kv[1] == "" {
			continue
		}
		if err := setBlockDirective(blk, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func updateBlockHeaderValue(blk *Node, newVal string) error {
	if err := ValidateDirectiveValue(newVal); err != nil {
		return err
	}
	nl := blk.Newline
	if nl == "" {
		nl = "\n"
	}
	blk.Value = newVal
	blk.OpenLine = blk.Indent + blk.Key + " " + newVal + " {" + nl
	blk.Dirty = true
	return nil
}

func removeBlock(nodes *[]*Node, key, val string) bool {
	if strings.TrimSpace(val) == "" {
		return false
	}
	kept := make([]*Node, 0, len(*nodes))
	removed := false
	for _, n := range *nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, key) && strings.EqualFold(n.Value, val) {
			removed = true
			continue
		}
		kept = append(kept, n)
	}
	*nodes = kept
	return removed
}

// ReadConfigWithETag reads an OLS config file safely and returns its bytes, SHA-256 ETag, and FileInfo.
func ReadConfigWithETag(path string) (data []byte, etag string, info os.FileInfo, err error) {
	data, info, err = store.ReadRegularBounded(path, MaxConfigBytes)
	if err != nil {
		return nil, "", nil, err
	}
	return data, store.SHA256Hex(data), info, nil
}

// ApplyRequest describes an atomic OLS config write-back transaction.
type ApplyRequest struct {
	TargetPath        string
	Candidate         string
	ExpectedETag      string
	StrictAudit       bool
	Note              string
	WPRoot            string
	ExtraAllowedRoots []string `json:"-"`
}

// ApplyResult summarizes the outcome of Transaction.Apply.
type ApplyResult struct {
	PrevETag    string               `json:"prev_etag,omitempty"`
	NewETag     string               `json:"etag"`
	SnapshotID  string               `json:"snapshot_id"`
	Audit       *cli.AuditReport     `json:"audit,omitempty"`
	AuditErr    string               `json:"audit_note,omitempty"`
	ConfigTest  cli.ConfigTestResult `json:"config_test"`
	ReloadOut   string               `json:"reload_output,omitempty"`
	RolledBack  bool                 `json:"rolled_back"`
	RollbackErr string               `json:"rollback_error,omitempty"`
	PolicyEpoch uint64               `json:"policy_epoch,omitempty"`
	EpochBumped bool                 `json:"epoch_bumped"`
}

// Transaction executes the 6-step zero-crash atomic apply + step 7 epoch bump.
type Transaction struct {
	Store              *store.Store
	CLI                *cli.Runner
	OLSRoot            string
	AllowedRoots       []string
	ExtraRootsProvider func() []string
	ErrorLog           string
	MetricsSHM         string
	ProbeFn            func(ctx context.Context) error
	SkipTest           bool
	SkipReload         bool

	txRecoveryBlocked atomic.Bool
	allowedRootsMu    sync.RWMutex
}

// IsRecoveryBlocked reports whether config writes are fail-closed because a
// previous multi-file transaction recovery did not complete cleanly.
func (t *Transaction) IsRecoveryBlocked() bool {
	if t == nil {
		return false
	}
	return t.txRecoveryBlocked.Load()
}

// EnsureAllowedRoot registers an absolute trusted root directory on t if not
// already present.
func (t *Transaction) EnsureAllowedRoot(path string) error {
	if t == nil {
		return errors.New("transaction is nil")
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !filepath.IsAbs(trimmed) {
		return fmt.Errorf("allowed root must be an absolute path: %q", path)
	}
	clean := filepath.Clean(trimmed)
	t.allowedRootsMu.Lock()
	defer t.allowedRootsMu.Unlock()
	for _, existing := range t.AllowedRoots {
		if filepath.Clean(existing) == clean {
			return nil
		}
	}
	t.AllowedRoots = append(t.AllowedRoots, clean)
	return nil
}

// GetAllowedRoots returns a concurrency-safe copy of the transaction's configured AllowedRoots.
func (t *Transaction) GetAllowedRoots() []string {
	if t == nil {
		return nil
	}
	t.allowedRootsMu.RLock()
	defer t.allowedRootsMu.RUnlock()
	if len(t.AllowedRoots) == 0 {
		return nil
	}
	return append([]string(nil), t.AllowedRoots...)
}

// SnapshotAllowedRoots returns the allowed roots for snapshot recovery, diff,
// and rollback operations by combining AllowedRoots with validated roots from
// ExtraRootsProvider without widening AllowedRoots for normal writes.
func (t *Transaction) SnapshotAllowedRoots() []string {
	if t == nil {
		return nil
	}
	extra := t.extraRootsFromProvider()
	roots, err := t.allowedRootsWithExtra(extra)
	if err != nil {
		return t.GetAllowedRoots()
	}
	return roots
}

func (t *Transaction) extraRootsFromProvider() []string {
	if t == nil {
		return nil
	}
	t.allowedRootsMu.RLock()
	provider := t.ExtraRootsProvider
	t.allowedRootsMu.RUnlock()
	if provider == nil {
		return nil
	}
	raw := provider()
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		clean, err := validateExtraAllowedRoot(r)
		if err != nil || clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}

var forbiddenExactExtraRoots = map[string]bool{
	"/":     true,
	"/etc":  true,
	"/usr":  true,
	"/bin":  true,
	"/sbin": true,
	"/root": true,
	"/proc": true,
	"/sys":  true,
	"/dev":  true,
}

var forbiddenExtraRootPrefixes = []string{
	"/etc/",
	"/bin/",
	"/sbin/",
	"/root/",
	"/proc/",
	"/sys/",
	"/dev/",
}

func validateExtraAllowedRoot(r string) (string, error) {
	trimmed := strings.TrimSpace(r)
	if trimmed == "" {
		return "", nil
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("extra allowed root must be absolute: %q", r)
	}
	clean := filepath.Clean(trimmed)
	if forbiddenExactExtraRoots[clean] {
		return "", fmt.Errorf("extra allowed root %q is a forbidden system directory", clean)
	}
	for _, pfx := range forbiddenExtraRootPrefixes {
		if strings.HasPrefix(clean, pfx) {
			return "", fmt.Errorf("extra allowed root %q is inside a forbidden system directory", clean)
		}
	}
	return clean, nil
}

func (t *Transaction) allowedRootsWithExtra(extra []string) ([]string, error) {
	if t == nil {
		return nil, errors.New("transaction is nil")
	}
	t.allowedRootsMu.RLock()
	configured := append([]string(nil), t.AllowedRoots...)
	olsRoot := t.OLSRoot
	t.allowedRootsMu.RUnlock()

	var base []string
	if len(configured) > 0 {
		out := make([]string, 0, len(configured)+len(extra))
		for _, r := range configured {
			trimmed := strings.TrimSpace(r)
			if trimmed == "" {
				continue
			}
			if !filepath.IsAbs(trimmed) {
				return nil, fmt.Errorf("allowed root must be absolute: %q", r)
			}
			out = append(out, filepath.Clean(trimmed))
		}
		if len(out) == 0 {
			return nil, errors.New("allowed roots contains no valid paths")
		}
		base = out
	} else if strings.TrimSpace(olsRoot) != "" {
		if !filepath.IsAbs(olsRoot) {
			return nil, fmt.Errorf("OLSRoot must be absolute: %q", olsRoot)
		}
		base = []string{filepath.Join(filepath.Clean(olsRoot), "conf")}
	}
	if len(extra) == 0 {
		return base, nil
	}
	if len(base) == 0 {
		return nil, errors.New("cannot apply extra allowed roots without base transaction roots")
	}
	for _, r := range extra {
		clean, verr := validateExtraAllowedRoot(r)
		if verr != nil {
			return nil, verr
		}
		if clean == "" {
			continue
		}
		base = append(base, clean)
	}
	return base, nil
}

func resolveConfinedTarget(targetPath string, roots []string) (rootDir, relPath string, err error) {
	if !filepath.IsAbs(targetPath) {
		return "", "", fmt.Errorf("target path must be absolute: %q", targetPath)
	}
	clean := filepath.Clean(targetPath)
	if len(roots) == 0 {
		return filepath.Dir(clean), filepath.Base(clean), nil
	}
	bestRoot := ""
	bestRel := ""
	for _, root := range roots {
		rel, rerr := filepath.Rel(root, clean)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			continue
		}
		if len(root) > len(bestRoot) {
			bestRoot = root
			bestRel = rel
		}
	}
	if bestRoot == "" {
		return "", "", fmt.Errorf("path %q is outside allowed transaction roots", clean)
	}
	return bestRoot, bestRel, nil
}

func readRegularBoundedRoot(rootDir, relPath string, maxBytes int64) (data []byte, info os.FileInfo, err error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close
	return readRegularBoundedOpenRoot(root, relPath, maxBytes)
}

func readRegularBoundedOpenRoot(root *os.Root, relPath string, maxBytes int64) (data []byte, info os.FileInfo, err error) {
	f, err := root.OpenFile(relPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close
	info, err = f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", relPath)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, nil, fmt.Errorf("%s has unexpected link count %d", relPath, st.Nlink)
	}
	if info.Size() > maxBytes {
		return nil, nil, fmt.Errorf("%s exceeds max size %d", relPath, maxBytes)
	}
	data, err = io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, nil, fmt.Errorf("%s exceeds max size %d", relPath, maxBytes)
	}
	return data, info, nil
}

// Apply runs:
// 1. flock + ETag drift check
// 2. lossless parse/round-trip + litehttpd-audit
// 3. full snapshot (content + uid/gid/mode)
// 4. fsync(file) + owner/mode restore + atomic rename + fsync(dir)
// 5. openlitespeed -t (tolerating [WARN]-only exit 1) -> auto-rollback on failure
// 6. lswsctrl reload + loopback/error-log health probe -> auto-rollback + reload on failure
// 7. shm.BumpPolicyEpoch on success
func (t *Transaction) Apply(ctx context.Context, req ApplyRequest) (ApplyResult, error) {
	var res ApplyResult
	roots, err := t.allowedRootsWithExtra(req.ExtraAllowedRoots)
	if err != nil {
		return res, err
	}
	rootDir, relPath, err := resolveConfinedTarget(req.TargetPath, roots)
	if err != nil {
		return res, err
	}

	err = t.Store.LockFile(olsLockName, func() error {
		if t.IsRecoveryBlocked() {
			return ErrRecoveryBlocked
		}
		// Step 1: read current file & check ETag drift.
		origBytes, origInfo, rerr := readRegularBoundedRoot(rootDir, relPath, MaxConfigBytes)
		origETag := ""
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("read target config: %w", rerr)
			}
			origBytes = nil
		} else {
			origETag = store.SHA256Hex(origBytes)
		}
		if req.ExpectedETag != "" && origETag != req.ExpectedETag {
			return fmt.Errorf("%w: expected %s, got %s", ErrETagConflict, req.ExpectedETag, origETag)
		}
		res.PrevETag = origETag

		// Step 2: parse & round-trip verify + litehttpd-audit on temp copy.
		if _, verr := VerifyRoundTrip(req.Candidate); verr != nil {
			return verr
		}
		if t.CLI != nil {
			tmpDir, terr := os.MkdirTemp(t.Store.Dir(), "audit-cand-*")
			if terr != nil {
				res.AuditErr = terr.Error()
				if req.StrictAudit {
					return fmt.Errorf("%w: failed to create temp audit dir: %w", ErrAuditBlocked, terr)
				}
			} else {
				candFile := filepath.Join(tmpDir, filepath.Base(req.TargetPath))
				//archcheck:allow-temp-write temp audit candidate staging in Store.Dir()
				werr := os.WriteFile(candFile, []byte(req.Candidate), 0o600)
				if werr != nil {
					_ = os.RemoveAll(tmpDir) //nolint:errcheck // best-effort temp audit dir cleanup
					res.AuditErr = werr.Error()
					if req.StrictAudit {
						return fmt.Errorf("%w: failed to write temp audit file: %w", ErrAuditBlocked, werr)
					}
				} else {
					rep, aerr := t.CLI.AuditOLSConfig(ctx, candFile, req.WPRoot)
					_ = os.RemoveAll(tmpDir) //nolint:errcheck // best-effort temp audit dir cleanup
					if aerr != nil {
						res.AuditErr = aerr.Error()
						if req.StrictAudit {
							return fmt.Errorf("%w: audit execution failed: %w", ErrAuditBlocked, aerr)
						}
					} else {
						res.Audit = &rep
						if req.StrictAudit && (rep.ErrorCount() > 0 || rep.Summary.StrictFailed) {
							return fmt.Errorf("%w: %d error(s) found", ErrAuditBlocked, rep.ErrorCount())
						}
					}
				}
			}
		}

		// Step 3: save full snapshot including uid/gid/mode.
		if origBytes != nil {
			meta, serr := t.Store.SaveSnapshot(req.TargetPath, origBytes, origInfo, req.Note)
			if serr != nil {
				return fmt.Errorf("save snapshot: %w", serr)
			}
			res.SnapshotID = meta.ID
		}

		uid, gid := -1, -1
		perm := os.FileMode(0o644)
		if origInfo != nil {
			perm = origInfo.Mode().Perm()
			if st, ok := origInfo.Sys().(*syscall.Stat_t); ok {
				uid = int(st.Uid)
				gid = int(st.Gid)
			}
		}

		// Capture error log offset before reload to detect fresh [ERROR] entries.
		errLogOffset := fileSize(t.ErrorLog)

		restore := func(needReload bool) {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()

			var rbErrs []string
			if origBytes == nil {
				if rerr := removeInRoot(rootDir, relPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					rbErrs = append(rbErrs, "remove new target: "+rerr.Error())
				}
			} else {
				if _, werr := atomicWriteInRoot(rootDir, relPath, origBytes, perm, uid, gid, true); werr != nil {
					rbErrs = append(rbErrs, "restore config: "+werr.Error())
				}
			}
			if needReload && t.CLI != nil {
				if _, rerr := t.CLI.ReloadOLS(rbCtx); rerr != nil {
					rbErrs = append(rbErrs, "reload after rollback: "+rerr.Error())
				}
			}
			if len(rbErrs) > 0 {
				res.RolledBack = false
				res.RollbackErr = strings.Join(rbErrs, "; ")
				return
			}
			res.RolledBack = true
			if res.SnapshotID != "" {
				_ = t.Store.DeleteSnapshot(res.SnapshotID) //nolint:errcheck // best-effort cleanup of rolled-back snapshot
				res.SnapshotID = ""
			}
		}

		// Step 4: atomic write with fsync(file) + owner/mode + rename + fsync(dir).
		if renamed, werr := atomicWriteInRoot(rootDir, relPath, []byte(req.Candidate), perm, uid, gid, false); werr != nil {
			if renamed {
				restore(false)
			} else if res.SnapshotID != "" {
				_ = t.Store.DeleteSnapshot(res.SnapshotID) //nolint:errcheck // best-effort cleanup of unused pre-rename snapshot
				res.SnapshotID = ""
			}
			return fmt.Errorf("install candidate config: %w", werr)
		}

		// Step 5: openlitespeed -t (tolerating [WARN]-only exit 1).
		if !t.SkipTest && t.CLI != nil {
			testRes, terr := t.CLI.TestOLSConfig(ctx)
			res.ConfigTest = testRes
			if terr != nil || !testRes.OK {
				restore(false)
				suffix := "rolled back"
				if !res.RolledBack {
					suffix = "rollback FAILED: " + res.RollbackErr
				}
				if terr != nil {
					return fmt.Errorf("openlitespeed -t failed (%s): %w", suffix, terr)
				}
				return fmt.Errorf("openlitespeed -t rejected config (%s): %s", suffix, strings.Join(testRes.Errors, "; "))
			}
		} else {
			res.ConfigTest.OK = true
		}

		// Step 6: lswsctrl reload + loopback/error-log health probe.
		if !t.SkipReload && t.CLI != nil {
			out, relErr := t.CLI.ReloadOLS(ctx)
			res.ReloadOut = out
			if relErr != nil {
				restore(true)
				suffix := "rolled back"
				if !res.RolledBack {
					suffix = "rollback FAILED: " + res.RollbackErr
				}
				return fmt.Errorf("lswsctrl reload failed (%s): %w", suffix, relErr)
			}
			if perr := t.probeHealth(ctx, errLogOffset, req.Candidate); perr != nil {
				restore(true)
				suffix := "rolled back"
				if !res.RolledBack {
					suffix = "rollback FAILED: " + res.RollbackErr
				}
				return fmt.Errorf("post-reload health probe failed (%s): %w", suffix, perr)
			}
		}

		res.NewETag = store.SHA256Hex([]byte(req.Candidate))

		// Step 7: bump policy_epoch in CL9 SHM (best-effort if OLS not running / pre-CL9).
		if t.MetricsSHM != "" {
			if epoch, eerr := shm.BumpPolicyEpoch(t.MetricsSHM); eerr == nil {
				res.PolicyEpoch = epoch
				res.EpochBumped = true
			}
		}
		return nil
	})

	return res, err
}

// Rollback restores a saved snapshot via the exact same atomic + test + reload sequence.
// When expectedETag is non-empty, rollback fails with ErrETagConflict if the live file drifted.
func (t *Transaction) Rollback(ctx context.Context, snapshotID, expectedETag string) (ApplyResult, error) {
	snap, err := t.Store.LoadSnapshot(snapshotID)
	if err != nil {
		return ApplyResult{}, err
	}
	return t.Apply(ctx, ApplyRequest{
		TargetPath:   snap.Meta.TargetPath,
		Candidate:    string(snap.Content),
		ExpectedETag: expectedETag,
		Note:         "rollback to " + snapshotID,
	})
}

func removeConfined(targetPath string) error {
	return removeInRoot(filepath.Dir(targetPath), filepath.Base(targetPath))
}

func removeInRoot(rootDir, relPath string) error {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close
	return root.Remove(relPath)
}

func atomicWriteInRoot(rootDir, relPath string, data []byte, perm os.FileMode, uid, gid int, bestEffortChown bool) (renamed bool, err error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return false, fmt.Errorf("open root %s: %w", rootDir, err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close

	tmpRel, err := stageTempInRoot(root, relPath, data, perm, uid, gid, bestEffortChown)
	if err != nil {
		return false, err
	}
	if rerr := root.Rename(tmpRel, relPath); rerr != nil {
		_ = root.Remove(tmpRel) //nolint:errcheck // best-effort temp cleanup
		return false, fmt.Errorf("rename %s -> %s: %w", tmpRel, relPath, rerr)
	}
	if serr := syncDirInRoot(root, filepath.Dir(relPath)); serr != nil {
		return true, serr
	}
	return true, nil
}

func stageTempInRoot(root *os.Root, relPath string, data []byte, perm os.FileMode, uid, gid int, bestEffortChown bool) (string, error) {
	// Layer explicit regular-file and Nlink==1 checks on top of os.OpenRoot.
	if info, lerr := root.Lstat(relPath); lerr == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("target %s is not a regular file", relPath)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
			return "", fmt.Errorf("target %s has unexpected link count %d", relPath, st.Nlink)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", lerr
	}

	dirRel := filepath.Dir(relPath)
	base := filepath.Base(relPath)
	var randBytes [8]byte
	if _, rerr := rand.Read(randBytes[:]); rerr != nil {
		return "", fmt.Errorf("generate temp suffix: %w", rerr)
	}
	tmpName := fmt.Sprintf(".%s.tmp-%s", base, hex.EncodeToString(randBytes[:]))
	tmpRel := tmpName
	if dirRel != "." {
		tmpRel = filepath.Join(dirRel, tmpName)
	}
	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return "", fmt.Errorf("create temp %s: %w", tmpRel, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel) //nolint:errcheck // best-effort temp cleanup
		}
	}()

	if _, werr := f.Write(data); werr != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return "", fmt.Errorf("write temp %s: %w", tmpRel, werr)
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		if cerr := f.Chown(uid, gid); cerr != nil && !bestEffortChown {
			_ = f.Close() //nolint:errcheck // best-effort close on error path
			return "", fmt.Errorf("chown temp %s: %w", tmpRel, cerr)
		}
	}
	if cerr := f.Chmod(perm); cerr != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return "", fmt.Errorf("chmod temp %s: %w", tmpRel, cerr)
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return "", fmt.Errorf("sync temp %s: %w", tmpRel, serr)
	}
	if cerr := f.Close(); cerr != nil {
		return "", fmt.Errorf("close temp %s: %w", tmpRel, cerr)
	}
	cleanup = false
	return tmpRel, nil
}

func syncDirInRoot(root *os.Root, dirRel string) error {
	if dirRel == "" {
		dirRel = "."
	}
	df, err := root.Open(dirRel)
	if err != nil {
		return fmt.Errorf("open dir %s for sync: %w", dirRel, err)
	}
	defer func() { _ = df.Close() }() //nolint:errcheck // best-effort dir handle close
	if err := df.Sync(); err != nil {
		return fmt.Errorf("sync dir %s: %w", dirRel, err)
	}
	return nil
}

func (t *Transaction) probeHealth(ctx context.Context, errLogOffset int64, candidate string) error {
	if t.ProbeFn != nil {
		return t.ProbeFn(ctx)
	}
	// Brief grace wait for asynchronous lswsctrl reload.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(350 * time.Millisecond):
	}
	if line := findFreshError(t.ErrorLog, errLogOffset); line != "" {
		return fmt.Errorf("fresh OLS error log entry: %s", line)
	}
	pc := shm.NewProcCollector()
	stats := pc.Collect()
	if !stats.OLSRunning {
		return errors.New("OLS master process not alive after reload")
	}
	if candidate != "" {
		if doc, err := Parse(candidate); err == nil {
			for _, li := range doc.ListListeners() {
				addr := listenerLoopbackAddr(li.Address)
				if addr == "" {
					continue
				}
				if err := probeLocalPort(addr); err != nil {
					return fmt.Errorf("listener %s (%s) loopback probe failed: %w", li.Name, addr, err)
				}
			}
		}
	}
	return nil
}

func listenerLoopbackAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	port := ParsePort(raw)
	if port <= 0 || port > 65535 {
		return ""
	}
	host := raw
	if idx := strings.LastIndexByte(raw, ':'); idx >= 0 {
		host = strings.TrimSpace(raw[:idx])
	}
	host = strings.Trim(host, "[]")
	switch strings.ToUpper(host) {
	case "", "*", "0.0.0.0", "ANY", "127.0.0.1", "LOCALHOST":
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	case "::", "::1":
		return net.JoinHostPort("::1", strconv.Itoa(port))
	default:
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
}

func probeLocalPort(addr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = c.Close() //nolint:errcheck // best-effort probe socket close
	return nil
}

func fileSize(path string) int64 {
	if path == "" {
		return 0
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func findFreshError(path string, offset int64) string {
	if path == "" {
		return ""
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close
	info, err := f.Stat()
	if err != nil || info.Size() <= offset {
		return ""
	}
	if offset > 0 {
		if _, serr := f.Seek(offset, io.SeekStart); serr != nil {
			return ""
		}
	}
	buf, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(buf), "\n") {
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "[ERROR]") || strings.Contains(upper, "[FATAL]") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// ParsePort extracts numeric port string from an OLS address like "*:7080" or "0.0.0.0:7080".
func ParsePort(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(addr, "*"))
	if err != nil {
		if idx := strings.LastIndexByte(addr, ':'); idx >= 0 {
			portStr = addr[idx+1:]
		}
	}
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil {
		return 0
	}
	return p
}
