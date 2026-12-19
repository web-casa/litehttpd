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
	"syscall"
	"time"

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
// unknown directives, and nested blocks. Refuses malformed/unbalanced braces.
func Parse(src string) (*Document, error) {
	lines := splitLinesPreserveEOL(src)
	doc := &Document{}
	stack := []*[]*Node{&doc.Nodes}

	for _, line := range lines {
		eol := ""
		body := line
		if strings.HasSuffix(body, "\r\n") {
			eol = "\r\n"
			body = strings.TrimSuffix(body, "\r\n")
		} else if strings.HasSuffix(body, "\n") {
			eol = "\n"
			body = strings.TrimSuffix(body, "\n")
		}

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

		openCount, closeCount := countUnquotedBraces(body)
		// Single-line block, e.g., `module foo { ls_enabled 1 }`
		if openCount == 1 && closeCount == 1 && strings.IndexByte(trimmed, '{') < strings.LastIndexByte(trimmed, '}') {
			noComment := stripInlineComment(trimmed)
			if !strings.HasSuffix(noComment, "}") {
				return nil, fmt.Errorf("%w: unexpected trailing tokens on single-line block: %q", ErrUnbalancedBraces, trimmed)
			}
			openIdx := strings.IndexByte(noComment, '{')
			closeIdx := strings.LastIndexByte(noComment, '}')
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
			*stack[len(stack)-1] = append(*stack[len(stack)-1], blk)
			continue
		}

		if openCount > 1 || closeCount > 1 || (openCount > 0 && closeCount > 0) {
			return nil, fmt.Errorf("%w: ambiguous braces on line %q", ErrUnbalancedBraces, trimmed)
		}

		if openCount == 1 {
			if !strings.HasSuffix(stripInlineComment(body), "{") {
				return nil, fmt.Errorf("%w: opening brace must end header line: %q", ErrUnbalancedBraces, trimmed)
			}
			header := strings.TrimSpace(trimmed[:strings.IndexByte(trimmed, '{')])
			key, val := splitKV(header)
			if key == "" {
				return nil, fmt.Errorf("%w: empty block header: %q", ErrUnbalancedBraces, trimmed)
			}
			blk := &Node{
				Kind:     NodeBlock,
				Indent:   indent,
				Key:      key,
				Value:    val,
				OpenLine: line,
				Newline:  eol,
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
			// Pop current block child slice and find its owning block node.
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

func countUnquotedBraces(line string) (open, closed int) {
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
			return open, closed
		case '"', '\'':
			quote = ch
		case '{':
			open++
		case '}':
			closed++
		}
	}
	return open, closed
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

// ValidateDirectiveValue rejects control/delimiter characters that could inject
// extra directives, comments, or blocks into OLS config files.
func ValidateDirectiveValue(val string) error {
	if strings.ContainsAny(val, "\n\r\x00{}#") {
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

// ServerTuning represents key OLS performance tuning directives.
type ServerTuning struct {
	HTTPDWorkers       string `json:"httpd_workers"`
	MaxConnections     string `json:"max_connections"`
	MaxSSLConnections  string `json:"max_ssl_connections"`
	EnableGzipCompress string `json:"enable_gzip_compress"`
	EnableBrCompress   string `json:"enable_br_compress"`
}

// GetServerTuning reads tuning fields from httpd_config.conf top level or `tuning` block.
func (d *Document) GetServerTuning() ServerTuning {
	scope := d.Nodes
	if tb := d.FindBlock("tuning", ""); tb != nil {
		scope = append(append([]*Node(nil), d.Nodes...), tb.Children...)
	}
	get := func(k string) string { v, _ := GetDirective(scope, k); return v }
	return ServerTuning{
		HTTPDWorkers:       get("httpdWorkers"),
		MaxConnections:     get("maxConnections"),
		MaxSSLConnections:  get("maxSSLConnections"),
		EnableGzipCompress: get("enableGzipCompress"),
		EnableBrCompress:   get("enableBrCompress"),
	}
}

// SetServerTuning writes non-empty tuning fields safely.
func (d *Document) SetServerTuning(t ServerTuning) error {
	if t.HTTPDWorkers != "" {
		if err := SetDirective(&d.Nodes, "", "httpdWorkers", t.HTTPDWorkers); err != nil {
			return err
		}
	}
	tb := d.FindBlock("tuning", "")
	for _, kv := range [][2]string{
		{"maxConnections", t.MaxConnections},
		{"maxSSLConnections", t.MaxSSLConnections},
		{"enableGzipCompress", t.EnableGzipCompress},
		{"enableBrCompress", t.EnableBrCompress},
	} {
		if kv[1] == "" {
			continue
		}
		if tb != nil {
			if err := setBlockDirective(tb, kv[0], kv[1]); err != nil {
				return err
			}
		} else {
			if err := SetDirective(&d.Nodes, "", kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// ExtProcessor summarizes an OLS extprocessor block.
type ExtProcessor struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Address     string `json:"address"`
	MaxConns    string `json:"max_conns"`
	Instances   string `json:"instances"`
	PersistConn string `json:"persist_conn"`
	Backlog     string `json:"backlog"`
	ChildrenEnv string `json:"php_lsapi_children"`
}

// ListExtProcessors enumerates all extprocessor blocks in the document.
func (d *Document) ListExtProcessors() []ExtProcessor {
	var out []ExtProcessor
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "extprocessor") {
			continue
		}
		ep := ExtProcessor{Name: n.Value}
		ep.Type, _ = GetDirective(n.Children, "type")
		ep.Address, _ = GetDirective(n.Children, "address")
		ep.MaxConns, _ = GetDirective(n.Children, "maxConns")
		ep.Instances, _ = GetDirective(n.Children, "instances")
		ep.PersistConn, _ = GetDirective(n.Children, "persistConn")
		ep.Backlog, _ = GetDirective(n.Children, "backlog")
		for _, ch := range n.Children {
			if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "env") {
				if strings.HasPrefix(ch.Value, "PHP_LSAPI_CHILDREN=") {
					ep.ChildrenEnv = strings.TrimPrefix(ch.Value, "PHP_LSAPI_CHILDREN=")
				}
			}
		}
		out = append(out, ep)
	}
	return out
}

// UpdateExtProcessor mutates a named extprocessor block in place.
func (d *Document) UpdateExtProcessor(ep ExtProcessor) error {
	blk := d.FindBlock("extprocessor", ep.Name)
	if blk == nil {
		return fmt.Errorf("extprocessor %q not found", ep.Name)
	}
	for _, kv := range [][2]string{
		{"maxConns", ep.MaxConns},
		{"instances", ep.Instances},
		{"persistConn", ep.PersistConn},
		{"backlog", ep.Backlog},
	} {
		if kv[1] != "" {
			if err := setBlockDirective(blk, kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	if ep.ChildrenEnv != "" {
		if err := ValidateDirectiveValue(ep.ChildrenEnv); err != nil {
			return err
		}
		found := false
		for _, ch := range blk.Children {
			if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "env") || !strings.HasPrefix(ch.Value, "PHP_LSAPI_CHILDREN=") {
				continue
			}
			nl := ch.Newline
			if nl == "" {
				nl = "\n"
			}
			ch.Value = "PHP_LSAPI_CHILDREN=" + ep.ChildrenEnv
			ch.Raw = ch.Indent + ch.Key + computePadding(ch.Key, ch.Indent, ch.Raw) + ch.Value + nl
			blk.Dirty = true
			found = true
			break
		}
		if !found {
			blk.Children = append(blk.Children, &Node{
				Kind:    NodeDirective,
				Indent:  "  ",
				Key:     "env",
				Value:   "PHP_LSAPI_CHILDREN=" + ep.ChildrenEnv,
				Raw:     "  env PHP_LSAPI_CHILDREN=" + ep.ChildrenEnv + "\n",
				Newline: "\n",
			})
			blk.Dirty = true
		}
	}
	return nil
}

// DefenseConfig represents editable `module litehttpd_htaccess` parameters.
type DefenseConfig struct {
	Enabled        string            `json:"enabled"`
	StatCacheTTLMS string            `json:"stat_cache_ttl_ms"`
	BotChallenge   string            `json:"bot_challenge"`
	ALTCHA         string            `json:"altcha"`
	RateLimit      string            `json:"rate_limit"`
	AIPolicy       string            `json:"ai_policy"`
	VerifiedBot    string            `json:"verified_bot"`
	PolicySignMode string            `json:"policy_sign_mode"`
	ExtraParams    map[string]string `json:"extra_params,omitempty"`
}

// GetDefenseConfig extracts litehttpd_htaccess module settings and param entries.
func (d *Document) GetDefenseConfig() DefenseConfig {
	cfg := DefenseConfig{Enabled: "0", ExtraParams: map[string]string{}}
	mod := d.FindBlock("module", "litehttpd_htaccess")
	if mod == nil {
		return cfg
	}
	if v, ok := GetDirective(mod.Children, "ls_enabled"); ok {
		cfg.Enabled = v
	}
	for _, ch := range mod.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "param") {
			continue
		}
		k, v := splitKV(ch.Value)
		switch k {
		case "HTAccessStatCacheTTL":
			cfg.StatCacheTTLMS = v
		case "BotChallenge":
			cfg.BotChallenge = v
		case "ALTCHA":
			cfg.ALTCHA = v
		case "RateLimit":
			cfg.RateLimit = v
		case "AIPolicy":
			cfg.AIPolicy = v
		case "VerifiedBot":
			cfg.VerifiedBot = v
		case "PolicySignMode":
			cfg.PolicySignMode = v
		default:
			if k != "" {
				cfg.ExtraParams[k] = v
			}
		}
	}
	return cfg
}

// SetDefenseConfig updates or creates `module litehttpd_htaccess` preserving unknown params.
func (d *Document) SetDefenseConfig(cfg DefenseConfig) error {
	mod := d.FindBlock("module", "litehttpd_htaccess")
	if mod == nil {
		mod = &Node{
			Kind:      NodeBlock,
			Key:       "module",
			Value:     "litehttpd_htaccess",
			OpenLine:  "\nmodule litehttpd_htaccess {\n",
			CloseLine: "}\n",
			Newline:   "\n",
		}
		d.Nodes = append(d.Nodes, mod)
	}
	if cfg.Enabled != "" {
		if err := setBlockDirective(mod, "ls_enabled", cfg.Enabled); err != nil {
			return err
		}
	}
	updates := []struct{ k, v string }{
		{"HTAccessStatCacheTTL", cfg.StatCacheTTLMS},
		{"BotChallenge", cfg.BotChallenge},
		{"ALTCHA", cfg.ALTCHA},
		{"RateLimit", cfg.RateLimit},
		{"AIPolicy", cfg.AIPolicy},
		{"VerifiedBot", cfg.VerifiedBot},
		{"PolicySignMode", cfg.PolicySignMode},
	}
	for _, u := range updates {
		if u.v == "" {
			continue
		}
		if err := setModuleParam(mod, u.k, u.v); err != nil {
			return err
		}
	}
	return nil
}

func setModuleParam(mod *Node, paramKey, paramVal string) error {
	if err := ValidateDirectiveValue(paramKey); err != nil {
		return err
	}
	if err := ValidateDirectiveValue(paramVal); err != nil {
		return err
	}
	for _, ch := range mod.Children {
		if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "param") {
			k, _ := splitKV(ch.Value)
			if k == paramKey {
				nl := ch.Newline
				if nl == "" {
					nl = "\n"
				}
				ch.Value = paramKey + " " + paramVal
				ch.Raw = ch.Indent + ch.Key + computePadding(ch.Key, ch.Indent, ch.Raw) + ch.Value + nl
				mod.Dirty = true
				return nil
			}
		}
	}
	mod.Children = append(mod.Children, &Node{
		Kind:    NodeDirective,
		Indent:  "  ",
		Key:     "param",
		Value:   paramKey + " " + paramVal,
		Raw:     "  param " + paramKey + " " + paramVal + "\n",
		Newline: "\n",
	})
	mod.Dirty = true
	return nil
}

// ListenerInfo summarizes an OLS listener block.
type ListenerInfo struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Secure  string   `json:"secure"`
	Maps    []string `json:"maps"`
}

// ListListeners lists all listener blocks.
func (d *Document) ListListeners() []ListenerInfo {
	var out []ListenerInfo
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "listener") {
			continue
		}
		li := ListenerInfo{Name: n.Value, Maps: []string{}}
		li.Address, _ = GetDirective(n.Children, "address")
		li.Secure, _ = GetDirective(n.Children, "secure")
		for _, ch := range n.Children {
			if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "map") {
				li.Maps = append(li.Maps, ch.Value)
			}
		}
		out = append(out, li)
	}
	return out
}

// VHostInfo summarizes a virtualhost block in httpd_config.conf.
type VHostInfo struct {
	Name   string `json:"name"`
	VHRoot string `json:"vh_root"`
	Config string `json:"config_file"`
}

// ListVHosts lists all virtualhost blocks.
func (d *Document) ListVHosts() []VHostInfo {
	var out []VHostInfo
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "virtualhost") {
			continue
		}
		vi := VHostInfo{Name: n.Value}
		vi.VHRoot, _ = GetDirective(n.Children, "vhRoot")
		vi.Config, _ = GetDirective(n.Children, "configFile")
		out = append(out, vi)
	}
	return out
}

// AddVHostBlock registers a virtualhost block if absent.
func (d *Document) AddVHostBlock(name, vhRoot, confFile string) {
	if d.FindBlock("virtualhost", name) != nil {
		return
	}
	d.Nodes = append(d.Nodes, &Node{
		Kind:      NodeBlock,
		Key:       "virtualhost",
		Value:     name,
		OpenLine:  fmt.Sprintf("\nvirtualhost %s {\n", name),
		CloseLine: "}\n",
		Newline:   "\n",
		Children: []*Node{
			{Kind: NodeDirective, Indent: "  ", Key: "vhRoot", Value: vhRoot, Raw: "  vhRoot " + vhRoot + "\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "configFile", Value: confFile, Raw: "  configFile " + confFile + "\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "allowSymbolLink", Value: "0", Raw: "  allowSymbolLink 0\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "enableScript", Value: "1", Raw: "  enableScript 1\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "restrained", Value: "1", Raw: "  restrained 1\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "setUIDMode", Value: "2", Raw: "  setUIDMode 2\n", Newline: "\n"},
		},
	})
}

// RemoveVHostBlock removes a virtualhost block and any listener maps targeting it.
func (d *Document) RemoveVHostBlock(name string) bool {
	removed := false
	kept := make([]*Node, 0, len(d.Nodes))
	for _, n := range d.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "virtualhost") && n.Value == name {
			removed = true
			continue
		}
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "listener") {
			keptChildren := make([]*Node, 0, len(n.Children))
			for _, ch := range n.Children {
				if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "map") {
					vk, _ := splitKV(ch.Value)
					if vk == name {
						continue
					}
				}
				keptChildren = append(keptChildren, ch)
			}
			n.Children = keptChildren
		}
		kept = append(kept, n)
	}
	d.Nodes = kept
	return removed
}

// EnsureListenerMap adds `map <vhost> <domains>` to a listener whose address matches
// the target port (e.g. "80" or "443"), creating the listener block if absent.
// New maps are inserted before any catch-all wildcard map (e.g. `map Example *`)
// so domain-specific vhosts are never shadowed.
func (d *Document) EnsureListenerMap(listenerName, address, secure, vhostName, domains string) {
	targetPort := ParsePort(address)
	var listener *Node
	for _, n := range d.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "listener") {
			addr, _ := GetDirective(n.Children, "address")
			if targetPort > 0 && ParsePort(addr) == targetPort {
				listener = n
				break
			}
		}
	}
	if listener == nil {
		listener = &Node{
			Kind:      NodeBlock,
			Key:       "listener",
			Value:     listenerName,
			OpenLine:  fmt.Sprintf("\nlistener %s {\n", listenerName),
			CloseLine: "}\n",
			Newline:   "\n",
			Children: []*Node{
				{Kind: NodeDirective, Indent: "  ", Key: "address", Value: address, Raw: "  address " + address + "\n", Newline: "\n"},
				{Kind: NodeDirective, Indent: "  ", Key: "secure", Value: secure, Raw: "  secure " + secure + "\n", Newline: "\n"},
			},
		}
		d.Nodes = append(d.Nodes, listener)
	}
	wildcardIdx := -1
	for i, ch := range listener.Children {
		if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "map") {
			vk, _ := splitKV(ch.Value)
			if vk == vhostName {
				nl := ch.Newline
				if nl == "" {
					nl = "\n"
				}
				ch.Value = vhostName + " " + domains
				ch.Raw = ch.Indent + ch.Key + computePadding(ch.Key, ch.Indent, ch.Raw) + ch.Value + nl
				listener.Dirty = true
				return
			}
			if wildcardIdx < 0 && isCatchAllMap(ch.Value) {
				wildcardIdx = i
			}
		}
	}
	mapNode := &Node{
		Kind:    NodeDirective,
		Indent:  "  ",
		Key:     "map",
		Value:   vhostName + " " + domains,
		Raw:     "  map " + vhostName + " " + domains + "\n",
		Newline: "\n",
	}
	if wildcardIdx >= 0 {
		listener.Children = append(listener.Children, nil)
		copy(listener.Children[wildcardIdx+1:], listener.Children[wildcardIdx:])
		listener.Children[wildcardIdx] = mapNode
	} else {
		listener.Children = append(listener.Children, mapNode)
	}
	listener.Dirty = true
}

func isCatchAllMap(val string) bool {
	_, doms := splitKV(val)
	for _, tok := range strings.FieldsFunc(doms, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		if tok == "*" {
			return true
		}
	}
	return false
}

// EnsureACMEContext injects the managed HTTP-01 static context bypassing .htaccess and rewrites.
func (d *Document) EnsureACMEContext(challengeDir string) error {
	ctxPath := "/.well-known/acme-challenge/"
	ctxBlk := d.FindBlock("context", ctxPath)
	if ctxBlk == nil {
		ctxBlk = &Node{
			Kind:      NodeBlock,
			Key:       "context",
			Value:     ctxPath,
			OpenLine:  fmt.Sprintf("\ncontext %s {\n", ctxPath),
			CloseLine: "}\n",
			Newline:   "\n",
		}
		d.Nodes = append(d.Nodes, ctxBlk)
	}
	for _, kv := range [][2]string{
		{"type", "static"},
		{"location", challengeDir},
		{"allowBrowse", "1"},
		{"enableRewrite", "0"},
		{"autoLoadHtaccess", "0"},
		{"allowOverride", "0"},
	} {
		if err := setBlockDirective(ctxBlk, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// UpdateVHostSSL configures vhssl certificate paths inside a vhconf.conf document.
func (d *Document) UpdateVHostSSL(certPath, keyPath string) error {
	sslBlk := d.FindBlock("vhssl", "")
	if sslBlk == nil {
		sslBlk = &Node{
			Kind:      NodeBlock,
			Key:       "vhssl",
			OpenLine:  "\nvhssl {\n",
			CloseLine: "}\n",
			Newline:   "\n",
		}
		d.Nodes = append(d.Nodes, sslBlk)
	}
	for _, kv := range [][2]string{
		{"keyFile", keyPath},
		{"certFile", certPath},
		{"certChain", "1"},
	} {
		if err := setBlockDirective(sslBlk, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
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
	TargetPath   string
	Candidate    string
	ExpectedETag string
	StrictAudit  bool
	Note         string
	WPRoot       string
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
	Store      *store.Store
	CLI        *cli.Runner
	ErrorLog   string
	MetricsSHM string
	ProbeFn    func(ctx context.Context) error
	SkipTest   bool
	SkipReload bool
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
	if !filepath.IsAbs(req.TargetPath) {
		return res, errors.New("target path must be absolute")
	}

	err := t.Store.LockFile(olsLockName, func() error {
		// Step 1: read current file & check ETag drift.
		origBytes, origETag, origInfo, rerr := ReadConfigWithETag(req.TargetPath)
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("read target config: %w", rerr)
			}
			origBytes = nil
			origETag = ""
		}
		if req.ExpectedETag != "" && origETag != req.ExpectedETag {
			return fmt.Errorf("%w: expected %s, got %s", ErrETagConflict, req.ExpectedETag, origETag)
		}
		res.PrevETag = origETag

		// Step 2: parse & round-trip verify + litehttpd-audit on temp copy.
		if _, err := VerifyRoundTrip(req.Candidate); err != nil {
			return err
		}
		if t.CLI != nil {
			tmpDir, err := os.MkdirTemp(t.Store.Dir(), "audit-cand-*")
			if err != nil {
				res.AuditErr = err.Error()
				if req.StrictAudit {
					return fmt.Errorf("%w: failed to create temp audit dir: %w", ErrAuditBlocked, err)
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
			meta, err := t.Store.SaveSnapshot(req.TargetPath, origBytes, origInfo, req.Note)
			if err != nil {
				return fmt.Errorf("save snapshot: %w", err)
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
				if rerr := removeConfined(req.TargetPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					rbErrs = append(rbErrs, "remove new target: "+rerr.Error())
				}
			} else {
				if _, werr := atomicWriteConfined(req.TargetPath, origBytes, perm, uid, gid); werr != nil {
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
		if renamed, err := atomicWriteConfined(req.TargetPath, []byte(req.Candidate), perm, uid, gid); err != nil {
			if renamed {
				restore(false)
			} else if res.SnapshotID != "" {
				_ = t.Store.DeleteSnapshot(res.SnapshotID) //nolint:errcheck // best-effort cleanup of unused pre-rename snapshot
				res.SnapshotID = ""
			}
			return fmt.Errorf("install candidate config: %w", err)
		}

		// Step 5: openlitespeed -t (tolerating [WARN]-only exit 1).
		if !t.SkipTest && t.CLI != nil {
			testRes, err := t.CLI.TestOLSConfig(ctx)
			res.ConfigTest = testRes
			if err != nil || !testRes.OK {
				restore(false)
				suffix := "rolled back"
				if !res.RolledBack {
					suffix = "rollback FAILED: " + res.RollbackErr
				}
				if err != nil {
					return fmt.Errorf("openlitespeed -t failed (%s): %w", suffix, err)
				}
				return fmt.Errorf("openlitespeed -t rejected config (%s): %s", suffix, strings.Join(testRes.Errors, "; "))
			}
		} else {
			res.ConfigTest.OK = true
		}

		// Step 6: lswsctrl reload + loopback/error-log health probe.
		if !t.SkipReload && t.CLI != nil {
			out, err := t.CLI.ReloadOLS(ctx)
			res.ReloadOut = out
			if err != nil {
				restore(true)
				suffix := "rolled back"
				if !res.RolledBack {
					suffix = "rollback FAILED: " + res.RollbackErr
				}
				return fmt.Errorf("lswsctrl reload failed (%s): %w", suffix, err)
			}
			if err := t.probeHealth(ctx, errLogOffset, req.Candidate); err != nil {
				restore(true)
				suffix := "rolled back"
				if !res.RolledBack {
					suffix = "rollback FAILED: " + res.RollbackErr
				}
				return fmt.Errorf("post-reload health probe failed (%s): %w", suffix, err)
			}
		}

		res.NewETag = store.SHA256Hex([]byte(req.Candidate))

		// Step 7: bump policy_epoch in CL9 SHM (best-effort if OLS not running / pre-CL9).
		if t.MetricsSHM != "" {
			if epoch, err := shm.BumpPolicyEpoch(t.MetricsSHM); err == nil {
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
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close
	return root.Remove(base)
}

func atomicWriteConfined(targetPath string, data []byte, perm os.FileMode, uid, gid int) (renamed bool, err error) {
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, fmt.Errorf("open root %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close

	// Layer explicit regular-file and Nlink==1 checks on top of os.OpenRoot.
	if info, lerr := root.Lstat(base); lerr == nil {
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("target %s is not a regular file", targetPath)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
			return false, fmt.Errorf("target %s has unexpected link count %d", targetPath, st.Nlink)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return false, lerr
	}

	var randBytes [8]byte
	if _, rerr := rand.Read(randBytes[:]); rerr != nil {
		return false, fmt.Errorf("generate temp suffix: %w", rerr)
	}
	tmpName := fmt.Sprintf(".%s.tmp-%s", base, hex.EncodeToString(randBytes[:]))
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return false, fmt.Errorf("create temp %s: %w", tmpName, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		}
	}()

	if _, werr := f.Write(data); werr != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return false, fmt.Errorf("write temp %s: %w", tmpName, werr)
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		if cerr := f.Chown(uid, gid); cerr != nil {
			_ = f.Close() //nolint:errcheck // best-effort close on error path
			return false, fmt.Errorf("chown temp %s: %w", tmpName, cerr)
		}
	}
	if cerr := f.Chmod(perm); cerr != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return false, fmt.Errorf("chmod temp %s: %w", tmpName, cerr)
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return false, fmt.Errorf("sync temp %s: %w", tmpName, serr)
	}
	if cerr := f.Close(); cerr != nil {
		return false, fmt.Errorf("close temp %s: %w", tmpName, cerr)
	}
	if rerr := root.Rename(tmpName, base); rerr != nil {
		return false, fmt.Errorf("rename %s -> %s: %w", tmpName, base, rerr)
	}
	cleanup = false
	renamed = true

	df, err := root.Open(".")
	if err != nil {
		return true, fmt.Errorf("open dir %s for sync: %w", dir, err)
	}
	defer func() { _ = df.Close() }() //nolint:errcheck // best-effort dir handle close
	if err := df.Sync(); err != nil {
		return true, fmt.Errorf("sync dir %s: %w", dir, err)
	}
	return true, nil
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
