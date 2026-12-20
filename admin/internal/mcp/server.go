// Package mcp implements a pure-stdlib Model Context Protocol (MCP) JSON-RPC 2.0
// server over stdio with strict lifecycle gating, read-only default posture,
// bounded frame/output sizes, per-tool timeouts, and serialized framing.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// SupportedProtocolVersions lists MCP protocol revisions accepted during
// initialization, ordered from newest to oldest.
var SupportedProtocolVersions = []string{"2025-03-26", "2024-11-05"}

const (
	latestProtocolVersion = "2025-03-26"

	// MaxLineBytes bounds the size of a single incoming JSON-RPC stdio line.
	MaxLineBytes = 1 * 1024 * 1024
	// MaxBatchSize bounds the number of entries permitted in a JSON-RPC batch.
	MaxBatchSize = 16
	// MaxOutputBytes bounds serialized tool/resource text content returned over stdio.
	MaxOutputBytes = 512 * 1024
	// DefaultToolTimeout is the default execution timeout applied to each tool call.
	DefaultToolTimeout = 30 * time.Second

	maxConcurrentToolCalls = 8
	maxSanitizedErrBytes   = 512

	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
	codeServerBusy     = -32000
	codeNotInitialized = -32002
)

// Backend abstracts LiteHTTPD Admin operations invoked by the MCP server.
// Implementations may proxy to the UDS/HTTPS API or call local managers directly.
type Backend interface {
	Doctor(ctx context.Context) (any, error)
	ListSites(ctx context.Context) (any, error)
	ListProxies(ctx context.Context) (any, error)
	DiscoverPorts(ctx context.Context) (any, error)
	DiscoverContainers(ctx context.Context) (any, error)
	AuditTLS(ctx context.Context, args map[string]any) (any, error)
	ProbeUpstream(ctx context.Context, args map[string]any) (any, error)
	TestSSE(ctx context.Context, args map[string]any) (any, error)
	TestWS(ctx context.Context, args map[string]any) (any, error)
	AuditHtaccess(ctx context.Context, args map[string]any) (any, error)
	TailLogs(ctx context.Context, args map[string]any) (any, error)
	CreateProxy(ctx context.Context, args map[string]any) (any, error)
	IssueCert(ctx context.Context, args map[string]any) (any, error)
	UpdateDefense(ctx context.Context, args map[string]any) (any, error)
	OpenAPISpec(ctx context.Context) ([]byte, error)
	RTReport(ctx context.Context) (any, error)
	HealthStatus(ctx context.Context) (any, error)
	ListSnapshots(ctx context.Context) (any, error)
	DiffSnapshot(ctx context.Context, args map[string]any) (any, error)
	ListAlerts(ctx context.Context) (any, error)
	AuditToolCall(tool string, readOnly bool, allowed bool, result string, detail string)
}

// Options configures an MCP stdio Server instance.
type Options struct {
	Version     string
	AllowWrite  bool
	ToolTimeout time.Duration
	Stderr      io.Writer
}

type inflightEntry struct {
	seq    uint64
	cancel context.CancelFunc
}

// Server speaks MCP JSON-RPC 2.0 over newline-delimited stdio streams.
type Server struct {
	backend     Backend
	version     string
	allowWrite  bool
	toolTimeout time.Duration
	stderr      io.Writer

	tools     []toolDef
	toolByKey map[string]toolDef
	resources []resourceDef
	resByURI  map[string]resourceDef

	mu              sync.Mutex
	initialized     bool
	protocolVersion string
	inflightSeq     uint64
	inflight        map[string]inflightEntry

	writeMu sync.Mutex
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// NewServer constructs a Server backed by backend. Write tools remain disabled
// unless opts.AllowWrite is explicitly true.
func NewServer(backend Backend, opts Options) *Server {
	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = "dev"
	}
	timeout := opts.ToolTimeout
	if timeout <= 0 {
		timeout = DefaultToolTimeout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	tools := buildTools()
	toolMap := make(map[string]toolDef, len(tools))
	for _, t := range tools {
		toolMap[t.Name] = t
	}
	resources := buildResources()
	resMap := make(map[string]resourceDef, len(resources))
	for _, r := range resources {
		resMap[r.URI] = r
	}
	return &Server{
		backend:     backend,
		version:     version,
		allowWrite:  opts.AllowWrite,
		toolTimeout: timeout,
		stderr:      stderr,
		tools:       tools,
		toolByKey:   toolMap,
		resources:   resources,
		resByURI:    resMap,
		inflight:    make(map[string]inflightEntry),
	}
}

// ProtocolVersion returns the negotiated MCP protocol version after initialize.
func (s *Server) ProtocolVersion() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.protocolVersion
}

// Serve processes newline-delimited JSON-RPC 2.0 messages from r and writes
// single-line JSON responses to w until EOF or context cancellation.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil || w == nil {
		return errors.New("mcp reader and writer must be non-nil")
	}
	br := bufio.NewReaderSize(r, 64*1024)
	sem := make(chan struct{}, maxConcurrentToolCalls)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, tooLong, eof, err := readBoundedLine(br, MaxLineBytes)
		if err != nil {
			return err
		}
		if tooLong {
			if werr := s.writeJSON(w, errorResponse(nullID(), codeParseError, "request exceeds maximum frame size")); werr != nil {
				return werr
			}
			if eof {
				return nil
			}
			continue
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if werr := s.handleFrame(ctx, w, trimmed, sem, &wg); werr != nil {
				return werr
			}
		}
		if eof {
			return nil
		}
	}
}

func (s *Server) handleFrame(ctx context.Context, w io.Writer, frame []byte, sem chan struct{}, wg *sync.WaitGroup) error {
	if !utf8.Valid(frame) {
		return s.writeJSON(w, errorResponse(nullID(), codeParseError, "invalid UTF-8 in request"))
	}
	switch frame[0] {
	case '[':
		return s.dispatchAsyncBatch(ctx, w, frame, sem, wg)
	case '{':
		var req rpcRequest
		if err := json.Unmarshal(frame, &req); err != nil {
			return s.writeJSON(w, errorResponse(nullID(), codeParseError, "malformed JSON request"))
		}
		if s.canDispatchAsync(req) {
			return s.dispatchAsyncToolCall(ctx, w, req, sem, wg)
		}
		resp := s.handleRequest(ctx, req)
		if resp == nil {
			return nil
		}
		return s.writeJSON(w, resp)
	default:
		if !json.Valid(frame) {
			return s.writeJSON(w, errorResponse(nullID(), codeParseError, "malformed JSON request"))
		}
		return s.writeJSON(w, errorResponse(nullID(), codeInvalidRequest, "request must be a JSON object or batch array"))
	}
}

func (s *Server) canDispatchAsync(req rpcRequest) bool {
	if req.JSONRPC != "2.0" || len(req.ID) == 0 || !isValidID(req.ID) || req.Method != "tools/call" {
		return false
	}
	s.mu.Lock()
	init := s.initialized
	s.mu.Unlock()
	return init
}

func (s *Server) registerInflight(idKey string, cancel context.CancelFunc) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.inflight[idKey]; exists {
		return 0, false
	}
	s.inflightSeq++
	seq := s.inflightSeq
	s.inflight[idKey] = inflightEntry{seq: seq, cancel: cancel}
	return seq, true
}

func (s *Server) unregisterInflight(idKey string, seq uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.inflight[idKey]; ok && cur.seq == seq {
		delete(s.inflight, idKey)
	}
}

func (s *Server) dispatchAsyncToolCall(ctx context.Context, w io.Writer, req rpcRequest, sem chan struct{}, wg *sync.WaitGroup) error {
	select {
	case sem <- struct{}{}:
	default:
		return s.writeJSON(w, errorResponse(req.ID, codeServerBusy, "too many concurrent tool calls"))
	}

	callCtx, cancel := context.WithTimeout(ctx, s.toolTimeout)
	idKey := canonicalID(req.ID)
	seq, ok := s.registerInflight(idKey, cancel)
	if !ok {
		cancel()
		<-sem
		return s.writeJSON(w, errorResponse(req.ID, codeInvalidRequest, "duplicate inflight request id"))
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { <-sem }()
		defer func() {
			s.unregisterInflight(idKey, seq)
			cancel()
		}()
		resp := s.handleRequest(callCtx, req)
		if resp == nil {
			return
		}
		if err := s.writeJSON(w, resp); err != nil {
			s.logErr("write tool response failed")
		}
	}()
	return nil
}

func (s *Server) dispatchAsyncBatch(ctx context.Context, w io.Writer, frame []byte, sem chan struct{}, wg *sync.WaitGroup) error {
	var rawItems []json.RawMessage
	if err := json.Unmarshal(frame, &rawItems); err != nil {
		return s.writeJSON(w, errorResponse(nullID(), codeParseError, "malformed JSON batch"))
	}
	if len(rawItems) == 0 {
		return s.writeJSON(w, errorResponse(nullID(), codeInvalidRequest, "empty batch is not allowed"))
	}
	if len(rawItems) > MaxBatchSize {
		return s.writeJSON(w, errorResponse(nullID(), codeInvalidRequest, fmt.Sprintf("batch size exceeds limit (%d)", MaxBatchSize)))
	}

	select {
	case sem <- struct{}{}:
	default:
		return s.writeJSON(w, errorResponse(nullID(), codeServerBusy, "too many concurrent tool calls"))
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { <-sem }()
		payload := s.handleBatchItems(ctx, rawItems)
		if payload == nil {
			return
		}
		if err := s.writeJSON(w, payload); err != nil {
			s.logErr("write batch response failed")
		}
	}()
	return nil
}

func (s *Server) handleBatchItems(ctx context.Context, rawItems []json.RawMessage) any {
	var responses []*rpcResponse
	for _, raw := range rawItems {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			if !json.Valid(trimmed) {
				responses = append(responses, errorResponse(nullID(), codeParseError, "malformed JSON request in batch"))
			} else {
				responses = append(responses, errorResponse(nullID(), codeInvalidRequest, "batch entry must be a JSON object"))
			}
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(trimmed, &req); err != nil {
			responses = append(responses, errorResponse(nullID(), codeParseError, "malformed JSON request in batch"))
			continue
		}
		if resp := s.handleBatchEntry(ctx, req); resp != nil {
			responses = append(responses, resp)
		}
	}
	if len(responses) == 0 {
		return nil
	}
	return responses
}

func (s *Server) handleBatchEntry(ctx context.Context, req rpcRequest) *rpcResponse {
	if len(req.ID) == 0 || !isValidID(req.ID) || req.JSONRPC != "2.0" {
		return s.handleRequest(ctx, req)
	}
	callCtx, cancel := context.WithCancel(ctx)
	idKey := canonicalID(req.ID)
	seq, ok := s.registerInflight(idKey, cancel)
	if !ok {
		cancel()
		return errorResponse(req.ID, codeInvalidRequest, "duplicate inflight request id")
	}
	defer func() {
		s.unregisterInflight(idKey, seq)
		cancel()
	}()
	return s.handleRequest(callCtx, req)
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	isNotification := len(req.ID) == 0
	if !isNotification && !isValidID(req.ID) {
		return errorResponse(nullID(), codeInvalidRequest, "invalid request id")
	}
	respID := req.ID
	if isNotification {
		respID = nullID()
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		if isNotification {
			return errorResponse(nullID(), codeInvalidRequest, "invalid JSON-RPC 2.0 request")
		}
		return errorResponse(respID, codeInvalidRequest, "invalid JSON-RPC 2.0 request")
	}
	if isNotification {
		s.handleNotification(req)
		return nil
	}
	return s.dispatchMethod(ctx, req)
}

func (s *Server) handleNotification(req rpcRequest) {
	if req.Method != "notifications/cancelled" || len(req.Params) == 0 {
		return
	}
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || len(p.RequestID) == 0 {
		return
	}
	key := canonicalID(p.RequestID)
	s.mu.Lock()
	entry, ok := s.inflight[key]
	s.mu.Unlock()
	if ok {
		entry.cancel()
	}
}

func (s *Server) dispatchMethod(ctx context.Context, req rpcRequest) *rpcResponse {
	s.mu.Lock()
	init := s.initialized
	s.mu.Unlock()

	if !init && req.Method != "initialize" && req.Method != "ping" {
		return errorResponse(req.ID, codeNotInitialized, "server not initialized")
	}

	switch req.Method {
	case "initialize":
		return s.handleInitialize(req)
	case "ping":
		return resultResponse(req.ID, map[string]any{})
	case "tools/list":
		return s.handleToolsList(req.ID)
	case "tools/call":
		return s.handleToolsCall(ctx, req)
	case "resources/list":
		return s.handleResourcesList(req.ID)
	case "resources/read":
		return s.handleResourcesRead(ctx, req)
	default:
		return errorResponse(req.ID, codeMethodNotFound, fmt.Sprintf("method not found: %s", sanitizeText(req.Method)))
	}
}

func (s *Server) handleInitialize(req rpcRequest) *rpcResponse {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(req.Params) > 0 && !bytes.Equal(bytes.TrimSpace(req.Params), []byte("null")) {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return errorResponse(req.ID, codeInvalidParams, "invalid initialize params")
		}
	}
	s.mu.Lock()
	if s.initialized {
		s.mu.Unlock()
		return errorResponse(req.ID, codeInvalidRequest, "server already initialized")
	}
	negotiated := negotiateProtocol(params.ProtocolVersion)
	s.initialized = true
	s.protocolVersion = negotiated
	s.mu.Unlock()

	return resultResponse(req.ID, map[string]any{
		"protocolVersion": negotiated,
		"capabilities": map[string]any{
			"tools":     map[string]any{},
			"resources": map[string]any{},
		},
		"serverInfo": map[string]any{
			"name":    "litehttpd-admin",
			"version": s.version,
		},
	})
}

func (s *Server) handleToolsList(id json.RawMessage) *rpcResponse {
	items := make([]map[string]any, 0, len(s.tools))
	for _, t := range s.tools {
		if !t.ReadOnly && !s.allowWrite {
			continue
		}
		items = append(items, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.InputSchema,
			"annotations": t.Annotations,
		})
	}
	return resultResponse(id, map[string]any{"tools": items})
}

func (s *Server) handleToolsCall(ctx context.Context, req rpcRequest) *rpcResponse {
	if s.backend == nil {
		return errorResponse(req.ID, codeInternalError, "backend unavailable")
	}
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(req.Params) == 0 || json.Unmarshal(req.Params, &params) != nil || strings.TrimSpace(params.Name) == "" {
		return errorResponse(req.ID, codeInvalidParams, "tools/call requires non-empty tool name")
	}
	tool, ok := s.toolByKey[params.Name]
	if !ok {
		s.backend.AuditToolCall(params.Name, true, false, "denied", "unknown tool")
		return errorResponse(req.ID, codeInvalidParams, fmt.Sprintf("unknown tool: %s", sanitizeText(params.Name)))
	}
	if !tool.ReadOnly && !s.allowWrite {
		s.backend.AuditToolCall(tool.Name, false, false, "denied", "write tools disabled in read-only mode")
		return errorResponse(req.ID, codeInvalidParams, "write tools are disabled in read-only mode (enable --allow-write)")
	}
	args, err := decodeArgs(params.Arguments)
	if err != nil {
		s.backend.AuditToolCall(tool.Name, tool.ReadOnly, false, "denied", "invalid arguments")
		return errorResponse(req.ID, codeInvalidParams, err.Error())
	}
	if tool.Validate != nil {
		if verr := tool.Validate(args); verr != nil {
			s.backend.AuditToolCall(tool.Name, tool.ReadOnly, false, "denied", sanitizeText(verr.Error()))
			return errorResponse(req.ID, codeInvalidParams, sanitizeText(verr.Error()))
		}
	}

	callCtx, cancel := context.WithTimeout(ctx, s.toolTimeout)
	defer cancel()

	res, err := tool.Invoke(callCtx, s.backend, args)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			const msg = "tool execution timed out"
			s.backend.AuditToolCall(tool.Name, tool.ReadOnly, true, "timeout", msg)
			return toolErrorResult(req.ID, msg)
		}
		if errors.Is(err, context.Canceled) || errors.Is(callCtx.Err(), context.Canceled) {
			const msg = "tool execution canceled"
			s.backend.AuditToolCall(tool.Name, tool.ReadOnly, true, "canceled", msg)
			return toolErrorResult(req.ID, msg)
		}
		msg := sanitizeText(err.Error())
		s.backend.AuditToolCall(tool.Name, tool.ReadOnly, true, "error", msg)
		return toolErrorResult(req.ID, msg)
	}

	text, merr := marshalResultJSON(res)
	if merr != nil {
		msg := sanitizeText(merr.Error())
		s.backend.AuditToolCall(tool.Name, tool.ReadOnly, true, "error", msg)
		return toolErrorResult(req.ID, msg)
	}
	text, truncated := truncateOutput(text, MaxOutputBytes)
	auditResult := "ok"
	auditDetail := "completed"
	if truncated {
		auditResult = "truncated"
		auditDetail = "output truncated to MaxOutputBytes"
	}
	s.backend.AuditToolCall(tool.Name, tool.ReadOnly, true, auditResult, auditDetail)

	return resultResponse(req.ID, map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"isError": false,
	})
}

func (s *Server) handleResourcesList(id json.RawMessage) *rpcResponse {
	items := make([]map[string]any, 0, len(s.resources))
	for _, res := range s.resources {
		items = append(items, map[string]any{
			"uri":         res.URI,
			"name":        res.Name,
			"description": res.Description,
			"mimeType":    res.MimeType,
		})
	}
	return resultResponse(id, map[string]any{"resources": items})
}

func (s *Server) handleResourcesRead(ctx context.Context, req rpcRequest) *rpcResponse {
	if s.backend == nil {
		return errorResponse(req.ID, codeInternalError, "backend unavailable")
	}
	var params struct {
		URI string `json:"uri"`
	}
	if len(req.Params) == 0 || json.Unmarshal(req.Params, &params) != nil || strings.TrimSpace(params.URI) == "" {
		return errorResponse(req.ID, codeInvalidParams, "resources/read requires non-empty uri")
	}
	res, ok := s.resByURI[params.URI]
	if !ok {
		return errorResponse(req.ID, codeNotInitialized, fmt.Sprintf("resource not found: %s", sanitizeText(params.URI)))
	}
	callCtx, cancel := context.WithTimeout(ctx, s.toolTimeout)
	defer cancel()

	text, err := res.Read(callCtx, s.backend)
	if err != nil {
		return errorResponse(req.ID, codeInternalError, sanitizeText(err.Error()))
	}
	text, _ = truncateOutput(text, MaxOutputBytes)
	return resultResponse(req.ID, map[string]any{
		"contents": []map[string]any{
			{
				"uri":      res.URI,
				"mimeType": res.MimeType,
				"text":     text,
			},
		},
	})
}

func (s *Server) writeJSON(w io.Writer, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal mcp response: %w", err)
	}
	data = append(data, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if _, werr := w.Write(data); werr != nil {
		return fmt.Errorf("write mcp response: %w", werr)
	}
	return nil
}

func (s *Server) logErr(msg string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, _ = io.WriteString(s.stderr, "litehttpd-mcp: "+sanitizeText(msg)+"\n") //nolint:errcheck // best-effort stderr diagnostic
}

func readBoundedLine(br *bufio.Reader, maxBytes int) (line []byte, tooLong, eof bool, err error) {
	for {
		frag, rerr := br.ReadSlice('\n')
		if tooLong {
			if rerr == nil {
				return nil, true, false, nil
			}
			if errors.Is(rerr, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(rerr, io.EOF) {
				return nil, true, true, nil
			}
			return nil, true, false, rerr
		}
		if len(line)+len(frag) > maxBytes {
			trimmedFrag := trimLineEnding(frag)
			if len(line)+len(trimmedFrag) > maxBytes {
				tooLong = true
				line = nil
				if rerr == nil {
					return nil, true, false, nil
				}
				if errors.Is(rerr, bufio.ErrBufferFull) {
					continue
				}
				if errors.Is(rerr, io.EOF) {
					return nil, true, true, nil
				}
				return nil, true, false, rerr
			}
		}
		line = append(line, frag...)
		if rerr == nil {
			return trimLineEnding(line), false, false, nil
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			if len(line) == 0 {
				return nil, false, true, nil
			}
			return trimLineEnding(line), false, true, nil
		}
		return nil, false, false, rerr
	}
}

func trimLineEnding(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}

func negotiateProtocol(requested string) string {
	for _, v := range SupportedProtocolVersions {
		if v == requested {
			return v
		}
	}
	return latestProtocolVersion
}

func decodeArgs(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	if trimmed[0] != '{' {
		return nil, errors.New("tool arguments must be a JSON object")
	}
	var args map[string]any
	if err := json.Unmarshal(trimmed, &args); err != nil {
		return nil, errors.New("malformed tool arguments JSON")
	}
	if args == nil {
		return map[string]any{}, nil
	}
	return args, nil
}

func marshalResultJSON(val any) (string, error) {
	data, err := json.Marshal(val)
	if err != nil {
		return "", fmt.Errorf("marshal tool result: %w", err)
	}
	return string(data), nil
}

func truncateOutput(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	marker := fmt.Sprintf("\n...[truncated: output exceeded %d bytes]", maxBytes)
	limit := maxBytes - len(marker)
	if limit <= 0 {
		return marker[:maxBytes], true
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + marker, true
}

func sanitizeText(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), maxSanitizedErrBytes))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		if b.Len() >= maxSanitizedErrBytes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func isValidID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	switch trimmed[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'n':
		return json.Valid(trimmed)
	default:
		return false
	}
}

func canonicalID(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(bytes.TrimSpace(raw))
	}
	return buf.String()
}

func nullID() json.RawMessage {
	return json.RawMessage("null")
}

func resultResponse(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
}

func errorResponse(id json.RawMessage, code int, message string) *rpcResponse {
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &rpcError{
			Code:    code,
			Message: message,
		},
	}
}

func toolErrorResult(id json.RawMessage, message string) *rpcResponse {
	return resultResponse(id, map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": message},
		},
		"isError": true,
	})
}
