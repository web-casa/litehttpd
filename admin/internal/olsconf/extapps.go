package olsconf

import (
	"fmt"
	"strconv"
	"strings"
)

// ExtProcessor summarizes an OLS `extprocessor <name> {}` block.
type ExtProcessor struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Address       string   `json:"address"`
	MaxConns      string   `json:"max_conns"`
	Instances     string   `json:"instances"`
	PersistConn   string   `json:"persist_conn"`
	Backlog       string   `json:"backlog"`
	ChildrenEnv   string   `json:"php_lsapi_children"`
	RespBuffer    string   `json:"resp_buffer,omitempty"`
	InitTimeout   string   `json:"init_timeout,omitempty"`
	RetryTimeout  string   `json:"retry_timeout,omitempty"`
	AutoStart     string   `json:"auto_start,omitempty"`
	Path          string   `json:"path,omitempty"`
	Env           []string `json:"env,omitempty"`
	Workers       string   `json:"workers,omitempty"`
	MemSoftLimit  string   `json:"mem_soft_limit,omitempty"`
	MemHardLimit  string   `json:"mem_hard_limit,omitempty"`
	ProcSoftLimit string   `json:"proc_soft_limit,omitempty"`
	ProcHardLimit string   `json:"proc_hard_limit,omitempty"`
}

// ScriptHandler represents an `add <type>:<handler> <suffix>` entry inside `scripthandler {}`.
type ScriptHandler struct {
	Suffix  string `json:"suffix"`
	Type    string `json:"type"`
	Handler string `json:"handler"`
}

var validExtProcessorTypes = map[string]bool{
	"lsapi":        true,
	"proxy":        true,
	"loadbalancer": true,
	"fcgi":         true,
	"appserver":    true,
	"cgi":          true,
}

// ListExtProcessors enumerates all extprocessor blocks in the document.
func (d *Document) ListExtProcessors() []ExtProcessor {
	return listExtProcessorsInNodes(d.Nodes)
}

func listExtProcessorsInNodes(nodes []*Node) []ExtProcessor {
	var out []ExtProcessor
	for _, n := range nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "extprocessor") {
			continue
		}
		get := func(k string) string { v, _ := GetDirective(n.Children, k); return v }
		ep := ExtProcessor{
			Name:          n.Value,
			Type:          get("type"),
			Address:       get("address"),
			MaxConns:      get("maxConns"),
			Instances:     get("instances"),
			PersistConn:   get("persistConn"),
			Backlog:       get("backlog"),
			RespBuffer:    get("respBuffer"),
			InitTimeout:   get("initTimeout"),
			RetryTimeout:  get("retryTimeout"),
			AutoStart:     get("autoStart"),
			Path:          get("path"),
			Workers:       get("workers"),
			MemSoftLimit:  get("memSoftLimit"),
			MemHardLimit:  get("memHardLimit"),
			ProcSoftLimit: get("procSoftLimit"),
			ProcHardLimit: get("procHardLimit"),
		}
		for _, ch := range n.Children {
			if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "env") {
				ep.Env = append(ep.Env, ch.Value)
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
	if !isSafeOLSName(ep.Name) {
		return fmt.Errorf("invalid extprocessor name %q", ep.Name)
	}
	if ep.Type != "" && !validExtProcessorTypes[strings.ToLower(strings.TrimSpace(ep.Type))] {
		return fmt.Errorf("invalid extprocessor type %q", ep.Type)
	}
	if err := validateBacklog(ep.Backlog); err != nil {
		return err
	}
	blk := d.FindBlock("extprocessor", ep.Name)
	if blk == nil {
		return fmt.Errorf("extprocessor %q not found", ep.Name)
	}
	return applyExtProcessorToBlock(blk, ep, false)
}

// UpsertExtProcessor validates and creates or updates an extprocessor block in httpd_config.conf.
func (d *Document) UpsertExtProcessor(ep ExtProcessor) error {
	return upsertExtProcessorInNodes(&d.Nodes, ep)
}

// DeleteExtProcessor removes a named extprocessor block from the document.
func (d *Document) DeleteExtProcessor(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	return removeBlock(&d.Nodes, "extprocessor", name)
}

func upsertExtProcessorInNodes(nodes *[]*Node, ep ExtProcessor) error {
	if !isSafeOLSName(ep.Name) {
		return fmt.Errorf("invalid extprocessor name %q", ep.Name)
	}
	if ep.Type != "" && !validExtProcessorTypes[strings.ToLower(strings.TrimSpace(ep.Type))] {
		return fmt.Errorf("invalid extprocessor type %q", ep.Type)
	}
	if err := validateBacklog(ep.Backlog); err != nil {
		return err
	}
	var blk *Node
	for _, n := range *nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "extprocessor") && strings.EqualFold(n.Value, ep.Name) {
			blk = n
			break
		}
	}
	if blk == nil {
		if ep.Type == "" {
			return fmt.Errorf("extprocessor %q requires a type", ep.Name)
		}
		blk = &Node{
			Kind:      NodeBlock,
			Key:       "extprocessor",
			Value:     ep.Name,
			OpenLine:  fmt.Sprintf("\nextprocessor %s {\n", ep.Name),
			CloseLine: "}\n",
			Newline:   "\n",
		}
		ensureLastNodeNewline(*nodes)
		*nodes = append(*nodes, blk)
	}
	return applyExtProcessorToBlock(blk, ep, true)
}

func validateBacklog(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid extprocessor backlog %q: must be integer 0..100", raw)
	}
	if n < 0 || n > 100 {
		return fmt.Errorf("extprocessor backlog %d exceeds OLS safe limit (0..100)", n)
	}
	return nil
}

func applyExtProcessorToBlock(blk *Node, ep ExtProcessor, includeTypeAndAddr bool) error {
	if includeTypeAndAddr {
		if err := setBlockDirectives(blk, [][2]string{
			{"type", strings.ToLower(strings.TrimSpace(ep.Type))},
			{"address", ep.Address},
		}); err != nil {
			return err
		}
	}
	if err := setBlockDirectives(blk, [][2]string{
		{"maxConns", ep.MaxConns},
		{"instances", ep.Instances},
		{"persistConn", ep.PersistConn},
		{"backlog", ep.Backlog},
		{"respBuffer", ep.RespBuffer},
		{"initTimeout", ep.InitTimeout},
		{"retryTimeout", ep.RetryTimeout},
		{"autoStart", ep.AutoStart},
		{"path", ep.Path},
		{"workers", ep.Workers},
		{"memSoftLimit", ep.MemSoftLimit},
		{"memHardLimit", ep.MemHardLimit},
		{"procSoftLimit", ep.ProcSoftLimit},
		{"procHardLimit", ep.ProcHardLimit},
	}); err != nil {
		return err
	}
	return applyExtProcessorEnv(blk, ep.Env, ep.ChildrenEnv)
}

func applyExtProcessorEnv(blk *Node, envs []string, childrenEnv string) error {
	if envs != nil {
		for _, e := range envs {
			if err := ValidateDirectiveValue(e); err != nil {
				return err
			}
		}
		kept := make([]*Node, 0, len(blk.Children)+len(envs)+1)
		for _, ch := range blk.Children {
			if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "env") {
				continue
			}
			kept = append(kept, ch)
		}
		hasChildren := false
		for _, e := range envs {
			if strings.HasPrefix(e, "PHP_LSAPI_CHILDREN=") {
				hasChildren = true
			}
			kept = append(kept, &Node{
				Kind:    NodeDirective,
				Indent:  "  ",
				Key:     "env",
				Value:   e,
				Raw:     "  env " + e + "\n",
				Newline: "\n",
			})
		}
		if childrenEnv != "" && !hasChildren {
			if err := ValidateDirectiveValue(childrenEnv); err != nil {
				return err
			}
			kept = append(kept, &Node{
				Kind:    NodeDirective,
				Indent:  "  ",
				Key:     "env",
				Value:   "PHP_LSAPI_CHILDREN=" + childrenEnv,
				Raw:     "  env PHP_LSAPI_CHILDREN=" + childrenEnv + "\n",
				Newline: "\n",
			})
		}
		blk.Children = kept
		blk.Dirty = true
		return nil
	}
	if childrenEnv == "" {
		return nil
	}
	if err := ValidateDirectiveValue(childrenEnv); err != nil {
		return err
	}
	for _, ch := range blk.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "env") || !strings.HasPrefix(ch.Value, "PHP_LSAPI_CHILDREN=") {
			continue
		}
		nl := ch.Newline
		if nl == "" {
			nl = "\n"
		}
		ch.Value = "PHP_LSAPI_CHILDREN=" + childrenEnv
		ch.Raw = ch.Indent + ch.Key + computePadding(ch.Key, ch.Indent, ch.Raw) + ch.Value + nl
		blk.Dirty = true
		return nil
	}
	ensureLastNodeNewline(blk.Children)
	blk.Children = append(blk.Children, &Node{
		Kind:    NodeDirective,
		Indent:  "  ",
		Key:     "env",
		Value:   "PHP_LSAPI_CHILDREN=" + childrenEnv,
		Raw:     "  env PHP_LSAPI_CHILDREN=" + childrenEnv + "\n",
		Newline: "\n",
	})
	blk.Dirty = true
	return nil
}

// ListScriptHandlers enumerates all entries inside `scripthandler {}`.
func (d *Document) ListScriptHandlers() []ScriptHandler {
	return listScriptHandlersInNodes(d.Nodes)
}

// UpsertScriptHandler creates or updates an `add <type>:<handler> <suffix>` entry inside `scripthandler {}`.
func (d *Document) UpsertScriptHandler(sh ScriptHandler) error {
	return upsertScriptHandlerInNodes(&d.Nodes, sh)
}

// DeleteScriptHandler removes the entry matching suffix from `scripthandler {}`.
func (d *Document) DeleteScriptHandler(suffix string) bool {
	return deleteScriptHandlerInNodes(&d.Nodes, suffix)
}

func findScriptHandlerBlock(nodes []*Node) *Node {
	for _, n := range nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "scripthandler") {
			return n
		}
	}
	return nil
}

func listScriptHandlersInNodes(nodes []*Node) []ScriptHandler {
	blk := findScriptHandlerBlock(nodes)
	if blk == nil {
		return nil
	}
	out := make([]ScriptHandler, 0)
	for _, ch := range blk.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "add") {
			continue
		}
		spec, suffix := splitKV(ch.Value)
		if spec == "" || suffix == "" {
			continue
		}
		typ, handler, ok := strings.Cut(spec, ":")
		if !ok {
			handler = spec
			typ = ""
		}
		out = append(out, ScriptHandler{
			Suffix:  suffix,
			Type:    typ,
			Handler: handler,
		})
	}
	return out
}

func upsertScriptHandlerInNodes(nodes *[]*Node, sh ScriptHandler) error {
	suffix := strings.TrimSpace(sh.Suffix)
	typ := strings.ToLower(strings.TrimSpace(sh.Type))
	handler := strings.TrimSpace(sh.Handler)
	if suffix == "" {
		return fmt.Errorf("script handler suffix is required")
	}
	if !validExtProcessorTypes[typ] {
		return fmt.Errorf("invalid script handler type %q", sh.Type)
	}
	if !isSafeOLSName(handler) {
		return fmt.Errorf("invalid script handler target %q", sh.Handler)
	}
	if err := ValidateDirectiveValue(suffix); err != nil {
		return err
	}

	blk := findScriptHandlerBlock(*nodes)
	if blk == nil {
		blk = &Node{
			Kind:      NodeBlock,
			Key:       "scripthandler",
			OpenLine:  "\nscripthandler {\n",
			CloseLine: "}\n",
			Newline:   "\n",
		}
		ensureLastNodeNewline(*nodes)
		*nodes = append(*nodes, blk)
	}
	entryVal := typ + ":" + handler + " " + suffix
	for _, ch := range blk.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "add") {
			continue
		}
		_, existingSuffix := splitKV(ch.Value)
		if strings.EqualFold(existingSuffix, suffix) {
			nl := ch.Newline
			if nl == "" {
				nl = "\n"
			}
			ch.Value = entryVal
			ch.Raw = ch.Indent + ch.Key + computePadding(ch.Key, ch.Indent, ch.Raw) + entryVal + nl
			blk.Dirty = true
			return nil
		}
	}
	ensureLastNodeNewline(blk.Children)
	blk.Children = append(blk.Children, &Node{
		Kind:    NodeDirective,
		Indent:  "  ",
		Key:     "add",
		Value:   entryVal,
		Raw:     "  add " + entryVal + "\n",
		Newline: "\n",
	})
	blk.Dirty = true
	return nil
}

func deleteScriptHandlerInNodes(nodes *[]*Node, suffix string) bool {
	blk := findScriptHandlerBlock(*nodes)
	if blk == nil {
		return false
	}
	target := strings.TrimSpace(suffix)
	kept := make([]*Node, 0, len(blk.Children))
	removed := false
	for _, ch := range blk.Children {
		if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "add") {
			_, existingSuffix := splitKV(ch.Value)
			if strings.EqualFold(existingSuffix, target) {
				removed = true
				continue
			}
		}
		kept = append(kept, ch)
	}
	if removed {
		blk.Children = kept
		blk.Dirty = true
	}
	return removed
}
