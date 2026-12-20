package olsconf

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ListenerInfo summarizes an OLS listener block.
type ListenerInfo struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Secure  string   `json:"secure"`
	Maps    []string `json:"maps"`
}

// ListenerMapping represents a single `map <vhost> <domains>` directive in a listener.
type ListenerMapping struct {
	VHost   string `json:"vhost"`
	Domains string `json:"domains"`
}

// ListenerConfig represents a complete OLS `listener <name> {}` configuration.
type ListenerConfig struct {
	Name            string            `json:"name"`
	Address         string            `json:"address"`
	Secure          string            `json:"secure"`
	Notes           string            `json:"notes,omitempty"`
	Maps            []ListenerMapping `json:"maps"`
	KeyFile         string            `json:"key_file,omitempty"`
	CertFile        string            `json:"cert_file,omitempty"`
	CertChain       string            `json:"cert_chain,omitempty"`
	SSLProtocol     string            `json:"ssl_protocol,omitempty"`
	Ciphers         string            `json:"ciphers,omitempty"`
	EnableECDHE     string            `json:"enable_ecdhe,omitempty"`
	RenegProtection string            `json:"reneg_protection,omitempty"`
	EnableSpdy      string            `json:"enable_spdy,omitempty"`
	EnableOcsp      string            `json:"enable_ocsp,omitempty"`
}

// ListenerBinding assigns domain mappings for a virtualhost on a named listener.
type ListenerBinding struct {
	ListenerName string `json:"listener_name"`
	Domains      string `json:"domains"`
}

var sslProtocolBits = []struct {
	name string
	bit  int
}{
	{"SSLv3", 1},
	{"TLSv1.0", 2},
	{"TLSv1.1", 4},
	{"TLSv1.2", 8},
	{"TLSv1.3", 16},
}

// ParseSSLProtocolMask decodes an OLS sslProtocol integer bitmask into protocol names.
func ParseSSLProtocolMask(mask string) []string {
	n, err := strconv.Atoi(strings.TrimSpace(mask))
	if err != nil || n <= 0 {
		return nil
	}
	var out []string
	for _, p := range sslProtocolBits {
		if n&p.bit != 0 {
			out = append(out, p.name)
		}
	}
	return out
}

// BuildSSLProtocolMask encodes protocol names into an OLS sslProtocol decimal bitmask.
func BuildSSLProtocolMask(protocols []string) (string, error) {
	if len(protocols) == 0 {
		return "", fmt.Errorf("at least one SSL/TLS protocol is required")
	}
	mask := 0
	for _, raw := range protocols {
		norm := strings.ToUpper(strings.TrimSpace(raw))
		switch norm {
		case "SSLV3":
			mask |= 1
		case "TLSV1", "TLSV1.0":
			mask |= 2
		case "TLSV1.1":
			mask |= 4
		case "TLSV1.2":
			mask |= 8
		case "TLSV1.3":
			mask |= 16
		default:
			return "", fmt.Errorf("unsupported SSL/TLS protocol %q", raw)
		}
	}
	return strconv.Itoa(mask), nil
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

// ListListenerConfigs enumerates all listener blocks with mappings and TLS settings.
func (d *Document) ListListenerConfigs() []ListenerConfig {
	out := make([]ListenerConfig, 0)
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "listener") {
			continue
		}
		out = append(out, extractListenerConfig(n))
	}
	return out
}

// GetListenerConfig returns the full configuration for a named listener.
func (d *Document) GetListenerConfig(name string) (ListenerConfig, bool) {
	if strings.TrimSpace(name) == "" {
		return ListenerConfig{}, false
	}
	blk := d.FindBlock("listener", name)
	if blk == nil {
		return ListenerConfig{}, false
	}
	return extractListenerConfig(blk), true
}

func extractListenerConfig(n *Node) ListenerConfig {
	get := func(k string) string { v, _ := GetDirective(n.Children, k); return v }
	lc := ListenerConfig{
		Name:            n.Value,
		Address:         get("address"),
		Secure:          get("secure"),
		Notes:           get("notes"),
		Maps:            []ListenerMapping{},
		KeyFile:         get("keyFile"),
		CertFile:        get("certFile"),
		CertChain:       get("certChain"),
		SSLProtocol:     get("sslProtocol"),
		Ciphers:         get("ciphers"),
		EnableECDHE:     get("enableECDHE"),
		RenegProtection: get("renegProtection"),
		EnableSpdy:      get("enableSpdy"),
		EnableOcsp:      get("enableOcsp"),
	}
	for _, ch := range n.Children {
		if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "map") {
			vh, doms := splitKV(ch.Value)
			if vh != "" {
				lc.Maps = append(lc.Maps, ListenerMapping{VHost: vh, Domains: doms})
			}
		}
	}
	return lc
}

// UpsertListener creates or updates a listener block with address validation and duplicate detection.
// When cfg.Maps is nil on an update, existing map directives are preserved; when non-nil, maps are replaced.
func (d *Document) UpsertListener(cfg ListenerConfig) error {
	if !isSafeOLSName(cfg.Name) {
		return fmt.Errorf("invalid listener name %q", cfg.Name)
	}
	canonAddr, err := validateListenerAddress(cfg.Address)
	if err != nil {
		return err
	}
	if cfg.Secure != "" && cfg.Secure != "0" && cfg.Secure != "1" {
		return fmt.Errorf("invalid listener secure flag %q (must be 0 or 1)", cfg.Secure)
	}
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "listener") || strings.EqualFold(n.Value, cfg.Name) {
			continue
		}
		existingAddr, _ := GetDirective(n.Children, "address")
		if existingCanon, cerr := validateListenerAddress(existingAddr); cerr == nil && existingCanon == canonAddr {
			return fmt.Errorf("listener address %q conflicts with existing listener %q (%s)", cfg.Address, n.Value, existingAddr)
		}
	}
	for _, m := range cfg.Maps {
		if !isSafeOLSName(m.VHost) {
			return fmt.Errorf("invalid listener mapping vhost %q", m.VHost)
		}
		if err := ValidateDirectiveValue(m.Domains); err != nil {
			return err
		}
	}

	secure := cfg.Secure
	if secure == "" {
		secure = "0"
	}
	blk := ensureTopBlock(d, "listener", cfg.Name)
	if err := setBlockDirectives(blk, [][2]string{
		{"address", cfg.Address},
		{"secure", secure},
		{"notes", cfg.Notes},
		{"keyFile", cfg.KeyFile},
		{"certFile", cfg.CertFile},
		{"certChain", cfg.CertChain},
		{"sslProtocol", cfg.SSLProtocol},
		{"ciphers", cfg.Ciphers},
		{"enableECDHE", cfg.EnableECDHE},
		{"renegProtection", cfg.RenegProtection},
		{"enableSpdy", cfg.EnableSpdy},
		{"enableOcsp", cfg.EnableOcsp},
	}); err != nil {
		return err
	}
	if cfg.Maps != nil {
		kept := make([]*Node, 0, len(blk.Children)+len(cfg.Maps))
		for _, ch := range blk.Children {
			if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "map") {
				continue
			}
			kept = append(kept, ch)
		}
		for _, m := range cfg.Maps {
			val := strings.TrimSpace(m.VHost + " " + m.Domains)
			kept = append(kept, &Node{
				Kind:    NodeDirective,
				Indent:  "  ",
				Key:     "map",
				Value:   val,
				Raw:     "  map " + val + "\n",
				Newline: "\n",
			})
		}
		blk.Children = kept
		blk.Dirty = true
	}
	return nil
}

// DeleteListener removes a named listener block from the document.
func (d *Document) DeleteListener(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	return removeBlock(&d.Nodes, "listener", name)
}

// SetVHostListenerMappings replaces all listener map directives targeting vhostName across listeners.
// New mappings are inserted before any catch-all `*` map so domain-specific vhosts are never shadowed.
func (d *Document) SetVHostListenerMappings(vhostName string, bindings []ListenerBinding) error {
	if !isSafeOLSName(vhostName) {
		return fmt.Errorf("invalid vhost name %q", vhostName)
	}
	for _, b := range bindings {
		if strings.TrimSpace(b.ListenerName) == "" {
			return fmt.Errorf("listener name is required")
		}
		if d.FindBlock("listener", b.ListenerName) == nil {
			return fmt.Errorf("listener %q not found", b.ListenerName)
		}
		if strings.TrimSpace(b.Domains) == "" {
			return fmt.Errorf("domains required for listener %q", b.ListenerName)
		}
		if err := ValidateDirectiveValue(b.Domains); err != nil {
			return err
		}
	}

	// Remove existing mappings for vhostName from every listener.
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "listener") {
			continue
		}
		kept := make([]*Node, 0, len(n.Children))
		changed := false
		for _, ch := range n.Children {
			if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "map") {
				vk, _ := splitKV(ch.Value)
				if vk == vhostName {
					changed = true
					continue
				}
			}
			kept = append(kept, ch)
		}
		if changed {
			n.Children = kept
			n.Dirty = true
		}
	}

	for _, b := range bindings {
		listener := d.FindBlock("listener", b.ListenerName)
		insertListenerMap(listener, vhostName, strings.TrimSpace(b.Domains))
	}
	return nil
}

// EnsureListenerMap adds `map <vhost> <domains>` to a listener whose address matches
// the target port (e.g. "80" or "443"), creating the listener block if absent.
// New maps are inserted before any catch-all wildcard map (e.g. `map Example *`)
// so domain-specific vhosts are never shadowed. Unsafe inputs are rejected.
func (d *Document) EnsureListenerMap(listenerName, address, secure, vhostName, domains string) {
	_ = d.EnsureListenerMapChecked(listenerName, address, secure, vhostName, domains) //nolint:errcheck // void wrapper; prefer EnsureListenerMapChecked
}

// EnsureListenerMapChecked validates all inputs and adds `map <vhost> <domains>`
// to a listener matching the target port, creating the listener block if absent.
func (d *Document) EnsureListenerMapChecked(listenerName, address, secure, vhostName, domains string) error {
	listenerName = strings.TrimSpace(listenerName)
	address = strings.TrimSpace(address)
	secure = strings.TrimSpace(secure)
	vhostName = strings.TrimSpace(vhostName)
	domains = strings.TrimSpace(domains)
	if !isSafeOLSName(listenerName) {
		return fmt.Errorf("invalid listener name %q", listenerName)
	}
	if _, err := validateListenerAddress(address); err != nil {
		return err
	}
	if secure == "" {
		secure = "0"
	}
	if secure != "0" && secure != "1" {
		return fmt.Errorf("invalid listener secure flag %q (must be 0 or 1)", secure)
	}
	if !isSafeOLSName(vhostName) {
		return fmt.Errorf("invalid vhost name %q", vhostName)
	}
	if domains == "" {
		return fmt.Errorf("listener mapping domains are required for vhost %q", vhostName)
	}
	if err := ValidateDirectiveValue(domains); err != nil {
		return err
	}

	targetPort := ParsePort(address)
	var listener *Node
	nameTaken := false
	for _, n := range d.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "listener") {
			addr, _ := GetDirective(n.Children, "address")
			if targetPort > 0 && ParsePort(addr) == targetPort {
				listener = n
				break
			}
			if strings.EqualFold(strings.TrimSpace(n.Value), listenerName) {
				nameTaken = true
			}
		}
	}
	if listener == nil {
		if nameTaken {
			if targetPort > 0 {
				listenerName = fmt.Sprintf("%s_%d", listenerName, targetPort)
			} else {
				listenerName += "_alt"
			}
		}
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
		ensureLastNodeNewline(d.Nodes)
		d.Nodes = append(d.Nodes, listener)
	}
	insertListenerMap(listener, vhostName, domains)
	return nil
}

// EnsureListenerDefaultSSL populates fallback keyFile/certFile/certChain/sslProtocol
// on a secure listener matching targetPort when either keyFile or certFile is missing.
// OpenLiteSpeed requires listener-level fallback TLS files to initialize BoringSSL
// on the port even when individual virtual hosts define their own vhssl blocks.
func (d *Document) EnsureListenerDefaultSSL(targetPort int, certPath, keyPath string) error {
	if certPath == "" || keyPath == "" {
		return nil
	}
	if err := ValidateDirectiveValue(certPath); err != nil {
		return err
	}
	if err := ValidateDirectiveValue(keyPath); err != nil {
		return err
	}
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "listener") {
			continue
		}
		sec, _ := GetDirective(n.Children, "secure")
		if strings.TrimSpace(sec) != "1" {
			continue
		}
		addr, _ := GetDirective(n.Children, "address")
		if targetPort > 0 && ParsePort(addr) != targetPort {
			continue
		}
		existingKey, _ := GetDirective(n.Children, "keyFile")
		existingCert, _ := GetDirective(n.Children, "certFile")
		if strings.TrimSpace(existingKey) != "" && strings.TrimSpace(existingCert) != "" {
			return nil
		}
		if err := SetDirective(&n.Children, "  ", "keyFile", keyPath); err != nil {
			return err
		}
		if err := SetDirective(&n.Children, "  ", "certFile", certPath); err != nil {
			return err
		}
		if err := SetDirective(&n.Children, "  ", "certChain", "1"); err != nil {
			return err
		}
		if proto, _ := GetDirective(n.Children, "sslProtocol"); strings.TrimSpace(proto) == "" {
			if err := SetDirective(&n.Children, "  ", "sslProtocol", "24"); err != nil {
				return err
			}
		}
		n.Dirty = true
		return nil
	}
	return nil
}

func insertListenerMap(listener *Node, vhostName, domains string) {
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
		ensureLastNodeNewline(listener.Children)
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

func validateListenerAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("listener address is required")
	}
	if err := ValidateDirectiveValue(raw); err != nil {
		return "", err
	}
	host := ""
	portStr := ""
	if strings.HasPrefix(raw, "*:") {
		host = "*"
		portStr = raw[2:]
	} else {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", fmt.Errorf("invalid listener address %q: %w", raw, err)
		}
		host = h
		portStr = p
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid listener port in address %q", raw)
	}
	switch strings.ToUpper(strings.Trim(host, "[]")) {
	case "", "*", "0.0.0.0", "ANY":
		return net.JoinHostPort("0.0.0.0", strconv.Itoa(port)), nil
	case "::":
		return net.JoinHostPort("::", strconv.Itoa(port)), nil
	default:
		return net.JoinHostPort(strings.ToLower(strings.Trim(host, "[]")), strconv.Itoa(port)), nil
	}
}
