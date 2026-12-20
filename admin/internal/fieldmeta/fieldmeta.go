// Package fieldmeta defines the unified OpenLiteSpeed 1.9.6 and LiteHTTPD v3.1
// configuration field metadata catalog for honest, plain-language UI guidance.
package fieldmeta

import "strings"

// ConfigField describes a single native OLS or LiteHTTPD configuration key.
type ConfigField struct {
	Key            string   `json:"key"`
	Section        string   `json:"section"`
	LabelZH        string   `json:"label_zh"`
	LabelEN        string   `json:"label_en"`
	DescZH         string   `json:"desc_zh"`
	DescEN         string   `json:"desc_en"`
	Unit           string   `json:"unit,omitempty"`
	DefaultVal     string   `json:"default_val"`
	RecommendedVal string   `json:"recommended_val,omitempty"`
	Min            *int     `json:"min,omitempty"`
	Max            *int     `json:"max,omitempty"`
	Scope          []string `json:"scope"`
	RiskZH         string   `json:"risk_zh,omitempty"`
	RiskEN         string   `json:"risk_en,omitempty"`
	ConfigFile     string   `json:"config_file"`
	ReloadMode     string   `json:"reload_mode"`
}

// EffectiveField captures default, server, vhost, and resolved effective values.
type EffectiveField struct {
	Key       string `json:"key"`
	Default   string `json:"default"`
	ServerVal string `json:"server_val"`
	VHostVal  string `json:"vhost_val"`
	Effective string `json:"effective"`
	Source    string `json:"source"` // "vhost" | "server" | "default"
}

const (
	SectionGeneral     = "general"
	SectionCompression = "compression"
	SectionTuning      = "tuning"
	SectionQUIC        = "quic"
	SectionSecurity    = "security"
	SectionSSL         = "ssl"
	SectionProxy       = "proxy"
	SectionExtApp      = "extapp"
	SectionDefense     = "defense"

	ReloadGraceful      = "graceful_reload"
	ReloadPolicyInstant = "policy_epoch_instant"
)

func intPtr(v int) *int {
	p := v
	return &p
}

func cloneField(f ConfigField) ConfigField {
	cp := f
	if f.Scope != nil {
		cp.Scope = append([]string(nil), f.Scope...)
	}
	if f.Min != nil {
		cp.Min = intPtr(*f.Min)
	}
	if f.Max != nil {
		cp.Max = intPtr(*f.Max)
	}
	return cp
}

var (
	catalog = buildCatalog()
	index   = buildIndex(catalog)
)

func buildIndex(fields []ConfigField) map[string]ConfigField {
	idx := make(map[string]ConfigField, len(fields))
	for _, f := range fields {
		idx[strings.ToLower(f.Key)] = f
	}
	return idx
}

// All returns a defensive copy of every field in the knowledge base.
func All() []ConfigField {
	out := make([]ConfigField, len(catalog))
	for i, f := range catalog {
		out[i] = cloneField(f)
	}
	return out
}

// ByKey looks up a field by its native OLS/LiteHTTPD key (case-insensitive).
func ByKey(key string) (ConfigField, bool) {
	f, ok := index[strings.ToLower(strings.TrimSpace(key))]
	if !ok {
		return ConfigField{}, false
	}
	return cloneField(f), true
}

// BySection returns all fields belonging to a given section (case-insensitive).
func BySection(section string) []ConfigField {
	want := strings.ToLower(strings.TrimSpace(section))
	var out []ConfigField
	for _, f := range catalog {
		if f.Section == want {
			out = append(out, cloneField(f))
		}
	}
	return out
}

// EffectiveValue resolves the effective configuration value across vhost,
// server, and catalog default levels.
func EffectiveValue(key, serverVal, vhostVal string) EffectiveField {
	def := ""
	if f, ok := ByKey(key); ok {
		def = f.DefaultVal
	}
	sv := strings.TrimSpace(serverVal)
	vv := strings.TrimSpace(vhostVal)
	res := EffectiveField{
		Key:       key,
		Default:   def,
		ServerVal: sv,
		VHostVal:  vv,
	}
	switch {
	case vv != "":
		res.Effective = vv
		res.Source = "vhost"
	case sv != "":
		res.Effective = sv
		res.Source = "server"
	default:
		res.Effective = def
		res.Source = "default"
	}
	return res
}
