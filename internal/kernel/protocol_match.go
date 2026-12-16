package kernel

import "strings"

// ProtocolMatchPrefix marks a panel route match entry that matches on the
// application protocol the kernel sniffs from a connection's first bytes
// instead of on its destination, e.g. "protocol:bittorrent". The kernels turn
// on sniffing only when a route uses it.
const ProtocolMatchPrefix = "protocol:"

// ParseProtocolMatch reports whether a panel route match entry is a
// "protocol:" entry and returns the protocol name, trimmed and lowercased.
// The name is empty when the entry has nothing after the prefix.
func ParseProtocolMatch(item string) (string, bool) {
	item = strings.TrimSpace(item)
	if len(item) < len(ProtocolMatchPrefix) || !strings.EqualFold(item[:len(ProtocolMatchPrefix)], ProtocolMatchPrefix) {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(item[len(ProtocolMatchPrefix):])), true
}

// HasRuleKey reports whether any rule in a kernel-native rule list sets key.
// rules is the list as the config builders leave it: []map[string]any, or
// []any after a custom config merge.
func HasRuleKey(rules any, key string) bool {
	found := false
	EachRule(rules, func(rule map[string]any) {
		if _, ok := rule[key]; ok {
			found = true
		}
	})
	return found
}

// EachRule calls fn for every object in a kernel-native rule list.
func EachRule(rules any, fn func(map[string]any)) {
	switch list := rules.(type) {
	case []map[string]any:
		for _, rule := range list {
			fn(rule)
		}
	case []any:
		for _, item := range list {
			if rule, ok := item.(map[string]any); ok {
				fn(rule)
			}
		}
	}
}

// RuleStrings returns a rule field as strings: a single string, or a list of
// strings (other list items are skipped).
func RuleStrings(value any) []string {
	switch v := value.(type) {
	case string:
		return []string{v}
	case []string:
		return v
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
