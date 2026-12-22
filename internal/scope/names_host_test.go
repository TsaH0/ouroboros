package scope

import (
	"net/url"
	"testing"
)

func TestNamesHostNeedsARuleForThatHost(t *testing.T) {
	inc := func(k RuleKind, m MatchMode, p string) Rule {
		return Rule{Kind: k, MatchMode: m, Pattern: p, Action: ActionInclude, Enabled: true}
	}
	exc := inc(RuleKindHost, MatchModeLiteral, "admin.shop.com")
	exc.Action = ActionExclude
	off := inc(RuleKindHost, MatchModeLiteral, "shop.com")
	off.Enabled = false
	all := inc(RuleKindHost, MatchModeWildcard, "*")
	for _, c := range []struct {
		name, url string
		rules     []Rule
		want      bool
	}{
		{"no rules", "https://shop.com/", nil, false},
		{"default wildcard", "https://shop.com/", []Rule{all}, false},
		{"regex for everything", "https://shop.com/", []Rule{inc(RuleKindHost, MatchModeRegex, ".+")}, false},
		{"whole TLD", "https://shop.com/", []Rule{inc(RuleKindHost, MatchModeWildcard, "*.com")}, false},
		{"whole public suffix", "https://shop.co.uk/", []Rule{inc(RuleKindHost, MatchModeWildcard, "*.co.uk")}, false},
		{"path only", "https://shop.com/api", []Rule{inc(RuleKindPath, MatchModeWildcard, "/api*")}, false},
		{"disabled", "https://shop.com/", []Rule{all, off}, false},
		{"literal", "https://shop.com/", []Rule{inc(RuleKindHost, MatchModeLiteral, "shop.com")}, true},
		{"literal behind the wildcard", "https://shop.com/", []Rule{all, inc(RuleKindHost, MatchModeLiteral, "shop.com")}, true},
		{"subdomains", "https://api.shop.com:8443/", []Rule{inc(RuleKindHost, MatchModeWildcard, "*.shop.com")}, true},
		{"excluded", "https://admin.shop.com/", []Rule{inc(RuleKindHost, MatchModeWildcard, "*.shop.com"), exc}, false},
		{"other host", "https://evil.com/", []Rule{all, inc(RuleKindHost, MatchModeLiteral, "shop.com")}, false},
		{"address", "http://127.0.0.1:9000/", []Rule{inc(RuleKindHost, MatchModeLiteral, "127.0.0.1")}, true},
		{"localhost", "http://localhost:9000/", []Rule{inc(RuleKindHost, MatchModeLiteral, "localhost")}, true},
		{"URL rule", "https://shop.com:8443/api/1", []Rule{inc(RuleKindURL, MatchModeWildcard, "https://shop.com:8443/api/*")}, true},
		{"URL rule for any host", "https://shop.com:8443/api/1", []Rule{inc(RuleKindURL, MatchModeWildcard, "https://*/api/*")}, false},
	} {
		m, err := NewMatcher(c.rules)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(c.url)
		if got := m.NamesHost(u); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
