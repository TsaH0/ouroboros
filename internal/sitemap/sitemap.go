// Package sitemap builds the Target site map passively: a Host → path
// segment tree from observed traffic, recon-discovered URLs (shown as not yet
// requested) and finding counts.
package sitemap

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/TsaH0/ouroboros/internal/model"
)

// Node is a host (depth 0) or a path segment.
type Node struct {
	Name       string
	Key        string // "scheme://host/path" identity used for expansion state
	Children   map[string]*Node
	Methods    map[string]int
	Statuses   map[int]int
	Params     map[string]bool
	Flows      int
	LastFlowID string
	Requested  bool // false = discovered (recon) but never requested
	Issues     int
	Scope      model.ScopeStatus
}

func newNode(name, key string) *Node {
	return &Node{Name: name, Key: key, Children: map[string]*Node{}, Methods: map[string]int{},
		Statuses: map[int]int{}, Params: map[string]bool{}}
}

// Tree is safe for concurrent use.
type Tree struct {
	mu    sync.RWMutex
	hosts map[string]*Node
	gen   uint64
}

func New() *Tree { return &Tree{hosts: map[string]*Node{}} }

// Generation increases on every change (cheap change detection for the UI).
func (t *Tree) Generation() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.gen
}

// maxSegments bounds path depth so a pathological URL cannot build a deep tree.
const maxSegments = 32

func (t *Tree) walk(u *url.URL, create bool) []*Node {
	host := strings.ToLower(u.Host)
	switch u.Scheme { // a default port does not make another host
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	hostKey := strings.ToLower(u.Scheme) + "://" + host
	h, ok := t.hosts[hostKey]
	if !ok {
		if !create {
			return nil
		}
		h = newNode(host, hostKey)
		t.hosts[hostKey] = h
	}
	chain := []*Node{h}
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	if len(segs) > maxSegments {
		segs = segs[:maxSegments]
	}
	cur, key := h, hostKey
	for _, s := range segs {
		if s == "" {
			continue
		}
		key += "/" + s
		n, ok := cur.Children[s]
		if !ok {
			if !create {
				return nil
			}
			n = newNode(s, key)
			cur.Children[s] = n
		}
		chain = append(chain, n)
		cur = n
	}
	return chain
}

// AddFlow records a completed flow.
func (t *Tree) AddFlow(f *model.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == "" {
		return
	}
	u, err := url.Parse(f.Request.URL)
	if err != nil || u.Host == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	chain := t.walk(u, true)
	for _, n := range chain {
		n.Requested = true
		if f.ScopeStatus != "" {
			n.Scope = f.ScopeStatus
		}
	}
	leaf := chain[len(chain)-1]
	leaf.Flows++
	leaf.LastFlowID = f.ID
	leaf.Methods[f.Request.Method]++
	if f.Response != nil {
		leaf.Statuses[f.Response.StatusCode]++
	}
	for _, p := range ParamNames(u, f.Request) {
		leaf.Params[p] = true
	}
	chain[0].Flows++
	t.gen++
}

// AddDiscovered records a URL learned without requesting it (recon).
func (t *Tree) AddDiscovered(raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	chain := t.walk(u, true)
	leaf := chain[len(chain)-1]
	for name := range u.Query() {
		leaf.Params[name] = true
	}
	t.gen++
}

// AddIssue increments the issue count along the finding's URL path.
func (t *Tree) AddIssue(rawURL string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, n := range t.walk(u, true) {
		n.Issues++
	}
	t.gen++
}

// Clear empties the tree.
func (t *Tree) Clear() {
	t.mu.Lock()
	t.hosts = map[string]*Node{}
	t.gen++
	t.mu.Unlock()
}

// ParamNames lists query, form and top-level JSON parameter names.
func ParamNames(u *url.URL, req *model.Message) []string {
	set := map[string]bool{}
	for k := range u.Query() {
		set[k] = true
	}
	if req != nil && len(req.Body) > 0 {
		ct := model.MIMEOf(req.Headers)
		switch {
		case ct == "application/x-www-form-urlencoded":
			if v, err := url.ParseQuery(string(req.DecodedBody())); err == nil {
				for k := range v {
					set[k] = true
				}
			}
		case strings.Contains(ct, "json"):
			var m map[string]any
			if json.Unmarshal(req.DecodedBody(), &m) == nil {
				for k := range m {
					set[k] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Row is one visible line of the flattened tree.
type Row struct {
	Key         string
	Depth       int
	Label       string
	HasChildren bool
	Expanded    bool
	Flows       int
	Methods     []string
	Statuses    []int
	Params      []string
	Requested   bool
	Issues      int
	Scope       model.ScopeStatus
	LastFlowID  string
}

// Flatten returns the visible rows given the set of expanded keys. Hosts
// sort alphabetically; children list directories before leaves.
func (t *Tree) Flatten(expanded map[string]bool, filter string) []Row {
	t.mu.RLock()
	defer t.mu.RUnlock()
	filter = strings.ToLower(filter)
	keys := make([]string, 0, len(t.hosts))
	for k := range t.hosts {
		if filter == "" || strings.Contains(k, filter) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var rows []Row
	var visit func(n *Node, depth int)
	visit = func(n *Node, depth int) {
		r := Row{Key: n.Key, Depth: depth, Label: n.Name, HasChildren: len(n.Children) > 0,
			Expanded: expanded[n.Key], Flows: n.Flows, Requested: n.Requested, Issues: n.Issues,
			Scope: n.Scope, LastFlowID: n.LastFlowID}
		for m := range n.Methods {
			r.Methods = append(r.Methods, m)
		}
		sort.Strings(r.Methods)
		for s := range n.Statuses {
			r.Statuses = append(r.Statuses, s)
		}
		sort.Ints(r.Statuses)
		for p := range n.Params {
			r.Params = append(r.Params, p)
		}
		sort.Strings(r.Params)
		if depth == 0 {
			r.Label = n.Key
		}
		rows = append(rows, r)
		if !r.Expanded {
			return
		}
		names := make([]string, 0, len(n.Children))
		for k := range n.Children {
			names = append(names, k)
		}
		sort.Slice(names, func(i, j int) bool {
			ci, cj := n.Children[names[i]], n.Children[names[j]]
			if (len(ci.Children) > 0) != (len(cj.Children) > 0) {
				return len(ci.Children) > 0
			}
			return names[i] < names[j]
		})
		for _, name := range names {
			visit(n.Children[name], depth+1)
		}
	}
	for _, k := range keys {
		visit(t.hosts[k], 0)
	}
	return rows
}

// Endpoints lists every requested-or-discovered leaf URL path for a host key
// prefix (used by "unvisited endpoints" views and exports).
func (t *Tree) Endpoints() []Row {
	all := map[string]bool{}
	t.mu.RLock()
	var collect func(n *Node)
	collect = func(n *Node) {
		all[n.Key] = true
		for _, c := range n.Children {
			collect(c)
		}
	}
	for _, h := range t.hosts {
		collect(h)
	}
	t.mu.RUnlock()
	var out []Row
	for _, r := range t.Flatten(all, "") {
		if !r.HasChildren || r.Flows > 0 {
			out = append(out, r)
		}
	}
	return out
}
