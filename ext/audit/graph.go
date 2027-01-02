package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

func payloadMap(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func firstString(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				return s
			}
		case float64:
			return fmt.Sprintf("%g", t)
		case bool:
			if t {
				return "true"
			}
			return "false"
		}
	}
	return ""
}

var titleKeys = []string{
	"title", "name", "intent", "fact", "finding", "vuln_class", "vulnclass",
	"summary", "description", "content", "text", "target",
}

// ExtractTitle returns a human-readable title from a node payload.
func ExtractTitle(n Node) string {
	m := payloadMap(n.Payload)
	if s := firstString(m, titleKeys...); s != "" {
		if len(s) > 240 {
			s = s[:240]
		}
		return s
	}
	return fmt.Sprintf("%s#%d", n.Kind, n.ID)
}

// ExtractSummary returns a short secondary text from an intent/fact/finding payload.
func ExtractSummary(n Node) string {
	m := payloadMap(n.Payload)
	s := firstString(m, "summary", "description", "content", "text", "target", "endpoint")
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}

// BuildTimeline orders intents/facts/findings/hints by creation time then id.
func BuildTimeline(nodes []Node) []TimelineEntry {
	type item struct {
		n Node
	}
	items := make([]item, 0, len(nodes))
	for _, n := range nodes {
		switch n.Kind {
		case "intent", "fact", "finding", "hint":
			items = append(items, item{n: n})
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].n, items[j].n
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return a.ID < b.ID
	})
	out := make([]TimelineEntry, 0, len(items))
	for i, it := range items {
		n := it.n
		out = append(out, TimelineEntry{
			Order:   i + 1,
			NodeID:  n.ID,
			Kind:    n.Kind,
			State:   n.State,
			At:      n.CreatedAt,
			Title:   ExtractTitle(n),
			Summary: ExtractSummary(n),
			Payload: n.Payload,
		})
	}
	return out
}

// BuildExport assembles the full export structure.
func BuildExport(taskID int64, meta GraphMeta, nodes []Node, edges []Edge) Export {
	if nodes == nil {
		nodes = []Node{}
	}
	if edges == nil {
		edges = []Edge{}
	}
	subject := fmt.Sprintf("exploration:%d", meta.ID)
	if taskID > 0 {
		subject = fmt.Sprintf("task:%d", taskID)
	}
	exp := Export{
		GeneratedAt:   time.Now().UTC(),
		Subject:       subject,
		TaskID:        taskID,
		ExplorationID: meta.ID,
		Goal:          meta.Goal,
		Description:   meta.Description,
		Status:        meta.Status,
		Nodes:         nodes,
		Edges:         edges,
		Timeline:      BuildTimeline(nodes),
	}
	exp.Stats.Nodes = len(nodes)
	exp.Stats.Edges = len(edges)
	for _, n := range nodes {
		switch n.Kind {
		case "intent":
			exp.Stats.Intents++
		case "fact":
			exp.Stats.Facts++
		case "finding":
			exp.Stats.Findings++
			if n.State == "confirmed" {
				exp.Stats.ConfirmedFindings++
			}
		case "hint":
			exp.Stats.Hints++
		}
	}
	return exp
}

func dotEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// FormatDOT renders an export as a Graphviz digraph.
func FormatDOT(exp Export) string {
	var b strings.Builder
	b.WriteString("digraph artex_exploration {\n")
	b.WriteString("  rankdir=LR;\n")
	b.WriteString("  graph [label=\"")
	b.WriteString(dotEscape(fmt.Sprintf("%s — %s", exp.Subject, exp.Goal)))
	b.WriteString("\", labelloc=t];\n")
	b.WriteString("  node [shape=box, style=\"rounded\", fontname=\"Helvetica\"];\n")
	b.WriteString("  edge [fontname=\"Helvetica\", fontsize=9];\n")
	for _, n := range exp.Nodes {
		label := fmt.Sprintf("%s\\n[%s] %s", n.Kind, n.State, ExtractTitle(n))
		attrs := fmt.Sprintf("label=\"%s\"", dotEscape(label))
		switch n.Kind {
		case "finding":
			attrs += ", shape=octagon, color=\"#b91c1c\""
		case "intent":
			attrs += ", color=\"#1d4ed8\""
		case "fact":
			attrs += ", color=\"#047857\""
		case "hint":
			attrs += ", shape=note, color=\"#92400e\""
		}
		fmt.Fprintf(&b, "  n%d [%s];\n", n.ID, attrs)
	}
	for _, e := range exp.Edges {
		fmt.Fprintf(&b, "  n%d -> n%d [label=\"%s\"];\n", e.SrcID, e.DstID, dotEscape(e.Rel))
	}
	b.WriteString("}\n")
	return b.String()
}

func nodeIdentity(n Node) string {
	m := payloadMap(n.Payload)
	if s := firstString(m, "key", "slug", "id", "title", "name", "intent", "fact", "finding", "summary", "description", "target", "content", "vulnclass", "vuln_class"); s != "" {
		if len(s) > 200 {
			s = s[:200]
		}
		return n.Kind + ":" + s
	}
	sum := sha256.Sum256(n.Payload)
	return n.Kind + ":h:" + hex.EncodeToString(sum[:6])
}

func assignNodeKeys(nodes []Node) map[int64]string {
	sorted := append([]Node(nil), nodes...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	seen := map[string]int{}
	out := make(map[int64]string, len(nodes))
	for _, n := range sorted {
		base := nodeIdentity(n)
		seen[base]++
		key := base
		if seen[base] > 1 {
			key = fmt.Sprintf("%s#%d", base, seen[base])
		}
		out[n.ID] = key
	}
	return out
}

func summaryOf(n Node, key string) NodeSummary {
	return NodeSummary{
		Key: key, ID: n.ID, Kind: n.Kind, State: n.State,
		Title: ExtractTitle(n), Priority: n.Priority,
	}
}

func payloadEqual(a, b json.RawMessage) bool {
	var av, bv any
	if err := json.Unmarshal(a, &av); err != nil {
		return string(a) == string(b)
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		return string(a) == string(b)
	}
	aj, _ := json.Marshal(av)
	bj, _ := json.Marshal(bv)
	return string(aj) == string(bj)
}

func edgeSet(edges []Edge, keys map[int64]string) map[EdgeSummary]bool {
	out := map[EdgeSummary]bool{}
	for _, e := range edges {
		src, ok1 := keys[e.SrcID]
		dst, ok2 := keys[e.DstID]
		if !ok1 || !ok2 {
			continue
		}
		out[EdgeSummary{Src: src, Rel: e.Rel, Dst: dst}] = true
	}
	return out
}

// DiffGraphs compares two exported graphs by stable node identity.
func DiffGraphs(a, b Export) DiffResult {
	res := DiffResult{
		A:     DiffSide{TaskID: a.TaskID, ExplorationID: a.ExplorationID, Goal: a.Goal, Status: a.Status},
		B:     DiffSide{TaskID: b.TaskID, ExplorationID: b.ExplorationID, Goal: b.Goal, Status: b.Status},
		Added: []NodeSummary{}, Removed: []NodeSummary{}, Changed: []NodeChange{},
		EdgesAdded: []EdgeSummary{}, EdgesRemoved: []EdgeSummary{},
	}
	aKeys := assignNodeKeys(a.Nodes)
	bKeys := assignNodeKeys(b.Nodes)
	aMap := map[string]Node{}
	for _, n := range a.Nodes {
		aMap[aKeys[n.ID]] = n
	}
	bMap := map[string]Node{}
	for _, n := range b.Nodes {
		bMap[bKeys[n.ID]] = n
	}
	bOrder := append([]Node(nil), b.Nodes...)
	sort.SliceStable(bOrder, func(i, j int) bool { return bOrder[i].ID < bOrder[j].ID })
	for _, n := range bOrder {
		key := bKeys[n.ID]
		old, ok := aMap[key]
		if !ok {
			res.Added = append(res.Added, summaryOf(n, key))
			continue
		}
		fields := []string{}
		if old.State != n.State {
			fields = append(fields, "state")
		}
		if old.Priority != n.Priority {
			fields = append(fields, "priority")
		}
		if old.Owner != n.Owner {
			fields = append(fields, "owner")
		}
		if old.Origin != n.Origin {
			fields = append(fields, "origin")
		}
		if !payloadEqual(old.Payload, n.Payload) {
			fields = append(fields, "payload")
		}
		if len(fields) > 0 {
			res.Changed = append(res.Changed, NodeChange{
				Key: key, Kind: n.Kind, Title: ExtractTitle(n),
				AState: old.State, BState: n.State,
				APriority: old.Priority, BPriority: n.Priority,
				ChangedFields: fields, A: old, B: n,
			})
		} else {
			res.Summary.Unchanged++
		}
	}
	aOrder := append([]Node(nil), a.Nodes...)
	sort.SliceStable(aOrder, func(i, j int) bool { return aOrder[i].ID < aOrder[j].ID })
	for _, n := range aOrder {
		key := aKeys[n.ID]
		if _, ok := bMap[key]; !ok {
			res.Removed = append(res.Removed, summaryOf(n, key))
		}
	}
	aEdges := edgeSet(a.Edges, aKeys)
	bEdges := edgeSet(b.Edges, bKeys)
	for e := range bEdges {
		if !aEdges[e] {
			res.EdgesAdded = append(res.EdgesAdded, e)
		} else {
			res.Summary.EdgesUnchanged++
		}
	}
	for e := range aEdges {
		if !bEdges[e] {
			res.EdgesRemoved = append(res.EdgesRemoved, e)
		}
	}
	sort.SliceStable(res.EdgesAdded, func(i, j int) bool {
		return fmt.Sprint(res.EdgesAdded[i]) < fmt.Sprint(res.EdgesAdded[j])
	})
	sort.SliceStable(res.EdgesRemoved, func(i, j int) bool {
		return fmt.Sprint(res.EdgesRemoved[i]) < fmt.Sprint(res.EdgesRemoved[j])
	})
	res.Summary.Added = len(res.Added)
	res.Summary.Removed = len(res.Removed)
	res.Summary.Changed = len(res.Changed)
	res.Summary.EdgesAdded = len(res.EdgesAdded)
	res.Summary.EdgesRemoved = len(res.EdgesRemoved)
	return res
}
