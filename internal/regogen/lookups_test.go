// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package regogen

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// lookupPair is a lookup as a module's text shows it: the field whose value is
// looked up, "" for a literal, the field of the index it is looked up in, and
// how the text looks it up: a membership "in", or "unread" for a read that
// [moduleLookups] takes for no lookup.
type lookupPair struct{ item, index, how string }

func (p lookupPair) String() string {
	item := p.item
	if item == "" {
		item = "literal"
	}
	return item + " in " + p.index + " by " + p.how
}

// The parts of a module's text moduleLookups reads. A field of a record is
// input.<field>["<reference>"] or p.<field>["<reference>"] for a request and
// a pass of an iterate, input.<field>.<operand> or p.<field>.<operand> for
// the operation and the resource type, or p_<var>.<field> for a PIP. A value
// is a string literal, such a field, a variable, or a literal list or set.
const (
	fieldRefPattern = `(?:\b(?:input|p)\.(\w+)(?:\["[^"]*"\]|\.\w+)|\bp_\w+\.(\w+))`
	valuePattern    = `("[^"]*"|\b(?:input|p)\.\w+(?:\["[^"]*"\]|\.\w+)|\bp_\w+\.\w+|\w+|[\[{])`
)

var (
	fieldRef = regexp.MustCompile(fieldRefPattern)
	// binding matches a loop, some x in v or every x in v, and the
	// membership x in v, which looks x up where it is not a loop.
	binding     = regexp.MustCompile(`(\b(?:some|every)\s+(?:\w+,\s*)?)?` + valuePattern + ` in ` + valuePattern)
	compareCall = regexp.MustCompile(regexp.QuoteMeta(ListCompareDecl.Name) + `\([^\n]*?\)`)
	// referenceKey matches the text before the key that names a reference.
	referenceKey = regexp.MustCompile(`\b(?:input|p)\.\w+\[$`)
)

// lookupSite is where a module looks a value up: the reference of the index
// as the module writes it, and the line.
type lookupSite struct{ index, line string }

// moduleLookups returns the lookups the text of a module holds, each with the
// places that hold it. It reads every comparison of a value with a field of a
// record that is not a loop over it, x in <field>. A variable stands for the field its loop walks
// on the same line or, failing that, anywhere in the text; a loop over a
// literal stands for a literal. The calls of nc.list.compare are left out:
// compareKinds holds their kinds. Comments, and string literals other than
// the key that names a reference, are read as holding nothing, since they
// may reproduce the text of a policy. Any other read of a field some row of
// lookups looks up in, but for a loop over it, is returned as a lookup of
// item "?" and how "unread", which no row renders.
func moduleLookups(text string) map[lookupPair][]lookupSite {
	text = compareCall.ReplaceAllString(maskStrings(text), "")
	lines := strings.Split(text, "\n")
	global := map[string]string{}
	for _, line := range lines {
		for v, f := range loops(line) {
			global[v] = f
		}
	}
	indexes := map[string]bool{}
	for _, l := range lookups {
		indexes[l.index] = true
	}
	out := map[lookupPair][]lookupSite{}
	for _, line := range lines {
		local := loops(line)
		// read counts the reads of each index field on the line that a lookup
		// or a loop accounts for.
		read := map[string]int{}
		item := func(v string) (string, bool) {
			for range 4 {
				switch {
				case strings.HasPrefix(v, `"`), v == "[", v == "{":
					return "", true
				case fieldRef.MatchString(v):
					return refField(v), true
				}
				f, ok := local[v]
				if !ok {
					f, ok = global[v]
				}
				if !ok {
					return "", false
				}
				v = f
			}
			return "", false
		}
		add := func(v, index, how string) {
			it, ok := item(v)
			if !ok {
				it = "?" + v
			}
			p := lookupPair{it, refField(index), how}
			out[p] = append(out[p], lookupSite{index, strings.TrimSpace(line)})
			read[p.index]++
		}
		for _, m := range binding.FindAllStringSubmatch(line, -1) {
			switch {
			case m[1] != "" && fieldRef.MatchString(m[3]):
				read[refField(m[3])]++
			case m[1] == "" && fieldRef.MatchString(m[3]):
				add(m[2], m[3], "in")
			}
		}
		for _, ref := range fieldRef.FindAllString(line, -1) {
			if f := refField(ref); indexes[f] {
				if read[f] > 0 {
					read[f]--
					continue
				}
				p := lookupPair{"?", f, "unread"}
				out[p] = append(out[p], lookupSite{ref, strings.TrimSpace(line)})
			}
		}
	}
	return out
}

// maskStrings returns text with each comment removed and the contents of each
// string literal replaced by "_", but for a string that is the key of a
// reference, as in input.<field>["<reference>"], which keeps its name through
// referenceName.
func maskStrings(text string) string {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			if i < len(text) {
				b.WriteByte('\n')
			}
		case '"':
			j := i + 1
			for j < len(text) && text[j] != '"' {
				if text[j] == '\\' {
					j++
				}
				j++
			}
			if referenceKey.MatchString(b.String()[max(0, b.Len()-80):]) {
				b.WriteString(`"` + referenceName(text[i+1:min(j, len(text))]) + `"`)
			} else {
				b.WriteString(`"_"`)
			}
			i = j
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// referenceName returns name with each character other than a letter, a
// digit, "_", and "." replaced by "_", so that no text inside the key of a
// reference reads as Rego.
func referenceName(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '.' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, name)
}

// loops returns the variables the loops of line bind, each with the value it
// walks: a field, another variable, or a literal.
func loops(line string) map[string]string {
	out := map[string]string{}
	for _, m := range binding.FindAllStringSubmatch(line, -1) {
		if m[1] != "" {
			out[m[2]] = m[3]
		}
	}
	return out
}

// refField returns the field a reference of fieldRefPattern reads.
func refField(ref string) string {
	m := fieldRef.FindStringSubmatch(ref)
	return m[1] + m[2]
}

// tableLookups returns the rows of lookups by the lookup a module's text
// shows for each: the text of the row for a sample item, a literal
// or p_s.<item>, and the index p_t.<index>, as moduleLookups reads it. It
// fails the test on a row that renders no lookup or more than one, and on two
// rows that render the same one.
func tableLookups(t *testing.T) map[lookupPair]string {
	t.Helper()
	out := map[lookupPair]string{}
	for _, name := range slices.Sorted(maps.Keys(lookups)) {
		l := lookups[name]
		x := `"x"`
		if l.item != "" {
			x = "p_s." + l.item
		}
		holds, fails := lookupText(name, x, "p_t."+l.index)
		var keys []lookupPair
		for p := range moduleLookups(holds + "\n" + fails) {
			keys = append(keys, p)
		}
		if len(keys) != 1 {
			t.Errorf("lookup %q renders %v, want one lookup:\n%s\n%s", name, keys, holds, fails)
			continue
		}
		if other, ok := out[keys[0]]; ok {
			t.Errorf("lookups %q and %q both render %s", other, name, keys[0])
		}
		out[keys[0]] = name
	}
	return out
}

// Every lookup a module holds is one some row of lookups renders, by its
// fields and the shape of its text. The modules are those of each condition
// TestNoModuleWalksAListTheItemsOfABulkShare generates, and of each operator
// between the permission scope inside an iterate and resource.a or 'zz', in
// both orders. A lookup no row renders fails here; one a row renders, written
// without lookupText, does not.
func TestEveryLookupOfAModuleIsInTheTable(t *testing.T) {
	t.Parallel()
	rows := tableLookups(t)
	check := func(cond string, tree *policyir.Tree) {
		m, err := Generate(tree, table(t), agentOptions())
		if err != nil {
			t.Errorf("Generate(%s): %v", cond, err)
			return
		}
		for p, sites := range moduleLookups(m.Text + "\n" + m.DecisionText) {
			if _, ok := rows[p]; !ok {
				t.Errorf("the module of %s looks up %s, which lookups does not hold:\n%s", cond, p, sites[0].line)
			}
		}
	}
	for _, op := range []string{"==", "IS SUBSET", "CONTAINS", "CONTAINS ANY", "IN", "!=", "IS NOT SUBSET",
		"NOT CONTAINS", "NOT CONTAINS ANY", "NOT IN"} {
		for _, src := range sharedListSources {
			for _, cond := range sharedListConditions(op, src) {
				check(cond, tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, listOperandPIPs))
			}
		}
		for _, other := range []string{"resource.a", "'zz'"} {
			for _, cond := range []string{"subject.permissionScope.domain " + op + " " + other,
				other + " " + op + " subject.permissionScope.domain"} {
				check(cond, iterateTreeOf(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, ""))
			}
		}
	}
}

// moduleLookups finds each form of lookup the generator writes, and no loop.
func TestModuleLookupsReadsEachFormOfLookup(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       []lookupPair
	}{
		{"a literal", `	"x" in p_subject_g.element_keys`, []lookupPair{{"", "element_keys", "in"}}},
		{"a field", `	input.key["resource.a"] in p_subject_g.element_keys`, []lookupPair{{"key", "element_keys", "in"}}},
		{"a negated field", `	not input.text_key["resource.a"] in input.element_string_keys["subject.g"]`,
			[]lookupPair{{"text_key", "element_string_keys", "in"}}},
		{"a variable of another line", "\tsome x_g_a in input.element_string_keys[\"resource.a\"]\n\tx_g_a in p_subject_g.element_keys",
			[]lookupPair{{"element_string_keys", "element_keys", "in"}}},
		{"a loop and a class", `	some x in input.element_string_keys["resource.a"]; p_subject_g.class in {"list"}`, nil},
		{"a call of nc.list.compare", `	nc.list.compare("any", p_subject_g.element_keys, p_subject_h.element_keys)`, nil},
		{"a field of a pass", `	input.key["resource.a"] in p.element_keys["subject.permissionScope.domain"]`,
			[]lookupPair{{"key", "element_keys", "in"}}},
		{"a class of a pass", `	p.class["subject.permissionScope.domain"] in {"list", "string"}`, nil},
		{"an index read by a call no row renders", `	object.union(p_subject_g.element_keys, {"x"}) != set()`,
			[]lookupPair{{"?", "element_keys", "unread"}}},
		{"a loop over an index", "\tsome k in p_subject_g.element_keys", nil},
		{"lookup text in the key of a reference", `	p.state["subject.permissionScope.domain.p_subject_h.element_keys[1] (x) in y"] == "SCOPE_OUTSIDE"`, nil},
		{"lookup text in a literal and a comment",
			"\t\"x in p_subject_h.element_keys\" in p_subject_g.element_keys\n" +
				"# rule: pip(\"subject.g\") CONTAINS \"x in p_subject_h.element_keys\" -> U",
			[]lookupPair{{"", "element_keys", "in"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := moduleLookups(c.text)
			var gotPairs []string
			for p := range got {
				gotPairs = append(gotPairs, p.String())
			}
			slices.Sort(gotPairs)
			var wantPairs []string
			for _, p := range c.want {
				wantPairs = append(wantPairs, p.String())
			}
			slices.Sort(wantPairs)
			if fmt.Sprint(gotPairs) != fmt.Sprint(wantPairs) {
				t.Errorf("moduleLookups(%q) = %v, want %v", c.text, gotPairs, wantPairs)
			}
		})
	}
}
