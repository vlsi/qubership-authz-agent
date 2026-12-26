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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// The module text carries comments that lead a reader from a line back to the
// policy it came from. Every node of the tree has a label. A top-level set or a
// simplified group gets the label that [setLabels] gives its set's ID; below
// it, a node's label is its parent's followed by _sK for the K-th nested set,
// _pK for the K-th policy, and _rK for the K-th rule, counting from 1 within
// the parent. The label also starts the names of the node's rules. A label
// depends on the IDs and positions inside one top-level set alone, so an edit
// of one set leaves the labels and the rule names of the others as they were.
// The exception is two IDs that share a short label: both then take their full
// labels, so adding a set whose short label clashes renames the rules of the
// set it clashes with. The first clause that reads a node writes the node's
// source above it: the IDs, the names, the target, and the condition.

// exprSrc is the leaf an expression of a condition came from.
type exprSrc struct {
	// node is the label of the node whose target or condition holds the
	// leaf.
	node string
	// nodes, on a reference to a subject group or to a shared rule, are the
	// labels of the innermost nodes the referenced clauses came from at
	// this reference.
	nodes []string
	// atom is the comparison as policyir.FormatConditionBrief writes it.
	atom string
	// outcome is the outcome of atom that the expression's clause requires:
	// T on the true rail of the comparison, F on the false one, U on the
	// failed one ([leafRails.failed]), and empty for the atom of a simplified
	// group.
	outcome spectables.Outcome
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// setLabel returns the short label of a top-level set or simplified group.
// For a UUID it is set_, the first 8 hex digits, _, and the first 4 hex
// digits of the SHA-256 of the whole ID: hand-made IDs in one tenant often
// share the first 8 digits and differ anywhere after them. For any other ID
// it is fullLabel. Two UUIDs may share a short label; [setLabels] gives
// them their full labels instead.
func setLabel(id string) string {
	if uuidRE.MatchString(id) {
		sum := sha256.Sum256([]byte(id))
		return "set_" + strings.ToLower(id[:8]) + "_" + hex.EncodeToString(sum[:2])
	}
	return fullLabel(id)
}

// fullLabel returns set_ and the ID as [escapeID] writes it. No short label
// of a UUID is a full label: in an escaped ID every _ is doubled, opens a
// _<hex code>_ that a _ closes, or opens the _h of the digest, so it never
// holds the one lone _ of set_<8 hex digits>_<4 hex digits>.
func fullLabel(id string) string { return "set_" + escapeID(id) }

// setLabels gives the top-level sets and simplified groups of one tree their
// labels: the short label of an ID unless another ID of the tree shares it,
// the full label otherwise. The k-th set of an ID that the tree holds more
// than once gets _dup<k> after the label.
type setLabels struct {
	full map[string]bool
	seen map[string]int
}

func newSetLabels(t *policyir.Tree) *setLabels {
	byShort := map[string]map[string]bool{}
	add := func(id string) {
		l := setLabel(id)
		if byShort[l] == nil {
			byShort[l] = map[string]bool{}
		}
		byShort[l][id] = true
	}
	for _, sg := range t.Simplified {
		add(sg.ID)
	}
	for _, s := range t.Sets {
		add(s.ID)
	}
	full := map[string]bool{}
	for _, ids := range byShort {
		if len(ids) > 1 {
			for id := range ids {
				full[id] = true
			}
		}
	}
	return &setLabels{full: full, seen: map[string]int{}}
}

// label returns the label of the next set of id.
func (s *setLabels) label(id string) string {
	s.seen[id]++
	l := setLabel(id)
	if s.full[id] {
		l = fullLabel(id)
	}
	if k := s.seen[id]; k > 1 {
		l = fmt.Sprintf("%s_dup%d", l, k)
	}
	return l
}

// maxEscaped is the most bytes of an escaped ID that [escapeID] keeps.
const maxEscaped = 64

// escapeID writes id as an identifier: letters and digits as they are, _ as
// __, and any other character as _ and its hex code and _, which reads back
// to the ID. Where that takes more than 64 bytes, escapeID keeps the
// characters whose escapes fit in 64 bytes and appends _h and the hex SHA-256
// of the whole ID, so the identifier stays under 140 bytes and two IDs still
// get two identifiers. After a whole escape, _h opens neither __ nor a
// _<hex code>_, so a cut identifier is no escape of another ID.
func escapeID(id string) string {
	var b strings.Builder
	for _, r := range id {
		n := b.Len()
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '_':
			b.WriteString("__")
		default:
			fmt.Fprintf(&b, "_%x_", r)
		}
		if b.Len() > maxEscaped {
			sum := sha256.Sum256([]byte(id))
			return b.String()[:n] + "_h" + hex.EncodeToString(sum[:])
		}
	}
	return b.String()
}

// source records the lines that describe the node with label to a reader of
// the module, and the label of its parent, empty for a top-level node.
func (g *gen) source(label, parent string, lines ...string) {
	if _, ok := g.sources[label]; ok {
		return
	}
	g.sources[label] = nodeSource{parent: parent, lines: lines}
}

type nodeSource struct {
	parent string
	lines  []string
}

// condText is a condition as one line of a comment, or (none) without one.
func condText(c *policyir.Condition) string {
	if c == nil {
		return "(none)"
	}
	return policyir.FormatConditionBrief(c)
}

func atomText(a policyir.Atom) string {
	return policyir.FormatConditionBrief(&policyir.Condition{Disjuncts: [][]policyir.Atom{{a}}})
}

// nodeHead is the first line of the source of a set, a policy, or a rule:
// its kind, its ID, its name where it has one, and what follows.
func nodeHead(kind, id, name, tail string) string {
	if name == "" {
		return fmt.Sprintf("%s %q, %s", kind, id, tail)
	}
	return fmt.Sprintf("%s %q %q, %s", kind, id, commentLine(name), tail)
}

// stamp returns d with src on every expression that has no source yet.
func stamp(d dnf, src *exprSrc) dnf {
	if len(d) == 0 {
		return d
	}
	out := make(dnf, len(d))
	for i, c := range d {
		nc := make(clause, len(c))
		for j, e := range c {
			if e.src == nil {
				e.src = src
			}
			nc[j] = e
		}
		out[i] = nc
	}
	return out
}

// clauseNodes returns the labels of the innermost nodes the expressions of c
// came from: a label that another one extends is left out.
func clauseNodes(c clause) []string {
	labels, above := map[string]bool{}, map[string]bool{}
	add := func(l string) {
		if l == "" || labels[l] {
			return
		}
		labels[l] = true
		for _, a := range labelsAbove(l) {
			above[a] = true
		}
	}
	for _, e := range c {
		if e.src == nil {
			continue
		}
		add(e.src.node)
		for _, l := range e.src.nodes {
			add(l)
		}
	}
	var out []string
	for l := range labels {
		if !above[l] {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

// labelsAbove returns the labels of the nodes above the node with label l:
// what precedes each _ that a step sK, pK, or rK follows. Of two full labels
// ([fullLabel]), the one whose ID the other's extends is not above it: the _
// after the shorter label is doubled, opens a _<hex code>_, whose first
// character is a hex digit, or opens the _h of the digest, and so is never
// followed by s, p, or r.
func labelsAbove(l string) []string {
	var out []string
	for i := 0; i+2 < len(l); i++ {
		if l[i] == '_' && strings.IndexByte("spr", l[i+1]) >= 0 && l[i+2] >= '0' && l[i+2] <= '9' {
			out = append(out, l[:i])
		}
	}
	return out
}

// dnfNodes returns the labels of the innermost nodes the clauses of d came
// from.
func dnfNodes(d dnf) []string {
	var all clause
	for _, c := range d {
		all = append(all, c...)
	}
	return clauseNodes(all)
}

// atoms returns the distinct comparisons the expressions of d came from, in
// the order they first appear.
func atoms(d dnf) []string {
	var out []string
	for _, c := range d {
		for _, e := range c {
			if e.src != nil && e.src.atom != "" && !slices.Contains(out, e.src.atom) {
				out = append(out, e.src.atom)
			}
		}
	}
	return out
}

// clauseComment is the comment above a clause of a product several nodes
// read: the innermost nodes the clause came from, then each comparison it
// requires and the outcome it requires of it, as in
// "set_x_p1_r1: subject.roles CONTAINS "A" -> T".
func clauseComment(c clause) string {
	var parts []string
	for _, e := range c {
		if e.src == nil || e.src.atom == "" {
			continue
		}
		p := e.src.atom
		if e.src.outcome != "" {
			p += " -> " + string(e.src.outcome)
		}
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	line := strings.Join(clauseNodes(c), ", ")
	if len(parts) > 0 && line != "" {
		line += ": "
	}
	return line + strings.Join(parts, "; ")
}

// commentLine makes s fit on one comment line.
func commentLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// legend opens a module: what the names and the fields of the input mean.
const legend = `# Generated from the policies of one tenant; the comments name the policy
# each line came from.
#
# A node label names a policy set by set_, the first 8 hex digits of its
# UUID, and 4 hex digits of the SHA-256 of the UUID; an ID that is not a UUID
# follows set_ with _ doubled and any character but a letter or a digit as
# _<hex code>_; past 64 bytes of that, the label ends in _h and the hex
# SHA-256 of the whole ID. Then _sK names the K-th nested set, _pK the K-th
# policy, and _rK the K-th rule in it; _dupK marks the K-th set of a repeated
# ID, and _each the set an iterate evaluates once per pass. A comment block with the
# IDs, names, targets, and conditions stands above the first clause read from
# a node, and "# <label>" above each run of clauses from one node.
#
# allow holds where permit holds and failed does not: permit where the
# policies permit, failed where a rule applies whose condition is unknown
# because a value it reads failed, such as a PIP whose call failed or IS EMPTY
# over a null PIP body, or where an iterate applies whose permission scope
# failed; failed denies the resource whatever the other rules give. A set or
# a policy the agent never executes is not on it: its bounds are deny and
# permit, so it denies only where the answer depends on it.
#
# Rules: a rule name ends in _<suffix>, a counter or a hash of its body.
# <node>_<flag>_<suffix> holds where the node has the flag: surePermit where
# it permits for sure, mayPermit where it may permit, mayDeny where it may
# deny, sureDeny where it denies for sure; each of them with SkipFailed
# appended, such as mayPermitSkipFailed, reads each target over a failed
# source as false.
# <node>_onFailedRail_<suffix> holds where failed holds at or below the node,
# and <node>_dependsOnUnknown_<suffix> where the value of the node, a permit
# or a denial, may depend on a set or a policy the agent never executes, or
# on subject allowed or denied over a decision that may be unknown, under
# targets that are not false; mayPermit of the node reads it only where the
# node may permit;
# <node>_in_<flag>_<suffix> when its children combine to the flag, and
# <node>_any_<flag> when some child of the node has the flag; for an
# iterate, <node>_pass_<flag>(p) is that flag in pass p. Where the set
# below an iterate reads nothing that differs between the items of a bulk
# request, <node>_any_<flag> reads nc.bulk.pass(<rule>) once the input holds
# shared_passes: the bulk request decides the rule once for all its items.
# dec_<operation>_<depth>_<flag> is that flag of the decision for another
# operation (subject allowed or denied), read from a copy of the tree whose
# nodes are named dec_<operation>_<depth>_<label>;
# dec_<operation>_<depth>_unknown holds where that decision may permit in a
# case of a target over a failed source: it is on the failed rail, or, where
# such a target is on a node that may deny on the request, the decision may
# permit once each such target is false, or two or more such targets are
# unknown under targets that are not false, or one target below an iterate
# is unknown in two or more passes. Whether the decision permits is unknown
# where this rule holds and dec_<operation>_<depth>_surePermit does not.
# <node>_failed_target(i) holds where one of the targets at or below the node
# that read a failed source is unknown through it under targets that are not
# false; targets unknown under the same clauses share the number i.
# <node>_failed_candidates holds the numbers of the targets that the request
# alone does not rule out, and <node>_failed_two_<suffix> holds where two of
# them are unknown. Below an iterate,
# <node>_failed_<i>_pass(p) holds where the i-th such target is unknown in
# pass p, <node>_failed_<i>_deny_pass(p) where it is unknown in pass p and its
# node may deny in p, <node>_failed_<i> where it is unknown in some pass,
# <node>_failed_<i>_deny where it is unknown in a pass where its node may
# deny, and <node>_failed_<i>_twice, for a target whose value reads the pass,
# where it is unknown in two or more passes. Where such a search reads nothing
# that differs between the items of a bulk request, it reads
# nc.bulk.pass(<rule>) where the input holds shared_passes. and_<hash> holds a
# factor of an AND that is not multiplied out into the clauses, rail_t_<hash>
# and rail_f_<hash> the clauses where a condition is true and where it is
# false (a rule reads them negated), and g_<hash> in input.subject_groups a
# subject group; <hash> is the first 12 hex digits of the SHA-256 of what they
# hold, so any node may read them. <rule>__body holds the clauses of a long
# rule.
#
# input.<field>[<operand>] is a field of the value record of an operand,
# keyed by the operand as a policy writes it: state, class, key, value_key,
# match_key, element_keys the match tokens of the elements, segments,
# segments_from_end, and segment_count the path segments from the start, from
# the end, and their count, has_null whether a list holds null, text_key the
# key of the text a string equals a list or an object by, length, number the
# key < and > compare a number by, a list that sorts as the numbers do, and
# list the number of the value among those nc.list.compare reads.
# Two scalars are equal when the own tokens of one meet the match tokens of
# the other. key is the folded text of a string or a boolean and N<value> of
# a number, and is both an own and a match token; value_key, an own token of
# a string, is S<value> where BigDecimal reads the string and a bare S
# otherwise; match_key is S<value> of a number and N<value> of a string that
# BigDecimal reads.
# nc.list.compare(<kind>, <x>, <y>) compares two values as lists, each a list
# field or a literal: subset is IS SUBSET, any holds where an element of one
# equals an element of the other, and eq where both hold the same elements.
# There a list or an object equals a value of its exact shape, or a string of
# its structure text (its members in document order, as [v, w] or {k=v});
# for eq, elements are equal by their exact shapes alone. The kind match is
# MATCH of the regular expression <y>. A comparison is decided once for equal
# arguments, so items of a bulk request that share both values share it.
# A class is string, scalar (a number or a boolean), list, pip_list (the
# list of a PIP with several values, two or more that differ),
# list_with_null, nested_list (a list with a list or an object element),
# object, or null. input.folded_roles holds the folded roles,
# input.subject_groups the subject groups the request is in, input.m2m
# whether the subject is machine-to-machine, input.scope_passes the passes of
# an iterate over the permission scope, and input.scope_failed whether
# reading the scope failed.
#
# A comment above rail_t_<hash> or rail_f_<hash> names the condition; a
# comment above each clause of and_<hash> names the nodes it came from and the
# outcome it requires of each comparison.
`

// commenter writes the comments above the clauses of one module text.
type commenter struct {
	g       *gen
	b       *strings.Builder
	printed map[string]bool
	// last is the label comment written above the previous clause, so a
	// run of clauses from one node gets it once.
	last string
}

// clause writes, above clause c, the source of every node c came from that
// no earlier clause wrote, and the labels of those nodes when they differ
// from the previous clause's.
func (cm *commenter) clause(c clause) {
	labels := clauseNodes(c)
	if len(labels) == 0 {
		return
	}
	for _, l := range labels {
		cm.source(l)
	}
	line := "# " + strings.Join(labels, ", ")
	if line != cm.last {
		cm.b.WriteString(line + "\n")
		cm.last = line
	}
}

// source writes the source of the node with label, after its parent's.
func (cm *commenter) source(label string) {
	if cm.printed[label] {
		return
	}
	cm.printed[label] = true
	src, ok := cm.g.sources[label]
	if !ok {
		return
	}
	if src.parent != "" {
		cm.source(src.parent)
	}
	cm.b.WriteString("# " + label + ": " + commentLine(src.lines[0]) + "\n")
	for _, l := range src.lines[1:] {
		cm.b.WriteString("#   " + commentLine(l) + "\n")
	}
}
