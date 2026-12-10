// Package reconciliation compares immutable qualification receipt metadata.
// It does not execute qualification cases, contact nodes, verify protocol
// proofs, grant evidence credit, or make acceptance decisions.
package reconciliation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
)

// Artifact is a content-addressed file within an explicitly supplied evidence FS.
type Artifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Group struct {
	ID       string   `json:"id"`
	Category string   `json:"category"`
	Slots    []string `json:"slots"`
	Owners   []string `json:"owners"`
}
type Slot struct {
	ID             string   `json:"id"`
	CatalogueID    string   `json:"catalogue_id"`
	SourceLine     int      `json:"source_line"`
	SourceEnd      int      `json:"source_end"`
	SourceSHA256   string   `json:"source_sha256"`
	Kind           string   `json:"kind"`
	Groups         []string `json:"groups"`
	Owners         []string `json:"owners"`
	RetainedSlices []int    `json:"retained_slices"`
}
type Inventory struct {
	Schema   string     `json:"schema"`
	BaseNode string     `json:"base_node"`
	Sources  []Artifact `json:"sources"`
	Groups   []Group    `json:"groups"`
	Slots    []Slot     `json:"slots"`
	Scope    string     `json:"scope"`
}

// Lock binds actual external inputs. The coordinator supplies the independently
// admitted expected lock, not a value learned from the receipt under assessment.
type Lock struct {
	Node       string            `json:"node"`
	Components map[string]string `json:"components"`
}

var lockFields = []string{
	"source_tuple", "dependencies", "compiler", "native_libraries", "configuration",
	"schemas", "policies", "tools", "oracles", "models", "inventory",
}

// Plan is the independently supplied planned evidence index for one source
// obligation. Its case IDs are opaque receipt identifiers, not runnable inputs.
type Plan struct {
	Owner         string   `json:"owner"`
	Slot          string   `json:"slot"`
	Kind          string   `json:"kind"` // native_localnet or documentary
	Cases         []string `json:"cases"`
	DependsOn     []string `json:"depends_on"` // reviewed direct claim dependencies
	PlanArtifact  Artifact `json:"plan_artifact"`
	ModelArtifact Artifact `json:"model_artifact"`
	ScopeReview   Artifact `json:"scope_review"`
}

// PlanBody is the exact reviewed receipt plan artifact. This duplicates
// only the interface metadata, not the owning case content.
type PlanBody struct {
	Owner       string   `json:"owner"`
	Slot        string   `json:"slot"`
	Kind        string   `json:"kind"`
	Cases       []string `json:"cases"`
	DependsOn   []string `json:"depends_on"`
	ModelSHA256 string   `json:"model_sha256"`
}
type CaseResult struct {
	ID          string   `json:"id"`
	Disposition string   `json:"disposition"`
	Evidence    Artifact `json:"evidence"`
}
type Receipt struct {
	Slot               string       `json:"slot"`
	Supplier           string       `json:"supplier"` // actual or test_fixture
	Kind               string       `json:"kind"`
	Lock               Lock         `json:"lock"`
	PlanSHA256         string       `json:"plan_sha256"`
	ModelSHA256        string       `json:"model_sha256"`
	ExecutionShards    int          `json:"execution_shards"`
	Metachains         int          `json:"metachains"`
	Cases              []CaseResult `json:"cases"`
	PreimageEvidence   Artifact     `json:"preimage_evidence"`
	RulingEvidence     Artifact     `json:"ruling_evidence"`
	IndependentReview  Artifact     `json:"independent_review"`
	UnresolvedFindings []string     `json:"unresolved_findings"`
}
type Input struct {
	ExpectedLock Lock      `json:"expected_lock"`
	Plans        []Plan    `json:"plans"`
	Receipts     []Receipt `json:"receipts"`
}
type Issue struct {
	Slot   string `json:"slot"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}
type SlotReport struct {
	Slot   string `json:"slot"`
	Status string `json:"status"` // INCOMPLETE, SYNTHETIC_ONLY, or METADATA_MATCH
}
type GroupReport struct {
	Group           string `json:"group"`
	Incomplete      int    `json:"incomplete"`
	Synthetic       int    `json:"synthetic"`
	MetadataMatched int    `json:"metadata_matched"`
	Status          string `json:"status"`
}
type Report struct {
	Groups        []GroupReport `json:"groups"`
	Slots         []SlotReport  `json:"slots"`
	Issues        []Issue       `json:"issues"`
	CreditGranted bool          `json:"credit_granted"` // always false
}

// Decode rejects unknown fields and trailing objects, preventing silently
// ignored fields in the receipt interface.
func Decode[T any](r io.Reader) (T, error) {
	var v T
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return v, err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF {
		return v, fmt.Errorf("unexpected trailing data")
	}
	return v, nil
}

func hexID(s string, size int) bool {
	if len(s) != size || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func uniqueIDs(ids []string) (map[string]bool, bool) {
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || m[id] {
			return nil, false
		}
		m[id] = true
	}
	return m, true
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// ValidateInventory verifies reciprocal membership and unique source slots.
// This is structural validation, not a finding of semantic case completeness.
func ValidateInventory(inv Inventory) error {
	if inv.Schema != "sp274-inventory-v1" || !hexID(inv.BaseNode, 40) || len(inv.Groups) == 0 || len(inv.Slots) == 0 {
		return fmt.Errorf("invalid inventory identity")
	}
	sourceHashes := map[string]bool{}
	sourcePaths := map[string]bool{}
	for _, a := range inv.Sources {
		if !fs.ValidPath(a.Path) || a.Path == "." || sourcePaths[a.Path] || !hexID(a.SHA256, 64) {
			return fmt.Errorf("invalid or duplicate source reference")
		}
		sourcePaths[a.Path] = true
		sourceHashes[a.SHA256] = true
	}
	slots := make(map[string]Slot, len(inv.Slots))
	groups := make(map[string]Group, len(inv.Groups))
	for _, s := range inv.Slots {
		if s.ID == "" || s.CatalogueID == "" || slots[s.ID].ID != "" || s.SourceLine <= 0 ||
			s.SourceEnd < s.SourceLine || !sourceHashes[s.SourceSHA256] {
			return fmt.Errorf("invalid or duplicate source slot %q", s.ID)
		}
		if s.Kind != "native" && s.Kind != "documentary" && s.Kind != "qualification_or_disposition" {
			return fmt.Errorf("unknown slot kind %q", s.Kind)
		}
		if _, ok := uniqueIDs(s.Groups); !ok {
			return fmt.Errorf("duplicate group reference on %q", s.ID)
		}
		slots[s.ID] = s
	}
	for _, g := range inv.Groups {
		if g.ID == "" || g.Category == "" || groups[g.ID].ID != "" || len(g.Slots) == 0 {
			return fmt.Errorf("invalid or duplicate group %q", g.ID)
		}
		if _, ok := uniqueIDs(g.Slots); !ok {
			return fmt.Errorf("duplicate slot reference on %q", g.ID)
		}
		groups[g.ID] = g
		for _, id := range g.Slots {
			s, ok := slots[id]
			if !ok || !contains(s.Groups, g.ID) {
				return fmt.Errorf("unreciprocated group link %s/%s", g.ID, id)
			}
		}
	}
	for _, s := range inv.Slots {
		for _, id := range s.Groups {
			g, ok := groups[id]
			if !ok || !contains(g.Slots, s.ID) {
				return fmt.Errorf("unreciprocated slot link %s/%s", s.ID, id)
			}
		}
	}
	return nil
}

func contains(ids []string, target string) bool {
	for _, id := range ids {
		if id == target {
			return true
		}
	}
	return false
}

func validLock(l Lock) bool {
	if !hexID(l.Node, 40) || len(l.Components) != len(lockFields) {
		return false
	}
	for _, name := range lockFields {
		if !hexID(l.Components[name], 64) {
			return false
		}
	}
	return true
}

func equalLock(a, b Lock) bool {
	if !validLock(a) || !validLock(b) || a.Node != b.Node {
		return false
	}
	for _, k := range lockFields {
		if a.Components[k] != b.Components[k] {
			return false
		}
	}
	return true
}

func readArtifact(files fs.FS, a Artifact) ([]byte, error) {
	if files == nil || !fs.ValidPath(a.Path) || a.Path == "." || !hexID(a.SHA256, 64) {
		return nil, fmt.Errorf("invalid artifact reference")
	}
	data, err := fs.ReadFile(files, a.Path)
	if err != nil {
		return nil, fmt.Errorf("artifact unavailable: %w", err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != a.SHA256 {
		return nil, fmt.Errorf("artifact digest mismatch")
	}
	return data, nil
}

func checkArtifact(files fs.FS, a Artifact) error {
	_, err := readArtifact(files, a)
	return err
}

func kindMatches(s Slot, kind string) bool {
	switch s.Kind {
	case "native":
		return kind == "native_localnet"
	case "documentary":
		return kind == "documentary"
	default:
		return kind == "native_localnet" || kind == "documentary"
	}
}

// Reconcile checks both directions of the declared case/evidence mapping. It
// deliberately does not infer test adequacy, signatures, actual execution,
// release readiness or acceptance from metadata.
func Reconcile(inv Inventory, in Input, files fs.FS) (Report, error) {
	if err := ValidateInventory(inv); err != nil {
		return Report{}, err
	}
	report := Report{Slots: []SlotReport{}, Issues: []Issue{}}
	add := func(slot, code, detail string) {
		report.Issues = append(report.Issues, Issue{slot, code, detail})
	}
	for _, a := range inv.Sources {
		if err := checkArtifact(files, a); err != nil {
			add("", "source_artifact", a.Path+": "+err.Error())
		}
	}
	if !validLock(in.ExpectedLock) {
		add("", "expected_lock", "missing or malformed independently supplied lock")
	}
	slotMap := make(map[string]Slot)
	for _, s := range inv.Slots {
		slotMap[s.ID] = s
	}
	plans := make(map[string]Plan)
	for _, p := range in.Plans {
		if _, ok := slotMap[p.Slot]; !ok {
			add(p.Slot, "orphan_plan", "plan has no inventory slot")
		} else if _, ok := plans[p.Slot]; ok {
			add(p.Slot, "duplicate_plan", "multiple plans for slot")
		} else {
			plans[p.Slot] = p
		}
	}
	receipts := make(map[string]Receipt)
	for _, r := range in.Receipts {
		if _, ok := slotMap[r.Slot]; !ok {
			add(r.Slot, "orphan_receipt", "receipt has no inventory slot")
		} else if _, ok := receipts[r.Slot]; ok {
			add(r.Slot, "duplicate_receipt", "multiple receipts for slot")
		} else {
			receipts[r.Slot] = r
		}
	}
	for _, s := range inv.Slots {
		p, havePlan := plans[s.ID]
		r, haveReceipt := receipts[s.ID]
		if !havePlan {
			add(s.ID, "missing_plan", "owner-reviewed case plan not supplied")
		}
		if !haveReceipt {
			add(s.ID, "missing_receipt", "completed evidence receipt not supplied")
		}
		if havePlan {
			for _, issue := range checkPlan(s, p, slotMap, files) {
				add(s.ID, issue.Code, issue.Detail)
			}
		}
		if havePlan && haveReceipt {
			for _, issue := range checkReceipt(s, p, r, in.ExpectedLock, files) {
				add(s.ID, issue.Code, issue.Detail)
			}
		}
	}
	global := false
	bad := map[string]bool{}
	for _, i := range report.Issues {
		if i.Slot == "" || slotMap[i.Slot].ID == "" {
			global = true
		}
		bad[i.Slot] = true
	}
	statuses := map[string]string{}
	for _, s := range inv.Slots {
		status := "METADATA_MATCH"
		if global || bad[s.ID] {
			status = "INCOMPLETE"
		} else if receipts[s.ID].Supplier == "test_fixture" {
			status = "SYNTHETIC_ONLY"
		}
		statuses[s.ID] = status
	}
	// Monotone propagation: a dependent slot cannot outrun incomplete or
	// synthetic-only declared evidence. No graph execution is performed.
	for changed := true; changed; {
		changed = false
		for _, p := range in.Plans {
			if statuses[p.Slot] == "" || statuses[p.Slot] == "INCOMPLETE" {
				continue
			}
			for _, dep := range p.DependsOn {
				if statuses[dep] == "INCOMPLETE" || statuses[dep] == "" {
					statuses[p.Slot] = "INCOMPLETE"
					add(p.Slot, "dependency_incomplete", "declared dependency not reconciled")
					changed = true
					break
				}
				if statuses[dep] == "SYNTHETIC_ONLY" && statuses[p.Slot] == "METADATA_MATCH" {
					statuses[p.Slot] = "SYNTHETIC_ONLY"
					changed = true
				}
			}
		}
	}
	for _, s := range inv.Slots {
		report.Slots = append(report.Slots, SlotReport{s.ID, statuses[s.ID]})
	}
	for _, g := range inv.Groups {
		gr := GroupReport{Group: g.ID, Status: "METADATA_MATCH"}
		for _, id := range g.Slots {
			switch statuses[id] {
			case "INCOMPLETE":
				gr.Incomplete++
			case "SYNTHETIC_ONLY":
				gr.Synthetic++
			default:
				gr.MetadataMatched++
			}
		}
		if gr.Incomplete > 0 {
			gr.Status = "INCOMPLETE"
		} else if gr.Synthetic > 0 {
			gr.Status = "SYNTHETIC_ONLY"
		}
		report.Groups = append(report.Groups, gr)
	}

	return report, nil
}

func checkPlan(s Slot, p Plan, slots map[string]Slot, files fs.FS) []Issue {
	var issues []Issue
	add := func(code, detail string) { issues = append(issues, Issue{s.ID, code, detail}) }
	if p.Owner == "" || (len(s.Owners) > 0 && !contains(s.Owners, p.Owner)) {
		add("plan_owner", "plan lacks an accountable source owner")
	}
	if !kindMatches(s, p.Kind) {
		add("plan_kind", "plan kind does not match source obligation")
	}
	if _, ok := uniqueIDs(p.Cases); !ok || len(p.Cases) == 0 {
		add("plan_cases", "case IDs must be nonempty and unique")
	}
	if _, ok := uniqueIDs(p.DependsOn); !ok {
		add("plan_dependencies", "duplicate or empty dependency IDs")
	}
	for _, id := range p.DependsOn {
		if id == s.ID || slots[id].ID == "" {
			add("plan_dependencies", "unmapped or self dependency")
		}
	}
	planBytes, err := readArtifact(files, p.PlanArtifact)
	if err != nil {
		add("plan_artifact", err.Error())
	} else {
		body, err := Decode[PlanBody](bytes.NewReader(planBytes))
		declared, _ := uniqueIDs(p.Cases)
		actual, validCases := uniqueIDs(body.Cases)
		dp, _ := uniqueIDs(p.DependsOn)
		db, validDeps := uniqueIDs(body.DependsOn)
		if err != nil || body.Slot != p.Slot || body.Owner != p.Owner || body.Kind != p.Kind || body.ModelSHA256 != p.ModelArtifact.SHA256 ||
			!validCases || !validDeps || !sameSet(declared, actual) || !sameSet(dp, db) {
			add("plan_artifact", "plan metadata differs from bound plan artifact")
		}
	}
	for _, item := range []struct {
		code string
		ref  Artifact
	}{
		{"model_artifact", p.ModelArtifact}, {"scope_review", p.ScopeReview},
	} {
		if err := checkArtifact(files, item.ref); err != nil {
			add(item.code, err.Error())
		}
	}
	return issues
}

func checkReceipt(s Slot, p Plan, r Receipt, lock Lock, files fs.FS) []Issue {
	var issues []Issue
	add := func(code, detail string) { issues = append(issues, Issue{s.ID, code, detail}) }
	if r.Supplier != "actual" && r.Supplier != "test_fixture" {
		add("supplier", "unknown supplier label")
	}
	if r.Kind != p.Kind || !kindMatches(s, r.Kind) {
		add("receipt_kind", "receipt kind does not match plan")
	}
	if !equalLock(lock, r.Lock) {
		add("receipt_lock", "receipt does not bind expected lock")
	}
	if r.PlanSHA256 != p.PlanArtifact.SHA256 || r.ModelSHA256 != p.ModelArtifact.SHA256 {
		add("receipt_basis", "plan/model digest mismatch")
	}
	if r.Kind == "native_localnet" && (r.ExecutionShards != 3 || r.Metachains != 1) {
		add("topology", "required three execution shards plus metachain not declared")
	}
	want, _ := uniqueIDs(p.Cases)
	got := make(map[string]bool)
	for _, c := range r.Cases {
		if c.ID == "" || got[c.ID] {
			add("duplicate_result", "empty or repeated result identity")
		}
		got[c.ID] = true
		if c.Disposition != "PASS" && !(r.Kind == "documentary" && c.Disposition == "DISPOSITION_RECORDED") {
			add("case_not_passed", c.ID+": "+c.Disposition)
		}
		if err := checkArtifact(files, c.Evidence); err != nil {
			add("case_artifact", c.ID+": "+err.Error())
		}
	}
	if !sameSet(want, got) {
		add("case_set", "planned and reported identities differ")
	}
	for _, item := range []struct {
		code string
		ref  Artifact
	}{
		{"preimage_evidence", r.PreimageEvidence}, {"ruling_evidence", r.RulingEvidence},
		{"independent_review", r.IndependentReview},
	} {
		if err := checkArtifact(files, item.ref); err != nil {
			add(item.code, err.Error())
		}
	}
	if len(r.UnresolvedFindings) != 0 {
		add("open_findings", "unresolved findings recorded")
	}
	return issues
}

// Invalidate gives a conservative set of source slots requiring re-review.
// A whole-lock change or an incomplete dependency map invalidates all. Direct
// IDs are from an independently reviewed impact map; no source scan is run.
func Invalidate(inv Inventory, old, next Lock, plans []Plan, direct []string, mappingReviewed bool) []string {
	all := make([]string, 0, len(inv.Slots))
	known := map[string]bool{}
	for _, s := range inv.Slots {
		all = append(all, s.ID)
		known[s.ID] = true
	}
	sort.Strings(all)
	if !equalLock(old, next) || !mappingReviewed {
		return all
	}
	if len(plans) != len(inv.Slots) {
		return all
	}
	reverse := map[string][]string{}
	seen := map[string]bool{}
	for _, p := range plans {
		if !known[p.Slot] || seen[p.Slot] {
			return all
		}
		seen[p.Slot] = true
		for _, dep := range p.DependsOn {
			if !known[dep] || dep == p.Slot {
				return all
			}
			reverse[dep] = append(reverse[dep], p.Slot)
		}
	}
	affected := map[string]bool{}
	queue := append([]string(nil), direct...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if !known[id] {
			return all
		}
		if affected[id] {
			continue
		}
		affected[id] = true
		queue = append(queue, reverse[id]...)
	}
	out := make([]string, 0, len(affected))
	for id := range affected {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
