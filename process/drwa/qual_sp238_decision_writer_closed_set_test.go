package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The closed set of product code that names an admission decision's record,
// read from the sources (Lane S's review of the withdrawal's correction, the
// guard of DEFECTS 41's invariant): the ONLY product writer of a decision
// legacy record is scopedAdmissionRecords.admit (its one write, prepareAdmit, also
// run by the admission operation's purpose-head path). Whatever admit creates with a
// decision - today nothing more; with the correction of DEFECTS 41 the
// issuer's standing record and the reservation of the withdrawal's record -
// therefore exists for every decision a product node holds. A new writer, or
// a new reader that decides "in force" without the checks of the listed
// ones, fails this test until it is classified here. The disjoint experimental
// versioned decision records are likewise inventoried; there is no native
// installation of a versioned writer.
func TestQualSP238TheOnlyProductWriterOfADecisionRecordIsAdmit(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]int{}
	for _, dir := range []string{"process", "factory", "vm", "genesis", "node", "epochStart", "dataRetriever", "state", "common", "config"} {
		require.NoError(t, filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				// DEFECTS 51: an entry that vanishes during the walk - another package's
				// test creates and deletes its own directories while packages run in
				// parallel - is skipped; only a not-exist error, only for a path other
				// than the root, only for an entry that is not a Go file. Every other
				// walk error stays fatal.
				if path != filepath.Join(root, dir) && errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
					return nil
				}
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !bytes.Contains(raw, []byte("decision")) {
				return nil
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, path, raw, 0)
			if err != nil {
				return err
			}
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil {
					// A decision key built outside a function would be a
					// package-level value: none may exist.
					ast.Inspect(declaration, func(n ast.Node) bool {
						if literal, isLiteral := n.(*ast.BasicLit); isLiteral && literal.Kind == token.STRING &&
							(literal.Value == `"decision"` || strings.Contains(literal.Value, "decision@") ||
								literal.Value == `"decisionV1"` || strings.Contains(literal.Value, "decisionV1@")) {
							found[relative+" (package level)"]++
						}
						return true
					})
					continue
				}
				var writes []ast.Node
				ast.Inspect(function.Body, func(n ast.Node) bool {
					if composite, isComposite := n.(*ast.CompositeLit); isComposite {
						if name, isName := composite.Type.(*ast.Ident); isName && name.Name == "scopedAdmissionWrite" {
							writes = append(writes, composite)
						}
						// The elements of a []scopedAdmissionWrite literal are
						// writes too ({key, value} without their type name).
						if slice, isSlice := composite.Type.(*ast.ArrayType); isSlice {
							if name, isName := slice.Elt.(*ast.Ident); isName && name.Name == "scopedAdmissionWrite" {
								for _, element := range composite.Elts {
									writes = append(writes, element)
								}
							}
						}
					}
					return true
				})
				ast.Inspect(function.Body, func(n ast.Node) bool {
					literal, isLiteral := n.(*ast.BasicLit)
					if !isLiteral || literal.Kind != token.STRING {
						return true
					}
					versioned := literal.Value == `"decisionV1"` || strings.Contains(literal.Value, "decisionV1@")
					if !versioned && literal.Value != `"decision"` && !strings.Contains(literal.Value, "decision@") {
						return true
					}
					kind := "names"
					for _, write := range writes {
						if write.Pos() <= literal.Pos() && literal.End() <= write.End() {
							kind = "WRITES"
						}
					}
					if versioned {
						kind = "V1 " + kind
					}
					found[fmt.Sprintf("%s %s %s", relative, function.Name.Name, kind)]++
					return true
				})
			}
			return nil
		}))
	}
	var got []string
	for where, count := range found {
		got = append(got, fmt.Sprintf("%s x%d", where, count))
	}
	sort.Strings(got)
	require.Equal(t, []string{
		// The readers: the withdrawal's authorisation, the M14 carrier, the
		// withdrawal ingress (to find the decision's scope).
		"process/drwa/admissionWithdrawal.go decisionState names x1",
		"process/drwa/m14AdmissionCarrier.go classifyM14AdmissionPredecessor names x1",
		"process/drwa/registrationWithdrawalIngress.go WithdrawalOperation names x1",
		// The consumers' check of a decision in force.
		"process/drwa/scopedAdmissionRecords.go checkDecisionAt names x1",
		// admit's write, now prepareAdmit - run by admit (the scope's outer
		// head) and by the admission operation of owner decision 114 item 4
		// (the admission purpose head): the mandate's state list, the read of
		// an existing record - and THE ONE WRITE. Before the admission
		// operation the same lines were in admit itself ("admit WRITES x1",
		// "admit names x2").
		"process/drwa/scopedAdmissionRecords.go prepareAdmit WRITES x1",
		"process/drwa/scopedAdmissionRecords.go prepareAdmit names x2",
		// The withdrawal's mandate state list and two decision reads moved
		// unchanged into prepareWithdrawWith when the purpose head became a
		// parameter. This is still names, never WRITES: prepareAdmit remains
		// the only legacy decision-record writer (Architecture:2179-2187).
		"process/drwa/scopedAdmissionRecords.go prepareWithdrawWith names x3",
		// The isolated versioned consumer and withdrawal only read decisionV1.
		"process/drwa/scopedReadmission.go checkReadmissionAt V1 names x1",
		// The successor operation is the only writer of a versioned decision.
		"process/drwa/scopedReadmission.go prepareReadmission V1 WRITES x1",
		"process/drwa/scopedReadmission.go prepareReadmission V1 names x2",
		"process/drwa/scopedReadmission.go prepareReadmissionWithdrawal V1 names x4",
		// Legacy predecessor evidence is read-only, never a legacy admission.
		"process/drwa/scopedReadmission.go readmissionPredecessor names x1",
		// V02 moves the V1 historical read to the exact body decoder.
		// The sole versioned writer and every legacy reader/writer remain fixed.
		"process/drwa/scopedReadmissionBody.go readRetainedReadmission V1 names x1",
		"process/drwa/scopedReadmissionHistory.go readScopedLegacyHistoryPhase names x1",
		"process/drwa/scopedReadmissionNative.go observePriorLegacyWithdrawal names x1",
	}, got)
}
