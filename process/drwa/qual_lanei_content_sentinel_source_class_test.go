package drwa

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Round 56 reconcile, class 6: before ErrEmergencyHead,
// errInvalidAuthoritySignatures, errCertificate, errForwardEligibilityFactor
// and errForwardComplianceFactor become public content refusals
// (nativeDirectHolderContentRefusal), every site that turns a checked read
// error into one of them keeps the read's class at its source (error class
// rules r1 §1.2 rule F): a missing trie node or another node-local cause
// stays node-local, pending stays pending, and only a deterministic cause
// becomes the sentinel.

func laneIMissingNode() error {
	return core.NewGetNodeFromDBErrWithKey([]byte("TEST ONLY key"), errors.New("TEST ONLY missing node"), "trie")
}

func laneIRequireClass(t *testing.T, label string, err, sentinel error, class vm.DRWAErrorClass) {
	t.Helper()
	require.Error(t, err, label)
	require.Equal(t, class, vm.ClassOfDRWAError(err), label)
	if class == vm.DRWADeterministic {
		require.Same(t, sentinel, err, label+": exactly the content sentinel")
	}
}

func TestQualLaneIRetainedEmergencyItemKeepsTheReadClass(t *testing.T) {
	read := func(value []byte, err error) error {
		tracker := &trieMock.DataTrieTrackerStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) { return value, 0, err }}
		_, got := readRetainedEmergencyItem(tracker, []byte("TEST ONLY key"), 8)
		return got
	}
	laneIRequireClass(t, "missing trie node", read(nil, laneIMissingNode()), ErrEmergencyHead, vm.DRWANodeLocal)
	laneIRequireClass(t, "DRWA fault", read(nil, vm.ErrDRWAExecution), ErrEmergencyHead, vm.DRWANodeLocal)
	laneIRequireClass(t, "validator set", read(nil, vm.ErrDRWAValidatorSetUnavailable), ErrEmergencyHead, vm.DRWANodeLocal)
	laneIRequireClass(t, "pending", read(nil, vm.ErrDRWANativeWorkPending), ErrEmergencyHead, vm.DRWAPending)
	laneIRequireClass(t, "other read refusal", read(nil, errors.New("TEST ONLY refusal")), ErrEmergencyHead, vm.DRWADeterministic)
	laneIRequireClass(t, "over the record bound", read(make([]byte, 9), nil), ErrEmergencyHead, vm.DRWADeterministic)
	_, err := readRetainedEmergencyItem(&trieMock.DataTrieTrackerStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) {
		return []byte("TEST ONLY v"), 0, nil
	}}, []byte("TEST ONLY key"), 16)
	require.NoError(t, err)
}

// laneIProfilePolicy is a TEST ONLY policy whose profile read fails with err.
type laneIProfilePolicy struct {
	f1EmergencyPolicy
	err error
}

func (p *laneIProfilePolicy) ReadEmergencyProfile(id []byte) (EmergencyHeadProfile, error) {
	if p.err != nil {
		return EmergencyHeadProfile{}, p.err
	}
	return p.f1EmergencyPolicy.ReadEmergencyProfile(id)
}

func TestQualLaneIEmergencyProfileKeepsTheReadClass(t *testing.T) {
	codec := &registrationRecords{hasher: sha256.NewSha256(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 64}
	profile := func(err error) error {
		o := &EmergencyHeadOwner{codec: codec, args: ArgsEmergencyHeadOwner{Policy: &laneIProfilePolicy{err: err,
			f1EmergencyPolicy: f1EmergencyPolicy{profile: EmergencyHeadProfile{ID: []byte("TEST ONLY other profile")}}}}}
		_, got := o.profile([]byte("TEST ONLY profile"))
		return got
	}
	laneIRequireClass(t, "missing trie node", profile(laneIMissingNode()), ErrEmergencyHead, vm.DRWANodeLocal)
	laneIRequireClass(t, "pending", profile(vm.ErrDRWANativeWorkPending), ErrEmergencyHead, vm.DRWAPending)
	laneIRequireClass(t, "profile absent", profile(nil), ErrEmergencyHead, vm.DRWADeterministic)
	laneIRequireClass(t, "deterministic read refusal", profile(errors.New("TEST ONLY refusal")), ErrEmergencyHead, vm.DRWADeterministic)
}

// laneIPureContentCallees are the only callees whose error a site may
// flatten into a content sentinel: frame and record codecs, hex, signature
// and key checks, key derivation. They read no store, so their failure is a
// function of the bytes alone (deterministic). Any other callee is a read,
// and its error must keep its class (keepNodeLocalFault, or returned as is).
var laneIPureContentCallees = map[string]bool{
	"frameBatch": true, "unframeBatch": true, "unframe": true, "frame": true, "encodeCertificateBody": true,
	"registrationBoundedFields": true, "DecodeString": true, "decode": true, "decodeHead": true, "decodeCandidate": true,
	"decodeFinalCandidate": true, "encodeHead": true, "encodeCandidate": true, "restrictionID": true, "key": true,
	"historyKey": true, "scope": true,
}

var laneIContentSentinels = map[string]bool{"ErrEmergencyHead": true, "errInvalidAuthoritySignatures": true,
	"errCertificate": true, "errForwardEligibilityFactor": true, "errForwardComplianceFactor": true}

var laneIErrName = regexp.MustCompile(`^(e|err|[a-zA-Z]*Err)$`)

// TestQualLaneIContentSentinelsNeverFlattenARead is the rule F pin (r1 §1.5
// I2) for the five content sentinels: in every non-test file of this
// package, an if statement that checks an error against nil and returns one
// of them without that error, and without keepNodeLocalFault, must take the
// error from a pure callee. It fails on any new flattening of a read.
func TestQualLaneIContentSentinelsNeverFlattenARead(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	sort.Strings(files)
	fset := token.NewFileSet()
	var violations []string
	sites := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, readErr := os.ReadFile(name)
		require.NoError(t, readErr)
		file, parseErr := parser.ParseFile(fset, name, src, 0)
		require.NoError(t, parseErr)
		check := func(list []ast.Stmt, i int, ifs *ast.IfStmt) {
			for v := range laneICheckedErrors(ifs.Cond) {
				if !laneIReturnsSentinelWithout(ifs.Body, v) {
					continue
				}
				sites++
				callee := laneIErrorCallee(ifs.Init, v)
				for j := i - 1; callee == "" && j >= 0; j-- {
					callee = laneIErrorCallee(list[j], v)
				}
				if !laneIPureContentCallees[callee] {
					violations = append(violations, fset.Position(ifs.Pos()).String()+" "+v+" from "+callee)
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			var list []ast.Stmt
			switch s := n.(type) {
			case *ast.BlockStmt:
				list = s.List
			case *ast.CaseClause:
				list = s.Body
			case *ast.CommClause:
				list = s.Body
			default:
				return true
			}
			for i, stmt := range list {
				// An else-if chain shares the statements before its head.
				for ifs, ok := stmt.(*ast.IfStmt); ok; ifs, ok = ifs.Else.(*ast.IfStmt) {
					check(list, i, ifs)
				}
			}
			return true
		})
	}
	require.Empty(t, violations, "a read error flattened into a content sentinel")
	require.NotZero(t, sites, "the pin sees the pure codec sites")
}

func laneICheckedErrors(cond ast.Expr) map[string]bool {
	vars := map[string]bool{}
	ast.Inspect(cond, func(n ast.Node) bool {
		if b, ok := n.(*ast.BinaryExpr); ok && b.Op == token.NEQ {
			x, okX := b.X.(*ast.Ident)
			y, okY := b.Y.(*ast.Ident)
			if okX && okY && y.Name == "nil" && laneIErrName.MatchString(x.Name) {
				vars[x.Name] = true
			}
		}
		return true
	})
	return vars
}

func laneIReturnsSentinelWithout(body *ast.BlockStmt, v string) bool {
	for _, stmt := range body.List {
		ret, ok := stmt.(*ast.ReturnStmt)
		if !ok {
			continue
		}
		sentinel, uses := false, false
		ast.Inspect(ret, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				sentinel = sentinel || laneIContentSentinels[id.Name]
				uses = uses || id.Name == v || id.Name == "keepNodeLocalFault"
			}
			return true
		})
		if sentinel && !uses {
			return true
		}
	}
	return false
}

// laneIErrorCallee names the function whose result stmt assigns to v, or ""
// when stmt does not assign v.
func laneIErrorCallee(stmt ast.Stmt, v string) string {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok {
		return ""
	}
	for _, lhs := range assign.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name == v && len(assign.Rhs) == 1 {
			if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					return fn.Name
				case *ast.SelectorExpr:
					return fn.Sel.Name
				}
			}
			return "?"
		}
	}
	return ""
}
