package drwa

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J2, item 2: R1 admission A-6 and amendment 1 P-8, startup-check form.
// SYNTHETIC holder world (entry 253): real FinalityImport, codec, accounts
// trie and original holder decision writer.

type j2StopSource struct {
	FinalityEvidenceSource
	stops []string
}

func (s *j2StopSource) RequestDRWANodeStop(cause string, _ error) { s.stops = append(s.stops, cause) }

func TestQualClaudeJ2A6HolderStoreStartupCheck(t *testing.T) {
	for _, name := range []string{"control", "decision-record-missing", "decision-record-malformed",
		"decision-record-other-commitment", "profile-link-missing", "profile-link-malformed"} {
		t.Run(name, func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			req, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
			pk, err := c.codec.profileKey(req.Holder)
			require.NoError(t, err)
			_, p, err := c.n.imp.Final(pk)
			require.NoError(t, err)
			_, d, err := c.n.imp.Final(view.Key)
			require.NoError(t, err)
			c.clock.End(ctx)
			c.n.commit(b)
			records := &pendingFinalRecords{codec: c.a.codec}
			decisionKey, err := c.codec.holderBindingKey(d)
			require.NoError(t, err)
			linkKey, err := c.codec.holderProfileBindingKey(p)
			require.NoError(t, err)
			decision, err := records.read(decisionKey)
			require.NoError(t, err)
			require.NotEmpty(t, decision)
			link, err := records.read(linkKey)
			require.NoError(t, err)
			require.NotEmpty(t, link)
			var key, value []byte
			switch name {
			case "decision-record-missing":
				key = decisionKey
			case "decision-record-malformed":
				key, value = decisionKey, decision[:len(decision)-1]
			case "decision-record-other-commitment":
				x, e := c.codec.decodeHolderBinding(decision)
				require.NoError(t, e)
				x.commitment = c.n.imp.args.Hasher.Compute("another decision")
				value, e = c.codec.encodeHolderBinding(x)
				require.NoError(t, e)
				key = decisionKey
			case "profile-link-missing":
				key = linkKey
			case "profile-link-malformed":
				key, value = linkKey, link[:len(link)-1]
			}
			if key != nil {
				qualRecordPut(t, c.n.store, key, value)
				_, err = c.n.store.Commit()
				require.NoError(t, err)
			}
			// A restart: a new process, its first block not yet executed.
			stop := &j2StopSource{FinalityEvidenceSource: c.n.imp.args.Source}
			c.n.imp.args.Source = stop
			defer func() { c.n.imp.args.Source = stop.FinalityEvidenceSource }()
			c.n.imp.holderStoreChecked = false
			err = c.n.imp.checkHolderStoreAtStartup()
			if key == nil {
				require.NoError(t, err)
				require.True(t, c.n.imp.holderStoreChecked, "passes once")
				require.Empty(t, stop.stops)
				return
			}
			require.ErrorIs(t, err, ErrHolderStoreWithoutRecord)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "a startup refusal, never a public outcome")
			require.Contains(t, err.Error(), "holder store refused at startup")
			require.Len(t, stop.stops, 1, "the node stops")
			require.False(t, c.n.imp.holderStoreChecked, "a refused store is refused again")
			require.ErrorIs(t, c.n.imp.checkHolderStoreAtStartup(), ErrHolderStoreWithoutRecord)
			// The first block of the process does not begin on it.
			c.header = c.n.next(false)
			c.n.imp.holderStoreChecked = false
			require.ErrorIs(t, c.n.begin(c.header), ErrHolderStoreWithoutRecord)
		})
	}
}

// Pin: BeginBlock runs the startup check before any import or execution step.
func TestQualClaudeJ2A6StartupCheckIsFirstInBeginBlock(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "finalityImport.go", nil, 0)
	require.NoError(t, err)
	var calls []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "BeginBlock" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					calls = append(calls, sel.Sel.Name)
				}
			}
			return true
		})
	}
	first := -1
	for i, name := range calls {
		if name == "checkHolderStoreAtStartup" {
			first = i
			break
		}
	}
	require.GreaterOrEqual(t, first, 0)
	for _, name := range calls[:first] {
		require.Contains(t, []string{"Lock", "Unlock", "close", "IfNil", "IsHeaderV3", "GetShardID", "Size"}, name,
			"only the header shape checks precede the startup check")
	}
}
