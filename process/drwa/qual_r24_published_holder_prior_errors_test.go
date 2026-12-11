package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Fault-only wrappers: the real native AccountsDB still selects the root
// and creates the historical trie. An error supplies no alternative bytes.
type qualR24PriorRootFault struct {
	state.AccountsAdapter
	at    string
	cause error
	hits  int
}

func (s *qualR24PriorRootFault) RootHash() ([]byte, error) {
	if s.at == "live" && s.hits == 0 {
		s.hits++
		return nil, s.cause
	}
	return s.AccountsAdapter.RootHash()
}

func (s *qualR24PriorRootFault) GetTrie(root []byte) (common.Trie, error) {
	tr, err := s.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	return &qualR24PriorRootTrie{Trie: tr, owner: s}, nil
}

type qualR24PriorRootTrie struct {
	common.Trie
	owner *qualR24PriorRootFault
	child bool
}

func (tr *qualR24PriorRootTrie) RootHash() ([]byte, error) {
	if (!tr.child && tr.owner.at == "main") || (tr.child && tr.owner.at == "child") {
		tr.owner.hits++
		return nil, tr.owner.cause
	}
	return tr.Trie.RootHash()
}

func (tr *qualR24PriorRootTrie) Recreate(root common.RootHashHolder) (common.Trie, error) {
	next, err := tr.Trie.Recreate(root)
	if err != nil {
		return nil, err
	}
	return &qualR24PriorRootTrie{Trie: next, owner: tr.owner, child: true}, nil
}

func TestQualR24PublishedHolderPriorRootErrorsSYNTHETIC(t *testing.T) {
	n := newSP222Node(t, 0, true)
	args := n.imp.args
	fault := &qualR24PriorRootFault{AccountsAdapter: n.store}
	args.Accounts = fault
	args.Activation = func(uint32, uint64) error { return nil }
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
		Accounts: fault, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: 4096,
	})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: fault, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096, Dependencies: gate, Setup: &SetupShard{},
	})
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(admission)
	require.NoError(t, err)
	args.Classes = writer.FinalityClasses()
	codec, err := newHolderRecordCodec(admission.codec, 2048)
	require.NoError(t, err)
	key, err := codec.profileKey(sp241SHolder(t, 0))
	require.NoError(t, err)
	body, err := codec.profileBody(0)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: admission.codec}
	encoded, err := records.encode(pendingFinalCandidate{key: key, version: 1, body: body, origin: n.tipHash})
	require.NoError(t, err)
	physical, err := records.key("final", key)
	require.NoError(t, err)
	qualRecordPut(t, n.store, physical, encoded)
	root, err := n.store.Commit()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := n.store.JournalLen()
	unchanged := func(t *testing.T) {
		t.Helper()
		actual, j := qualSP224State(t, n.store)
		require.Equal(t, root, actual)
		require.Equal(t, journal, j)
	}
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}}
	chain.SetLastExecutionInfo(n.tip, result)
	args.HolderPriorChain = chain
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.HolderPriorFlags, args.RecipientProofTrieDepth = flags, 5

	newOwner := func(t *testing.T) *FinalityImport {
		t.Helper()
		imp, err := NewFinalityImport(args)
		require.NoError(t, err)
		return imp
	}
	withOwner := func(t *testing.T, f func(*FinalityImport, *HeaderTimeContext)) {
		t.Helper()
		imp := newOwner(t)
		require.NoError(t, imp.BeginBlock(h, n.hash(h)))
		defer imp.EndBlock(false)
		ctx, err := clock.Begin(h)
		require.NoError(t, err)
		defer clock.End(ctx)
		f(imp, ctx)
	}
	control := func(t *testing.T) {
		t.Helper()
		withOwner(t, func(imp *FinalityImport, ctx *HeaderTimeContext) {
			out, e := imp.holderPrior.read(ctx, key)
			require.NoError(t, e)
			require.Equal(t, root, out.root)
			require.Equal(t, encoded, out.encoded)
			out, e = imp.readPriorHolderFinal(ctx, key)
			require.NoError(t, e)
			require.Equal(t, encoded, out.encoded)
			unchanged(t)
		})
	}
	control(t)
	for _, stage := range []string{"live", "main", "child"} {
		t.Run(stage, func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				cause error
				typed bool
			}{
				{"native root dependency fault", fmt.Errorf("synthetic root read unavailable: %w", storage.ErrDBIsClosed), false},
				{"native execution fault", fmt.Errorf("synthetic root read unavailable: %w", vm.ErrDRWAExecution), true},
				{"native missing signing set", fmt.Errorf("synthetic root read unavailable: %w", vm.ErrDRWAValidatorSetUnavailable), true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					defer func() { fault.at = "" }()
					assertClass := func(err error) {
						t.Helper()
						require.ErrorIs(t, err, tc.cause)
						require.NotErrorIs(t, err, ErrHolderDecisionAdmission)
						if tc.typed {
							require.True(t, err == tc.cause)
						} else {
							require.ErrorIs(t, err, vm.ErrDRWAExecution)
						}
					}
					if stage == "live" {
						imp := newOwner(t)
						defer imp.EndBlock(false)
						fault.at, fault.cause, fault.hits = stage, tc.cause, 0
						e := imp.BeginBlock(h, n.hash(h))
						require.Equal(t, 1, fault.hits)
						unchanged(t)
						assertClass(e)
						require.Nil(t, imp.holderPrior.active)
					} else {
						withOwner(t, func(imp *FinalityImport, ctx *HeaderTimeContext) {
							fault.at, fault.cause, fault.hits = stage, tc.cause, 0
							// The ordinary detached-trie entry and the authenticated
							// reader share these root comparisons. The authenticated
							// reopener replaces the child wrapper, so child faults
							// are asserted through the ordinary detached entry.
							out, e := imp.holderPrior.read(ctx, key)
							require.Equal(t, 1, fault.hits)
							require.Equal(t, holderPriorObservation{}, out)
							unchanged(t)
							assertClass(e)
						})
					}
					fault.at = ""
					control(t)
				})
			}
		})
	}
	// A genuine absent native result is still an unavailable parent, not a
	// native root-read failure. Block assembly is not made unconditional.
	chain.SetLastExecutedBlockHeaderAndRootHash(n.tip, n.tipHash, root)
	// The native chain implementation can retain its last result; use a new
	// actual native chain with the same parent selection and no result.
	noResult, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	noResult.SetLastExecutedBlockHeaderAndRootHash(n.tip, n.tipHash, root)
	args.HolderPriorChain = noResult
	withOwner(t, func(imp *FinalityImport, ctx *HeaderTimeContext) {
		out, e := imp.readPriorHolderFinal(ctx, key)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		require.NotErrorIs(t, e, vm.ErrDRWAExecution)
		require.Equal(t, holderPriorObservation{}, out)
		unchanged(t)
	})
	chain.SetLastExecutionInfo(n.tip, result)
	args.HolderPriorChain = chain
	control(t)
}
