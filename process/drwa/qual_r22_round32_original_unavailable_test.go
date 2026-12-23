package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Reuse the integrated direct-FT test world's original authenticated by the
// native processor. The selected carrier is unavailable; no test substitute
// purports to authorize a debit or to publish an outcome.
func TestQualR22Round32SourceConstructionUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		want     error
		bindings int
		change   func(*testing.T, *NativeDirectHolderOwner, *claudeDirectFTSourceWorld)
	}{
		{
			name: "setup has no installed header owner", want: errCurrentLifecycle,
			change: func(t *testing.T, o *NativeDirectHolderOwner, w *claudeDirectFTSourceWorld) {
				var err error
				o.args.Setup, err = NewSetupShard(w.setup.args)
				require.NoError(t, err)
				require.Nil(t, o.args.Setup.source)
			},
		},
		{
			name: "native builtin accounts unavailable", want: state.ErrNilAccountsAdapter, bindings: 1,
			change: func(_ *testing.T, o *NativeDirectHolderOwner, _ *claudeDirectFTSourceWorld) {
				o.args.Builtins.Accounts = nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newClaudeDirectFTSourceWorld(t)
			require.True(t, w.auth.MatchesOriginal(w.tx, w.setup.args.Coordinator.SelfId()))
			_, identity := w.identity(t)
			current := &claudeDirectFTCurrent{binding: cloneDirectBinding(w.binding)}
			source := &claudeDirectFTSourceOwner{identity: identity, limits: claudeDirectFTLimits, payload: bytes.Clone(w.payload)}
			o := w.executeOwner(current, source)
			// The original dependency graph constructs a local reader.
			// This is not a claim that the remaining native route is admitted.
			root, journal := qualSP224State(t, w.store)
			_, _, reader, err := w.setup.localState(current)
			require.NoError(t, err)
			require.NotNil(t, reader)
			tc.change(t, o, w)
			out, err := o.executeOriginalDirectFTSource(w.tx, w.input(), w.selected(), w.auth)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, out)
			require.Equal(t, tc.bindings, current.bindings)
			require.Zero(t, source.verifyCalls+source.physicalCalls+source.readinessCalls+source.reserveCalls+source.finishCalls+source.readCalls)
			w.absent(t, identity)
			after, afterJournal := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

var errR22CarrierUnavailable = errors.New("qualification: original carrier context unavailable")

// This observer supplies only the two isolated negative-case responses.
// Neither response is a successful carrier context or supplies held trie
// data, authority or result resources. The bounded fields are fixture data.
type r22UnavailableRecipientCarrier struct {
	calls   int
	owner   *FinalityImport
	hash    []byte
	limits  directFTRecordLimits
	payload []byte
	err     error
}

func (c *r22UnavailableRecipientCarrier) IsInterfaceNil() bool { return c == nil }

func (c *r22UnavailableRecipientCarrier) nativeRecipientSourceContext(owner *FinalityImport, m *recipientNativeOriginal) (directFTRecordLimits, []byte, error) {
	c.calls++
	c.owner = owner
	c.hash = bytes.Clone(m.originalHash)
	return c.limits, bytes.Clone(c.payload), c.err
}

// The existing canonical fixture proves native membership of a signed
// remote original. Even with that membership, the unavailable independent
// carrier must not cause a settlement result, publication or any account
// write. Native classification here is only a test-selected registry answer.
func TestQualR22Round32RecipientMembershipWithoutCarrier(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	// The canonical-membership fixture does not set a local time; use a
	// single evaluated test block with a nonzero time for both native owners.
	// The source original, source commitments and proofs remain untouched.
	block := *c.b
	block.TimestampMs = 1234 // labelled local fixture time
	blockHash, err := core.CalculateHash(c.codec.marshaller, c.codec.hasher, &block)
	require.NoError(t, err)
	require.NoError(t, c.owner.BeginBlock(&block, blockHash))
	m := c.original(t)
	tx := m.original
	require.NotEqual(t, c.coord.SelfId(), c.coord.ComputeId(tx.SndAddr))
	require.Equal(t, c.coord.SelfId(), c.coord.ComputeId(tx.RcvAddr))
	c.hold(t, "source", "member", "funding", "receipt")

	deps, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: c.store, Marshaller: c.codec.marshaller, Hasher: c.codec.hasher, RecordBytes: c.codec.maxBytes})
	require.NoError(t, err)
	require.NoError(t, deps.InstallCEBDecoder())
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: c.store, Marshaller: c.codec.marshaller, Hasher: c.codec.hasher,
		Coordinator: c.coord, RecordBytes: c.codec.maxBytes, AmountBytes: c.limits.amountBytes, Dependencies: deps, Effects: c.effects})
	require.NoError(t, err)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
		return flag == common.SupernovaFlag
	}
	ctx, err := clock.Begin(&block)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(ctx) })
	require.NoError(t, setup.SetHeaderTimeSource(qualClockSource(clock, c.store)))
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: c.store, Coordinator: c.coord, RecordBytes: c.codec.maxBytes,
		Marshaller: c.codec.marshaller, Hasher: c.codec.hasher, Dependencies: deps, Setup: setup})
	require.NoError(t, err)
	// Use the fixture's actual canonical importer; no native holder policy
	// or carrier is installed in this refusal-only test.
	holder.finality = c.owner
	builtins := routeBuiltinArgs(c.store, c.coord, tx.RcvAddr)
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(builtins)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	parser, err := parsers.NewESDTTransferParser(c.codec.marshaller)
	require.NoError(t, err)
	argsParser := smartContract.NewArgumentParser()
	function, arguments, err := argsParser.ParseCallData(string(tx.Data))
	require.NoError(t, err)
	require.Equal(t, core.BuiltInFunctionESDTTransfer, function)
	require.Len(t, arguments, 2)
	classifier := &qualSP225Classifier{regulated: map[string]bool{string(arguments[0]): true}}
	o := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: setup, Holder: holder, Classifier: NewShardClassification(classifier),
		NativeContainer: creator.BuiltInFunctionContainer(), TransferParser: parser,
		EnforcedAt: func(uint32, uint64) bool { return true },
		Source:     nativeValidation.NativeValidationSource{ProtoMarshalizer: c.codec.marshaller, Hasher: c.codec.hasher, ArgsParser: argsParser},
	}}
	selected, err := o.selectedOriginal(tx)
	require.NoError(t, err)
	require.Equal(t, arguments[0], selected.token)
	require.Equal(t, tx.RcvAddr, selected.destination)
	input := &vmcommon.ContractCallInput{Function: function, RecipientAddr: bytes.Clone(tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: cloneFields(arguments),
			CallValue: big.NewInt(0), GasPrice: tx.GasPrice, GasProvided: tx.GasLimit,
			CurrentTxHash: bytes.Clone(c.txHash), OriginalTxHash: bytes.Clone(c.txHash), PrevTxHash: bytes.Clone(c.txHash),
			OriginalCallerAddr: bytes.Clone(tx.SndAddr), AsyncArguments: &vmcommon.AsyncArguments{}}}
	require.NoError(t, checkNativeValueOriginalShape(tx, input))
	// Use the canonical fixture's own bounded physical limits and payload
	// digest. In the carrier-error case, payload width is independently
	// valid; in the payload case, the carrier returns no error.
	validPayload := c.f.hash([]byte("claude-cov/native payload digest"))
	require.Len(t, validPayload, setup.codec.hasher.Size())
	_, err = boundedDirectFTCodec(setup.codec, c.limits)
	require.NoError(t, err)
	for _, tc := range []struct {
		name       string
		installed  bool
		payload    []byte
		carrierErr error
		noLimits   bool
	}{
		{name: "uninstalled"},
		{name: "unavailable", installed: true, payload: validPayload,
			carrierErr: vm.DRWALocalRecordFault("test carrier context unavailable", errR22CarrierUnavailable)},
		{name: "invalid-payload", installed: true, payload: bytes.Clone(validPayload[:len(validPayload)-1])},
		{name: "physical resource selection unavailable", installed: true, payload: validPayload, noLimits: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := *o
			carrier := &r22UnavailableRecipientCarrier{
				limits: c.limits, payload: bytes.Clone(tc.payload), err: tc.carrierErr,
			}
			if tc.installed {
				// Exactly one predicate of the production refusal guard is
				// true; no installed case returns an admitted context.
				if tc.noLimits {
					carrier.limits = directFTRecordLimits{}
					require.NoError(t, carrier.err)
					require.Len(t, carrier.payload, setup.codec.hasher.Size())
					_, e := boundedDirectFTCodec(setup.codec, carrier.limits)
					require.ErrorIs(t, e, errDirectHolderRoute)
				} else {
					require.NotEqual(t, carrier.err != nil, len(carrier.payload) != setup.codec.hasher.Size())
				}
				owner.args.RecipientSourceEffect = carrier
			}
			root, journal := qualSP224State(t, c.store)
			var created, published int
			out, err := owner.ExecuteDestinationSettlement(tx, c.txHash, input, 1,
				func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
					created++
					return nil, errR22CarrierUnavailable
				},
				func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
					published++
					return errR22CarrierUnavailable
				})
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			if tc.name == "unavailable" {
				require.ErrorIs(t, err, errR22CarrierUnavailable)
			}
			require.Nil(t, out)
			require.Zero(t, created)
			require.Zero(t, published)
			if tc.installed {
				require.Equal(t, 1, carrier.calls)
				require.Same(t, c.owner, carrier.owner)
				require.Equal(t, c.txHash, carrier.hash)
			} else {
				require.Zero(t, carrier.calls)
			}
			after, afterJournal := qualSP224State(t, c.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	// Lane I item 3 (Y02 High 1): the destination original is read from this
	// node's transaction pool (readRecipientNativeOriginal ->
	// recipientOriginalBytes). Not yet in the pool is pending: the block
	// fails and is retried, never a stop and never public. A pool entry that
	// is not the original is node-local. authenticateDestinationOriginal
	// keeps each class (keepNodeLocalFault); its other failures stay
	// node-local configuration faults.
	held, ok := c.pools.Transactions().ShardDataStore(process.ShardCacherIdentifier(c.coord.ComputeId(tx.SndAddr), c.coord.SelfId())).Peek(c.txHash)
	require.True(t, ok)
	other := *held.(*transaction.Transaction)
	other.Nonce++
	for _, tc := range []struct {
		name  string
		peek  func() (interface{}, bool)
		class vm.DRWAErrorClass
		kind  string
	}{
		{name: "no transaction shard store", class: vm.DRWAPending, kind: "recipient transaction shard store not in this node's pool"},
		{name: "transaction pool unwired", peek: func() (interface{}, bool) { panic("unreachable") }, class: vm.DRWANodeLocal,
			kind: "recipient transaction pool"},
		{name: "original not in pool", peek: func() (interface{}, bool) { return nil, false }, class: vm.DRWAPending,
			kind: "recipient transaction not in this node's pool"},
		{name: "pool entry type", peek: func() (interface{}, bool) { return "not a transaction", true }, class: vm.DRWANodeLocal,
			kind: "recipient pool transaction entry type"},
		{name: "pool entry bytes", peek: func() (interface{}, bool) { return &other, true }, class: vm.DRWANodeLocal,
			kind: "recipient pool transaction entry bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := *o
			carrier := &r22UnavailableRecipientCarrier{limits: c.limits, payload: bytes.Clone(validPayload)}
			owner.args.RecipientSourceEffect = carrier
			pools := c.owner.args.RecipientPools
			c.owner.args.RecipientPools = &laneI3TransactionPools{PoolsHolder: pools, peek: tc.peek, unwired: tc.name == "transaction pool unwired"}
			t.Cleanup(func() { c.owner.args.RecipientPools = pools })
			root, journal := qualSP224State(t, c.store)
			out, err := owner.ExecuteDestinationSettlement(tx, c.txHash, input, 1,
				func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
					return nil, errR22CarrierUnavailable
				},
				func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
					return errR22CarrierUnavailable
				})
			require.Nil(t, out)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, ErrFinalityImport, "the cause is kept")
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.Contains(t, vm.DRWAOriginalError(err).Error(), tc.kind)
			require.Zero(t, carrier.calls, "refused before the carrier")
			after, afterJournal := qualSP224State(t, c.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// laneI3TransactionPools answers every transaction shard store's Peek with
// peek (TEST ONLY: the node's transaction pool under a selected state).
type laneI3TransactionPools struct {
	dataRetriever.PoolsHolder
	peek    func() (interface{}, bool)
	unwired bool
}

// Transactions: nil peek is a pool without the pair's shard store yet.
func (p *laneI3TransactionPools) Transactions() dataRetriever.ShardedDataCacherNotifier {
	if p.unwired {
		return nil
	}
	return &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
		if p.peek == nil {
			return nil
		}
		return &cache.CacherStub{PeekCalled: func([]byte) (interface{}, bool) { return p.peek() }}
	}}
}

// Lane I item 3: the transaction's bound over its hash-verified bytes is
// the same on every node (RecipientEvidenceBytes is the startup
// AggregateBytes): the content refusal, never pending or node-local.
func TestQualLaneI3Item3RecipientOriginalBoundIsRefusal(t *testing.T) {
	c := newClaudeCovCanonicalRecipient(t)
	m := c.original(t)
	_, raw, _, err := c.owner.executingBlock()
	require.NoError(t, err)
	mini, ok := c.pools.MiniBlocks().Peek(m.miniBlockHash)
	require.True(t, ok)
	miniRaw, err := c.owner.args.Marshaller.Marshal(mini)
	require.NoError(t, err)
	txRaw, err := c.owner.args.Marshaller.Marshal(m.original)
	require.NoError(t, err)
	saved := c.owner.args.RecipientEvidenceBytes
	t.Cleanup(func() { c.owner.args.RecipientEvidenceBytes = saved })
	c.owner.args.RecipientEvidenceBytes = len(raw) + len(c.bHash) + 2*len(c.txHash) + len(miniRaw) + len(txRaw) - 1
	got, err := c.owner.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
	require.Nil(t, got)
	require.Equal(t, ErrFinalityImport, err, "the transaction bound refuses")
	c.owner.args.RecipientEvidenceBytes++
	_, err = c.owner.readRecipientNativeOriginal(c.coord, c.f.producer, c.txHash)
	require.NotEqual(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.NotEqual(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
}
