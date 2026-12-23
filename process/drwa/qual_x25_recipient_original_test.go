package drwa

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

func x25RecipientOriginal(t *testing.T) (*claudeCovCanonicalRecipient, *NativeDirectHolderOwner, *nativeTx.Transaction, *vmcommon.ContractCallInput) {
	t.Helper()
	c := newClaudeCovCanonicalRecipient(t)
	block := *c.b
	block.TimestampMs = 1234
	blockHash, err := core.CalculateHash(c.codec.marshaller, c.codec.hasher, &block)
	require.NoError(t, err)
	require.NoError(t, c.owner.BeginBlock(&block, blockHash))
	tx := c.original(t).original
	marshaller, hasher := c.owner.args.Marshaller, c.owner.args.Hasher
	deps, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: c.store, Marshaller: marshaller,
		Hasher: hasher, RecordBytes: c.codec.maxBytes})
	require.NoError(t, err)
	require.NoError(t, deps.InstallCEBDecoder())
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: c.store, Marshaller: marshaller, Hasher: hasher,
		Coordinator: c.coord, RecordBytes: c.codec.maxBytes, AmountBytes: c.limits.amountBytes, Dependencies: deps, Effects: c.effects})
	require.NoError(t, err)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	ctx, err := clock.Begin(&block)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(ctx) })
	require.NoError(t, setup.SetHeaderTimeSource(qualClockSource(clock, c.store)))

	// Only the carrier's physical limits and independent payload observation
	// are supplied by a test owner. The native importer reads all held items.
	carrier := &r22UnavailableRecipientCarrier{limits: c.limits, payload: c.f.hash([]byte("claude-cov/native payload digest"))}
	holder := &HolderDecisionAdmission{finality: c.owner, nativeCurrent: &holderNativeCurrentControl{
		setup: setup, domain: bytes.Clone(c.domain), domainSource: func() []byte { return bytes.Clone(c.domain) },
	}}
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
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: setup, Holder: holder, Classifier: NewShardClassification(classifier),
		NativeContainer: creator.BuiltInFunctionContainer(), TransferParser: parser,
		EnforcedAt: func(uint32, uint64) bool { return true },
		Source: nativeValidation.NativeValidationSource{ProtoMarshalizer: c.codec.marshaller, Hasher: c.codec.hasher,
			ArgsParser: argsParser, VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction)},
		ValueFunding: c.funding, RecipientSourceEffect: carrier,
	}}
	input := &vmcommon.ContractCallInput{Function: function, RecipientAddr: bytes.Clone(tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: arguments,
			CallValue: big.NewInt(0), GasPrice: tx.GasPrice, GasProvided: tx.GasLimit,
			CurrentTxHash: bytes.Clone(c.txHash), OriginalTxHash: bytes.Clone(c.txHash), PrevTxHash: bytes.Clone(c.txHash),
			OriginalCallerAddr: bytes.Clone(tx.SndAddr), AsyncArguments: &vmcommon.AsyncArguments{}}}
	return c, owner, tx, input
}

func TestQualX25DirectFTRecipientRequiresSettlementOwnersAfterSourceAuthentication(t *testing.T) {
	c, owner, tx, input := x25RecipientOriginal(t)
	c.hold(t, "source", "member", "funding", "receipt")
	root, journal := qualSP224State(t, c.store)
	selected, effect, err := owner.authenticateDestinationOriginal(tx, c.txHash, input)
	require.NoError(t, err)
	require.Equal(t, tx.RcvAddr, selected.destination)
	require.NotNil(t, effect)
	require.Equal(t, c.txHash, effect.roles.OriginalHash)
	owner.args.Current = &claudeDirectFTCurrent{}
	owner.args.RecipientResources = &claudeCovRecipientResources{}
	created, published := 0, 0
	makeResult := func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
		created++
		return nil, errClaudeDirectFT
	}
	publish := func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
		published++
		return errClaudeDirectFT
	}
	for _, tc := range []struct {
		name      string
		reserved  uint64
		configure func(*testing.T, *NativeDirectHolderOwner)
		want      error
	}{
		{name: "no reserved destination gas"},
		{name: "missing recipient resource owner", reserved: claudeCovSettlementGas,
			configure: func(_ *testing.T, o *NativeDirectHolderOwner) { o.args.RecipientResources = nil }},
		{name: "missing installed holder policy", reserved: claudeCovSettlementGas},
		{name: "route owner lacks recipient extension", reserved: claudeCovSettlementGas,
			configure: func(t *testing.T, o *NativeDirectHolderOwner) {
				x25InstallRecipientPolicy(t, c, o, &claudeCovSourceOnlyRoute{}, true)
			}},
		{name: "policy lacks setup header source", reserved: claudeCovSettlementGas,
			configure: func(t *testing.T, o *NativeDirectHolderOwner) {
				x25InstallRecipientPolicy(t, c, o, &claudeCovRecipientRoute{}, false)
			}},
		{name: "recipient account unavailable", reserved: claudeCovSettlementGas, want: state.ErrAccNotFound,
			configure: func(t *testing.T, o *NativeDirectHolderOwner) {
				x25InstallRecipientPolicy(t, c, o, &claudeCovRecipientRoute{}, true)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := *owner
			if tc.configure != nil {
				tc.configure(t, &candidate)
			}
			carrier := candidate.args.RecipientSourceEffect.(*r22UnavailableRecipientCarrier)
			calls := carrier.calls
			out, err := candidate.ExecuteDestinationSettlement(tx, c.txHash, input, tc.reserved, makeResult, publish)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			require.Nil(t, out)
			require.Equal(t, calls+1, carrier.calls)
			require.Zero(t, created)
			require.Zero(t, published)
			after, afterJournal := qualSP224State(t, c.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// Give the settlement entrance a route dependency so it can test the next
// denial. This world has no recipient account or finalized holder decisions.
func x25InstallRecipientPolicy(t *testing.T, c *claudeCovCanonicalRecipient, owner *NativeDirectHolderOwner,
	route nativeHolderRoutePolicyOwner, bindHeader bool) {
	t.Helper()
	setup := owner.args.Setup
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: c.store, Coordinator: c.coord, RecordBytes: c.codec.maxBytes,
		Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher, Dependencies: setup.args.Dependencies, Setup: setup,
	})
	require.NoError(t, err)
	if bindHeader {
		require.NoError(t, holder.SetHeaderTimeSource(setup.source))
	}
	holder.nativeCurrent = owner.args.Holder.inputs().nativeCurrent
	policy := &NativeHolderPolicy{nativeHolderFinalFactors: nativeHolderFinalFactors{admission: holder}, route: route}
	require.NoError(t, holder.bindLocalFinality(c.owner, policy))
	owner.args.Holder = holder
}

func TestQualX25DirectFTRecipientAuthenticatesHeldOriginal(t *testing.T) {
	c, owner, tx, input := x25RecipientOriginal(t)
	root, journal := qualSP224State(t, c.store)
	refuse := func(t *testing.T, candidate *NativeDirectHolderOwner, nodeLocal bool) error {
		t.Helper()
		selected, effect, err := candidate.authenticateDestinationOriginal(tx, c.txHash, input)
		if nodeLocal {
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		} else {
			require.ErrorIs(t, err, ErrFinalityImport)
			require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		}
		require.Equal(t, nativeValueOriginal{}, selected)
		require.Nil(t, effect)
		after, afterJournal := qualSP224State(t, c.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		return err
	}
	t.Run("source trie nodes not held", func(t *testing.T) { refuse(t, owner, true) })
	c.hold(t, "source", "member", "funding", "receipt")
	t.Run("current control absent", func(t *testing.T) {
		candidate := *owner
		candidate.args.Holder = &HolderDecisionAdmission{finality: c.owner}
		fault := refuse(t, &candidate, true)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
	})
	t.Run("current network domain unavailable", func(t *testing.T) {
		candidate := *owner
		candidate.args.Holder = &HolderDecisionAdmission{finality: c.owner, nativeCurrent: &holderNativeCurrentControl{
			setup: owner.args.Setup, domain: bytes.Clone(c.domain),
			domainSource: func() []byte { return c.f.hash([]byte("different network domain")) },
		}}
		fault := refuse(t, &candidate, true)
		require.ErrorIs(t, fault, ErrHolderDecisionAdmission)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
	})
	t.Run("independent local carrier read unavailable", func(t *testing.T) {
		candidate := *owner
		carrier := *owner.args.RecipientSourceEffect.(*r22UnavailableRecipientCarrier)
		cause := errors.New("test native carrier context read unavailable")
		carrier.err = vm.DRWALocalRecordFault("test native carrier context read", cause)
		candidate.args.RecipientSourceEffect = &carrier
		fault := refuse(t, &candidate, true)
		require.ErrorIs(t, fault, cause)
	})
	t.Run("independent payload digest differs", func(t *testing.T) {
		candidate := *owner
		carrier := *owner.args.RecipientSourceEffect.(*r22UnavailableRecipientCarrier)
		carrier.payload = c.f.hash([]byte("different retained payload"))
		candidate.args.RecipientSourceEffect = &carrier
		refuse(t, &candidate, false)
	})
	t.Run("authenticates exact source prerequisites", func(t *testing.T) {
		selected, effect, err := owner.authenticateDestinationOriginal(tx, c.txHash, input)
		require.NoError(t, err)
		require.Equal(t, tx.RcvAddr, selected.destination)
		require.Equal(t, selected.token, effect.identity.token)
		require.Equal(t, input.CallerAddr, effect.roles.Sender)
		require.Equal(t, c.txHash, effect.roles.OriginalHash)
		require.Equal(t, c.records["source"], effect.item.record)
		require.Equal(t, c.records["member"], effect.member.record)
		require.Equal(t, c.records["funding"], effect.funding.record)
		require.Equal(t, c.records["receipt"], effect.receipt.record)
		after, afterJournal := qualSP224State(t, c.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	})
}
