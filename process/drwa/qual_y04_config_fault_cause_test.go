package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY04RegistrationFreezeCodecKeepsDeterministicClass(t *testing.T) {
	for _, step := range []string{"marshal", "unmarshal"} {
		t.Run(step, func(t *testing.T) {
			w := newClosingLeaseWorld(t, "")
			w.confirmEpoch()
			original := w.candidate.native.source.ProtoMarshalizer
			probe := &claudeAcceptCodec{Marshalizer: original}
			source := w.candidate.native.source
			source.EnableSignedTxWithHash = source.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag)
			source.ProtoMarshalizer = probe
			_, err := nativeValidation.AuthenticateLeaseOriginal(source, w.tx)
			require.NoError(t, err)
			cause := errors.New("synthetic deterministic registration freeze codec fault")
			fault := &claudeAcceptCodec{Marshalizer: original, fault: cause}
			if step == "marshal" {
				fault.failMarshal = probe.marshals + 1
			} else {
				fault.failUnmarshal = probe.unmarshals + 1
			}
			w.candidate.native.source.ProtoMarshalizer = fault
			root, err := w.store.RootHash()
			require.NoError(t, err)
			journal := w.store.JournalLen()
			entered, code, got := w.open(func(*registrationNativeLease) error { return nil })
			require.False(t, entered, "a freeze fault cannot issue a native lease")
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, got, cause)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
			after, err := w.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.store.JournalLen())
		})
	}
}

func TestY04RegistrationNativeCallbackKeepsDeterministicCause(t *testing.T) {
	w := newClosingLeaseWorld(t, "")
	w.confirmEpoch()
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	cause := errors.New("synthetic deterministic native lease callback refusal")
	entered, code, got := w.open(func(*registrationNativeLease) error { return cause })
	require.True(t, entered, "the authenticated original reaches the native callback")
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.store.JournalLen())
}

// This test-only gated function observes the real identifier probe, then
// reports the independent native entry's failure. No account is read.
type y04ObservedProbeFunction struct {
	vmcommon.BuiltinFunctionWithESDTTransferGate
	cause error
}

func (f *y04ObservedProbeFunction) IsInterfaceNil() bool { return f == nil }

func (f *y04ObservedProbeFunction) ProcessBuiltinFunctionWithESDTTransferGate(input *vmcommon.ContractCallInput,
	_ vmcommon.ESDTTransferAccountResolver, gate vmcommon.ESDTTransferGate,
) (*vmcommon.VMOutput, *vmcommon.ParsedESDTTransfers, error) {
	_, _ = gate.Classify(input.Function, [][]byte{[]byte("TOKEN-abcdef")})
	return nil, nil, f.cause
}

func TestY04BuiltInProbeFailureKeepsClassThroughAdmission(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"deterministic", func(e error) error { return e }, vm.DRWADeterministic},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
		{"node-local", func(e error) error { return vm.DRWALocalRecordFault("synthetic native probe", e) }, vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("synthetic native entry failure after identifier probe")
			function := &y04ObservedProbeFunction{cause: tc.wrap(cause)}
			input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer}
			identifiers, err := builtInIdentifiers(function, input)
			require.Empty(t, identifiers)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			admitted := (&BuiltInAdmission{}).AdmitBuiltIn(function, input)
			require.ErrorIs(t, admitted, cause, "first caller retains the same failure")
			require.Equal(t, tc.class, vm.ClassOfDRWAError(admitted))
			require.Equal(t, "DRWA native operation refused", admitted.Error(), "the public text stays fixed")
		})
	}
}

func TestY04DestinationOriginalKeepsHashAndShapeCauses(t *testing.T) {
	r := newX25RecipientSettlement(t)
	_, _, err := r.owner.authenticateDestinationOriginal(r.tx, r.canonical.txHash, r.input)
	require.NoError(t, err, "positive control reaches source authentication")

	cause := errors.New("synthetic original hash serialization failure")
	original := r.owner.args.Source.ProtoMarshalizer
	r.owner.args.Source.ProtoMarshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
		return nil, vm.DRWALocalRecordFault("synthetic original hash", cause)
	}}
	got := r.owner.CheckDestinationOriginal(r.tx, r.canonical.txHash, r.input)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
	r.owner.args.Source.ProtoMarshalizer = original

	bad := *r.input
	bad.AsyncArguments = nil
	got = r.owner.CheckDestinationOriginal(r.tx, r.canonical.txHash, &bad)
	require.ErrorIs(t, got, errDirectHolderRoute, "the shape error remains in the returned chain")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got), "the shape error is deterministic")
}

func y04ExpiredHeader(t *testing.T) *HeaderTimeContext {
	t.Helper()
	clock := qualHeaderTimeOwner(t)
	ctx, err := clock.Begin(&block.MetaBlockV3{Epoch: 10, TimestampMs: 100})
	require.NoError(t, err)
	clock.End(ctx)
	_, _, _, _, err = ctx.ExecutionCoordinates()
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
	return ctx
}

func TestY04RecipientTerminalPreservesCoordinateCause(t *testing.T) {
	w := newClaudeCovRecipientWorld(t)
	c := w.settlementCall(t)
	c.selected.header = y04ExpiredHeader(t)
	require.True(t, c.selected.header.WasBound(), "an expired capability was issued by the native owner")
	output, result, gas, err := w.settle(c)
	require.Nil(t, output)
	require.Nil(t, result)
	require.Zero(t, gas)
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Zero(t, c.baselines, "no result is built after an invalid execution coordinate")
}

func TestY04RecipientRefundPreservesCoordinateCause(t *testing.T) {
	w := newClaudeCovRecipientWorld(t)
	resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
		Setup: w.owner.args.Setup, Funding: w.s.funding, Source: w.owner.args.Source,
		DataBytes: 512, BaselineBytes: 64})
	require.NoError(t, err)
	w.owner.args.RecipientResources = resources
	selected := nativeValueOriginal{header: y04ExpiredHeader(t)}
	result, gas, got := w.owner.bindNativeDirectFTRecipientRefund(selected, w.s.decoded(t),
		&vmcommon.VMOutput{ReturnCode: vmcommon.UserError}, &smartContractResult.SmartContractResult{}, 590)
	require.Nil(t, result)
	require.Zero(t, gas)
	require.ErrorIs(t, got, ErrInactiveHeaderTime)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}

func TestY04RecipientRefundPreservesFinalMarshalCause(t *testing.T) {
	w := newClaudeCovRecipientWorld(t)
	effect := w.s.decoded(t)
	resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
		Setup: w.owner.args.Setup, Funding: w.s.funding, Source: w.owner.args.Source,
		DataBytes: 512, BaselineBytes: 64})
	require.NoError(t, err)
	w.owner.args.RecipientResources = resources
	selected := nativeValueOriginal{header: w.w.setup.context}
	baseline := &smartContractResult.SmartContractResult{Nonce: w.s.tx.Nonce,
		Value: big.NewInt(0), SndAddr: bytes.Clone(w.s.destination), RcvAddr: bytes.Clone(w.s.sender),
		PrevTxHash: bytes.Clone(w.s.originalHash), OriginalTxHash: bytes.Clone(w.s.originalHash),
		GasPrice: w.s.tx.GasPrice, GasLimit: 290, CallType: vmData.DirectCall,
		Data: []byte("ESDTTransfer@746f6b656e@04@757365724572726f72")}
	failure := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, GasRemaining: 0}
	_, _, err = w.owner.bindNativeDirectFTRecipientRefund(selected, effect, failure, baseline, 590)
	require.NoError(t, err, "positive control reaches final result marshal")
	cause := errors.New("synthetic final refund-result marshal failure")
	original := w.owner.args.Source.ProtoMarshalizer
	scrMarshals := 0
	w.owner.args.Source.ProtoMarshalizer = &marshallerMock.MarshalizerStub{
		MarshalCalled: func(obj interface{}) ([]byte, error) {
			if _, ok := obj.(*smartContractResult.SmartContractResult); ok {
				scrMarshals++
				if scrMarshals == 3 {
					return nil, cause
				}
			}
			return original.Marshal(obj)
		},
		UnmarshalCalled: original.Unmarshal,
	}
	result, gas, got := w.owner.bindNativeDirectFTRecipientRefund(selected, effect, failure, baseline, 590)
	require.Nil(t, result)
	require.Zero(t, gas)
	require.Equal(t, 3, scrMarshals)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}

func TestY04DestinationOriginalRetainsEachSourceCause(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*x25RecipientSettlement, error)
		want   error
		class  vm.DRWAErrorClass
	}{
		{"membership read", func(r *x25RecipientSettlement, _ error) {
			r.owner.args.Holder.finality.args.RecipientEvidenceBytes = 0
		}, ErrFinalityImport, vm.DRWANodeLocal},
		{"carrier pending", func(r *x25RecipientSettlement, cause error) {
			carrier := *r.owner.args.RecipientSourceEffect.(*r22UnavailableRecipientCarrier)
			carrier.err = vm.DRWAWorkPending(cause)
			r.owner.args.RecipientSourceEffect = &carrier
		}, nil, vm.DRWAPending},
		{"physical codec bounds", func(r *x25RecipientSettlement, _ error) {
			carrier := *r.owner.args.RecipientSourceEffect.(*r22UnavailableRecipientCarrier)
			carrier.limits.recordBytes = 0
			r.owner.args.RecipientSourceEffect = &carrier
		}, errDirectHolderRoute, vm.DRWANodeLocal},
		{"network domain", func(r *x25RecipientSettlement, _ error) {
			current := r.owner.args.Holder.nativeCurrent
			current.domainSource = func() []byte { return bytes.Repeat([]byte{0x7f}, len(current.domain)) }
		}, ErrHolderDecisionAdmission, vm.DRWANodeLocal},
		{"source effect decode", func(r *x25RecipientSettlement, _ error) {
			carrier := *r.owner.args.RecipientSourceEffect.(*r22UnavailableRecipientCarrier)
			carrier.payload = r.owner.args.Setup.codec.hasher.Compute("synthetic other retained payload")
			r.owner.args.RecipientSourceEffect = &carrier
		}, ErrFinalityImport, vm.DRWADeterministic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newX25RecipientSettlement(t)
			_, _, err := r.owner.authenticateDestinationOriginal(r.tx, r.canonical.txHash, r.input)
			require.NoError(t, err, "positive control reaches this source path")
			cause := errors.New("synthetic destination source failure")
			tc.change(r, cause)
			got := r.owner.CheckDestinationOriginal(r.tx, r.canonical.txHash, r.input)
			if tc.want != nil {
				require.ErrorIs(t, got, tc.want)
			} else {
				require.ErrorIs(t, got, cause)
			}
			require.Equal(t, tc.class, vm.ClassOfDRWAError(got))
			if tc.class == vm.DRWANodeLocal {
				require.ErrorIs(t, got, vm.ErrDRWAExecution)
			} else if tc.class == vm.DRWADeterministic {
				require.NotErrorIs(t, got, vm.ErrDRWAExecution)
			}
		})
	}
}

func TestY04DestinationSettlementKeepsLocalReaderFailure(t *testing.T) {
	r := newX25RecipientSettlement(t)
	root, journal := qualSP224State(t, r.db)
	r.owner.args.Setup.args.AmountBytes = 0 // invalid physical bound, read-only refusal
	called := false
	output, err := r.owner.ExecuteDestinationSettlement(r.tx, r.canonical.txHash, r.input, claudeCovSettlementGas,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
			called = true
			return nil, nil
		}, func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
			called = true
			return nil
		})
	require.Nil(t, output)
	require.ErrorIs(t, err, errSetupLocalState)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.False(t, called, "no result or publication after the local reader fails")
	after, afterJournal := qualSP224State(t, r.db)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestY04InitialShardHistoryKeepsExecutingReadCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	cause := errors.New("synthetic executing header serialization fault")
	original := x.f.args.Marshaller
	x.f.args.Marshaller = &marshallerMock.MarshalizerStub{
		MarshalCalled: func(obj interface{}) ([]byte, error) {
			if obj == x.header {
				return nil, cause
			}
			return original.Marshal(obj)
		},
		UnmarshalCalled: original.Unmarshal,
	}
	got := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}

func TestY04DestinationOriginalKeepsSelectedParserCause(t *testing.T) {
	r := newX25RecipientSettlement(t)
	_, _, err := r.owner.authenticateDestinationOriginal(r.tx, r.canonical.txHash, r.input)
	require.NoError(t, err)
	cause := errors.New("synthetic selected original parse failure")
	r.owner.args.Source.ArgsParser = &testscommon.ArgumentParserMock{
		ParseCallDataCalled: func(string) (string, [][]byte, error) { return "", nil, cause },
	}
	got := r.owner.CheckDestinationOriginal(r.tx, r.canonical.txHash, r.input)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}

func TestY04DestinationOriginalKeepsHeldTrieReadCause(t *testing.T) {
	r := newX25RecipientSettlement(t)
	_, _, err := r.owner.authenticateDestinationOriginal(r.tx, r.canonical.txHash, r.input)
	require.NoError(t, err, "positive control reaches the held-trie read")
	root, journal := qualSP224State(t, r.db)
	r.owner.args.Setup.args.Effects = nil
	got := r.owner.CheckDestinationOriginal(r.tx, r.canonical.txHash, r.input)
	require.ErrorIs(t, got, ErrFinalityImport)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
	after, afterJournal := qualSP224State(t, r.db)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestY04DestinationSettlementKeepsPostCreditBindingCause(t *testing.T) {
	r := newX25RecipientSettlement(t)
	root, journal := qualSP224State(t, r.db)
	cause := errors.New("synthetic post-credit current-position read failure")
	bindings := 0
	r.current.onBinding = func() error {
		bindings++
		if bindings == 3 { // native credit makes the second read before resultOwner
			return cause
		}
		return nil
	}
	resultCalls, publishCalls := 0, 0
	hash := r.canonical.txHash
	makeResult := func(_ *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
		resultCalls++
		return &smartContractResult.SmartContractResult{Nonce: r.tx.Nonce + 1, Value: big.NewInt(0),
			RcvAddr: bytes.Clone(r.tx.SndAddr), SndAddr: bytes.Clone(r.tx.RcvAddr), GasPrice: r.tx.GasPrice,
			GasLimit: gas, PrevTxHash: bytes.Clone(hash), OriginalTxHash: bytes.Clone(hash), CallType: vmData.DirectCall}, nil
	}
	out, got := r.owner.ExecuteDestinationSettlement(r.tx, hash, r.input, claudeCovSettlementGas, makeResult,
		func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
			publishCalls++
			return nil
		})
	require.Nil(t, out)
	require.Equal(t, 3, bindings, "the third binding read is the post-credit recheck")
	require.Equal(t, 1, resultCalls, "the native credit reached its result owner before the recheck")
	require.Zero(t, publishCalls, "a failed recheck cannot publish")
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
	after, afterJournal := qualSP224State(t, r.db)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestY04DestinationSettlementKeepsCurrentReaderCauses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inject func(*x25RecipientSettlement, error)
	}{
		{"dependency read", func(r *x25RecipientSettlement, cause error) {
			gate := r.owner.args.Holder.args.Dependencies
			gate.codec.state.accounts = &y04AccountReadFault{AccountsAdapter: gate.codec.state.accounts, cause: cause}
		}},
		{"position read", func(r *x25RecipientSettlement, cause error) {
			r.current.err = cause
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newX25RecipientSettlement(t)
			root, journal := qualSP224State(t, r.db)
			cause := errors.New("synthetic deterministic current reader failure")
			tc.inject(r, cause)
			called := false
			out, got := r.owner.ExecuteDestinationSettlement(r.tx, r.canonical.txHash, r.input, claudeCovSettlementGas,
				func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
					called = true
					return nil, nil
				}, func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
					called = true
					return nil
				})
			require.Nil(t, out)
			require.False(t, called, "an unavailable current reader cannot build or publish a result")
			require.ErrorIs(t, got, cause)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
			after, afterJournal := qualSP224State(t, r.db)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

func TestY04InitialShardHistoryKeepsCandidateDecodeCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	cause := errors.New("synthetic candidate decode failure")
	original := x.f.args.Marshaller
	x.f.args.Marshaller = &marshallerMock.MarshalizerStub{
		MarshalCalled: original.Marshal,
		UnmarshalCalled: func(obj interface{}, raw []byte) error {
			if _, ok := obj.(*block.HeaderV3); ok {
				return cause
			}
			return original.Unmarshal(obj, raw)
		},
	}
	got := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	require.ErrorIs(t, got, ErrFinalityImport)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}

type y04DeterministicRootReadFault struct {
	state.AccountsAdapter
	root  []byte
	cause error
}

type y04AccountReadFault struct {
	state.AccountsAdapter
	cause error
}

func (f *y04AccountReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, core.SystemAccountAddress) {
		return nil, f.cause
	}
	return f.AccountsAdapter.GetExistingAccount(address)
}

func (f *y04DeterministicRootReadFault) GetTrie(root []byte) (common.Trie, error) {
	if bytes.Equal(root, f.root) {
		return nil, f.cause
	}
	return f.AccountsAdapter.GetTrie(root)
}

func TestY04InitialShardHistoryKeepsBindingCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	cause := errors.New("synthetic deterministic genesis root read failure")
	original := x.f.holderPrior.codec.state.accounts
	x.f.holderPrior.codec.state.accounts = &y04DeterministicRootReadFault{
		AccountsAdapter: original, root: x.binding.GenesisRoot, cause: cause,
	}
	got := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	require.ErrorIs(t, got, ErrFinalityImport)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}

func TestY04InitialShardHistoryKeepsAnchorSelectionCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	cause := errors.New("synthetic native anchor validation failure")
	x.f.args.Validator = &processMocks.HeaderValidatorMock{
		IsHeaderConstructionValidCalled: func(data.HeaderHandler, data.HeaderHandler) error { return cause },
	}
	got := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	require.ErrorIs(t, got, ErrFinalityImport)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}

func TestY04InitialShardHistoryKeepsPostReadBindingCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	identity := x.f.args.InitialPlaneDeploymentIdentity
	reads := 0
	x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
		reads++
		return identity()
	}
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	lastRead := reads
	require.Greater(t, lastRead, 3, "the final identity read follows entry binding and the history reader")
	reads = 0
	x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
		reads++
		if reads == lastRead { // the final identity read is in the post-read binding
			changed := *identity()
			changed.domain = []byte("different committed deployment")
			return &changed
		}
		return identity()
	}
	got := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	require.ErrorIs(t, got, ErrFinalityImport)
	require.Equal(t, lastRead, reads, "identity changes only in the post-read binding")
	require.ErrorIs(t, got, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
}

func TestY04InitialShardHistoryKeepsPostReadExecutingCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	cause := errors.New("synthetic post-read executing serialization failure")
	original := x.f.args.Marshaller
	x.source.afterRead = func() {
		x.f.args.Marshaller = &marshallerMock.MarshalizerStub{
			MarshalCalled: func(obj interface{}) ([]byte, error) {
				if obj == x.header {
					return nil, cause
				}
				return original.Marshal(obj)
			},
			UnmarshalCalled: original.Unmarshal,
		}
	}
	got := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	require.ErrorIs(t, got, ErrFinalityImport)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
}
