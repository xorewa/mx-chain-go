package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: no authority or valid evidence. Any attempt to consult a
// completion collaborator after detecting an unavailable input is a failure.
type gapUnavailableCompletion struct{ t *testing.T }

func (h *gapUnavailableCompletion) Verify(valueEffectIdentity, []byte) error {
	h.t.Fatal("unavailable completion consulted verifier")
	return errValueEffectCompletion
}
func (h *gapUnavailableCompletion) Open(valueEffectIdentity) (bool, error) {
	h.t.Fatal("unavailable completion read effect")
	return false, errValueEffectCompletion
}
func (h *gapUnavailableCompletion) Apply(valueEffectIdentity, []byte, uint64) (*vmcommon.VMOutput, error) {
	h.t.Fatal("unavailable completion tried application")
	return nil, errValueEffectCompletion
}
func (h *gapUnavailableCompletion) IsInterfaceNil() bool { return h == nil }

func TestQualR50GapNativeSourceCompletionUnavailable(t *testing.T) {
	store := integrationtests.CreateInMemoryShardAccountsDB()
	before, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	setup := &SetupShard{args: ArgsSetupShard{Accounts: store}}
	holder := &HolderDecisionAdmission{}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: setup, Holder: holder, ValueFunding: &CarrierFunding{},
	}}
	// Incomplete detached placeholders, not a membership observation or
	// authenticated origin. There is no evaluated block or active operation.
	member := &recipientNativeDirectFTTerminal{owner: &FinalityImport{},
		member: &recipientNativeMember{}, result: &smartContractResult.SmartContractResult{}}
	op := &rollbackOperation{owner: &RollbackContainment{}}
	host := &gapUnavailableCompletion{t}
	header := &HeaderTimeContext{}
	refuse := func() {
		t.Helper()
		out, e := owner.completeNativeDirectFTSourceEffect(op, header, member,
			directFTRecordLimits{}, 0, directFTTerminalLimits{}, host, 0)
		require.ErrorIs(t, e, errValueEffectCompletion)
		require.Nil(t, out)
		after, e := store.RootHash()
		require.NoError(t, e)
		require.Equal(t, before, after)
		require.Equal(t, journal, store.JournalLen())
	}
	// Neither an unattached holder nor an importer without its codecs
	// can supply completion. In both cases no host may be called.
	refuse()
	holder.finality = member.owner
	refuse()
	// Even complete local codec construction cannot make an inactive
	// header a valid evaluated execution context.
	codec, err := newRegistrationRecords(store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	setup.codec = codec
	setup.args.Effects = &OpenEffects{codec: codec}
	owner.args.ValueFunding.codec = codec
	refuse()
}

func TestQualR50GapNativeOriginalArchiveUnavailable(t *testing.T) {
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: &SetupShard{}, Holder: &HolderDecisionAdmission{},
		OriginalStorage: &storageMock.ChainStorerStub{
			GetStorerCalled: func(dataRetriever.UnitType) (storage.Storer, error) {
				t.Fatal("unavailable source tried archive lookup")
				return nil, errValueEffectCompletion
			},
		},
	}}
	// Empty non-authorizing receiver objects: no retained source or result
	// membership, no active journal, no native source evidence.
	member := &recipientNativeDirectFTTerminal{owner: &FinalityImport{},
		member: &recipientNativeMember{}, result: &smartContractResult.SmartContractResult{}}
	record, original, err := owner.readNativeDirectFTCompletionOriginal(
		&rollbackOperation{owner: &RollbackContainment{}}, member, directFTRecordLimits{}, 1)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, record)
	require.Nil(t, original)
}

func TestQualR50GapNativeTerminalWithoutExecutingBlock(t *testing.T) {
	// A detached empty projection is not evidence of membership or a
	// consuming block. The receiver must not infer either.
	f := &FinalityImport{}
	member := &recipientNativeDirectFTTerminal{
		owner: f, member: &recipientNativeMember{projection: &canonicalResultProjection{}},
		result: &smartContractResult.SmartContractResult{},
	}
	require.ErrorIs(t, f.currentNativeDirectFTTerminal(member, SourceReceiptCoordinates{}), ErrFinalityImport)
}

func TestQualR50GapHolderSuccessMissingOperation(t *testing.T) {
	var absent *rollbackOperation
	require.ErrorIs(t, absent.completeHolderSuccess(nil), ErrHolderDecisionAdmission)
	require.ErrorIs(t, (&rollbackOperation{}).completeHolderSuccess(&HolderNativeWriter{}), ErrHolderDecisionAdmission)
}

// TEST ONLY: absent recipient authority. No allocation, policy, result or
// credit may be consulted without an evaluated header.
type gapUnavailableRecipient struct{ t *testing.T }

func (h *gapUnavailableRecipient) VerifyRecipientSettlementAllocation(*HeaderTimeContext, *recipientSourceEffectBinding) (nativeDirectFTRecipientAllocation, error) {
	h.t.Fatal("inactive destination consulted allocation")
	return nativeDirectFTRecipientAllocation{}, vm.ErrDRWAExecution
}
func (h *gapUnavailableRecipient) VerifyRecipientSettlementResult(*HeaderTimeContext, *recipientSourceEffectBinding,
	nativeDirectFTRecipientAllocation, *vmcommon.VMOutput, *smartContractResult.SmartContractResult) error {
	h.t.Fatal("inactive destination verified result")
	return vm.ErrDRWAExecution
}
func (h *gapUnavailableRecipient) VerifyRecipientRefundAllocation(*HeaderTimeContext, *recipientSourceEffectBinding) (nativeDirectFTRecipientAllocation, error) {
	h.t.Fatal("inactive destination consulted refund allocation")
	return nativeDirectFTRecipientAllocation{}, vm.ErrDRWAExecution
}
func (h *gapUnavailableRecipient) VerifyRecipientRefundResult(*HeaderTimeContext, *recipientSourceEffectBinding,
	nativeDirectFTRecipientAllocation, *vmcommon.VMOutput, *smartContractResult.SmartContractResult) error {
	h.t.Fatal("inactive destination verified refund result")
	return vm.ErrDRWAExecution
}
func (h *gapUnavailableRecipient) Classify(string, [][]byte) (bool, error) {
	h.t.Fatal("inactive destination consulted classifier")
	return false, vm.ErrDRWAExecution
}
func (h *gapUnavailableRecipient) CheckTransfer(string, []byte, *vmcommon.ParsedESDTTransfers, *vmcommon.ContractCallInput) error {
	h.t.Fatal("inactive destination consulted gate")
	return vm.ErrDRWAExecution
}
func (h *gapUnavailableRecipient) IsInterfaceNil() bool { return h == nil }

func TestQualR50GapNativeRecipientWithoutEvaluatedHeader(t *testing.T) {
	store := integrationtests.CreateInMemoryShardAccountsDB()
	before, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	setup := &SetupShard{args: ArgsSetupShard{Accounts: store}}
	boundary := &RollbackContainment{}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: setup}}
	reader := &setupLocalStateReader{setup: setup, current: &currentLifecycleReader{boundary: boundary}}
	// No active operation, no source evidence, no authenticated roles.
	// The nonnil objects represent only unavailable receiver inputs.
	unavailable := &gapUnavailableRecipient{t}
	out, result, gas, err := owner.executeNativeDirectFTRecipientSettlement(
		&rollbackOperation{owner: boundary}, reader, nativeValueOriginal{header: &HeaderTimeContext{}},
		&recipientSourceEffectBinding{record: &directFTSourceRecord{}}, &vmcommon.ContractCallInput{},
		positionTransferBinding{}, unavailable, unavailable, 1,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
			t.Fatal("inactive destination constructed result")
			return nil, vm.ErrDRWAExecution
		})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, out)
	require.Nil(t, result)
	require.Zero(t, gas)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, store.JournalLen())
}

func TestQualR50GapHolderSuccessWithoutSource(t *testing.T) {
	var absent *holderNativeClassOwner
	source, required, err := absent.nativeHolderSuccessSource(nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Nil(t, source)
	require.False(t, required)
}
