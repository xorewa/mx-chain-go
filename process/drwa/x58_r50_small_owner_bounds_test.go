package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x58RootAckEvidencePresent struct{ RootAckEvidenceSource }

func (*x58RootAckEvidencePresent) IsInterfaceNil() bool { return false }

func TestX58R50RetainedOwnerBoundsRefusals(t *testing.T) {
	require.ErrorIs(t, InstallEmergencyMetachainCarrierName(nil), ErrCarrierNotExecutableOnMetachain)
	// The terminal limits are constructor inputs. A source result must not
	// accept them from an incoming continuation.
	var missing *NativeDirectFTSourceTerminalResources
	_, _, _, err := missing.SourceTerminalBounds()
	require.Error(t, err)
	carrier := &NativeDirectFTSourceCarrierOwner{args: ArgsNativeDirectFTSourceCarrierOwner{
		Setup:       &SetupShard{codec: &registrationRecords{maxBytes: 4096}},
		RecordBytes: 1024, AmountBytes: 32,
	}}
	_, err = NewNativeDirectFTSourceTerminalResources(ArgsNativeDirectFTSourceTerminalResources{
		Carrier: carrier, OriginalBytes: 128, DataBytes: 4097, BaselineBytes: 64,
	})
	require.Error(t, err)
	owner, err := NewNativeDirectFTSourceTerminalResources(ArgsNativeDirectFTSourceTerminalResources{
		Carrier: carrier, OriginalBytes: 128, DataBytes: 1024, BaselineBytes: 64,
	})
	require.NoError(t, err)
	limits, original, terminal, err := owner.SourceTerminalBounds()
	require.NoError(t, err)
	require.Equal(t, 1024, limits.recordBytes)
	require.Equal(t, 128, original)
	require.Equal(t, 1024, terminal.dataBytes)
	require.Equal(t, 64, terminal.baselineBytes)

	var missingAck *RootGasPhaseAckOutcome
	require.Nil(t, missingAck.GasOwner())
	gas := &RootGasPhaseOwner{}
	require.Same(t, gas, (&RootGasPhaseAckOutcome{gas: gas}).GasOwner())

	var missingFunding *CarrierFunding
	_, err = missingFunding.CurrentPrice("directFT")
	require.ErrorIs(t, err, ErrCarrierFunding)
	_, err = (&CarrierFunding{}).CurrentPrice("directFT")
	require.ErrorIs(t, err, ErrCarrierFunding)
	price, err := (&CarrierFunding{args: ArgsCarrierFunding{Prices: &sp238UnpricedActivation{zero: true}}}).CurrentPrice("directFT")
	require.NoError(t, err)
	require.Equal(t, CarrierPrice{}, price)
	var missingFinality *FinalityImport
	_, err = missingFinality.NativeActiveProfileParamsAt(&HeaderTimeContext{})
	require.Error(t, err)
	_, err = (&FinalityImport{activeProfileParams: &ActiveProfileParams{}}).NativeActiveProfileParamsAt(&HeaderTimeContext{})
	require.Error(t, err)

	// Owner entry 331 option C: a shard carrier is off the user-callable
	// built-in surface; only its native delivery reaches it.
	require.False(t, (&RootNativeReplicaCarrier{}).IsActive())
	require.True(t, NativeCarrier((&RootNativeReplicaCarrier{})).IsDRWANativeCarrier())
	require.False(t, (&RootGasPhaseAckOutcome{}).IsInterfaceNil())
	require.False(t, (&RootGasPhaseOwner{}).IsInterfaceNil())
	require.False(t, (&RootNativeAckCredit{}).IsInterfaceNil())
	require.False(t, (&NativeDirectFTSourceTerminalResources{}).IsInterfaceNil())
	require.False(t, (&nativeDirectFTRefundGate{}).IsInterfaceNil())

	cause := errors.New("synthetic destination refusal")
	failure := &NativeDirectFTDestinationFailure{cause: cause, output: &vmcommon.VMOutput{ReturnCode: vmcommon.UserError}}
	require.ErrorContains(t, failure, "synthetic destination refusal")
	require.ErrorIs(t, failure, cause)
	require.True(t, failure.IsNativeDirectFTDestinationFailure())
	require.Equal(t, vmcommon.UserError, failure.ReturnCode())
	require.Equal(t, vmcommon.ExecutionFailed, (*NativeDirectFTDestinationFailure)(nil).ReturnCode())
	require.Nil(t, (*CanonicalDirectFTPaidIndex)(nil).Proof())
	_, _, _, present := (*CanonicalDirectFTPaidIndex)(nil).Snapshot()
	require.False(t, present)
	require.Error(t, (*nativeDirectFTRefundPositionHost)(nil).VerifyLocalSetupState(nil, lifecycleReadView{}, nil, nil))
	classified, err := (*nativeDirectFTRefundGate)(nil).Classify("", nil)
	require.Error(t, err)
	require.False(t, classified)
	require.Error(t, (*nativeDirectFTRefundGate)(nil).CheckTransfer("", nil, nil, nil))
	refundGate := &nativeDirectFTRefundGate{source: []byte{1}, recipient: []byte{2},
		token: []byte("TOKEN-abcdef"), quantity: big.NewInt(7)}
	parsed := &vmcommon.ParsedESDTTransfers{RcvAddr: []byte{2}, ESDTTransfers: []*vmcommon.ESDTTransfer{{
		ESDTTokenName: []byte("FOREIGN-abcdef"), ESDTTokenType: uint32(core.Fungible), ESDTValue: big.NewInt(7),
	}}}
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer, RecipientAddr: []byte{2},
		VMInput: vmcommon.VMInput{CallerAddr: []byte{1}, ReturnCallAfterError: true}}
	require.Error(t, refundGate.CheckTransfer(core.BuiltInFunctionESDTTransfer, []byte{1}, parsed, input),
		"a foreign FT leg cannot be credited as the original refund")
	require.Error(t, (*RootGasPhaseOwner)(nil).BindRetrySource(nil))
	require.Error(t, (&RootNativeWriter{gas: &RootGasPhaseOwner{}}).Advance())
	_, err = (&RootNativeReplicaCarrier{}).ProcessBuiltinFunction(nil, nil, nil)
	require.Error(t, err)
	_, _, err = (*NativeDirectFTSourceCarrierOwner)(nil).nativeRecipientSourceContext(nil, nil)
	require.Error(t, err)
	_, err = NewRootGasPhaseAckOutcome(nil, nil, nil)
	require.Error(t, err)
	rootWriter := &RootNativeWriter{}
	_, err = NewRootGasPhaseAckOutcome(&RootGasPhaseOwner{writer: rootWriter},
		&RootNativeAckCredit{writer: rootWriter}, &x58RootAckEvidencePresent{})
	require.Error(t, err, "an ACK source must be bound to the exact gas credit owner")
	require.Error(t, InstallRootGasPhaseAckOutcome(nil, nil))
	require.Error(t, InstallRootGasPhaseOwner(nil, nil))
	_, err = NewRootNativeReplicaCarrier(nil)
	require.Error(t, err)
	_, err = NewRootNativeReplicaCarrier(&RootNativeReplicaWriter{base: rootWriter})
	require.Error(t, err, "a replica without a paid source cannot install")
	_, err = NewRootNativeAckCredit(nil, nil)
	require.Error(t, err)
	_, err = NewRootNativeAckCredit(&RootNativeWriter{codec: &registrationRecords{}, boundary: &RollbackContainment{}},
		&ConvergenceHost{})
	require.Error(t, err, "ACK credit requires the canonical selected source")
	_, err = NewRootNativeAckCredit(&RootNativeWriter{codec: &registrationRecords{}, boundary: &RollbackContainment{},
		source: &RootCanonicalAckSource{credits: &RootNativeAckCredit{}}}, &ConvergenceHost{})
	require.Error(t, err, "a prior ACK credit binding cannot be replaced")
	quote := RootGasQuote{PriceIdentity: bytes.Repeat([]byte{0x42}, 32)}
	for i := range quote.Phases {
		quote.Phases[i] = RootGasPhaseQuote{Source: 1, Destination: 1, Success: 1, Refund: 1, Completion: 1}
	}
	quote.Phases[4] = RootGasPhaseQuote{Source: 1}
	require.True(t, rootGasQuoteValid(quote))
	quote.Phases[4].Destination = 1
	require.False(t, rootGasQuoteValid(quote), "terminal source work cannot claim a destination leg")
	quote.PriceIdentity = nil
	require.False(t, rootGasQuoteValid(quote), "a root quote without its price identity cannot bind the payer")
	require.False(t, exactRepairReleaseRoster([]uint32{0}, 2), "a partial shard roster cannot release a repair")
	require.True(t, exactRepairReleaseRoster([]uint32{0, 1, core.MetachainShardId}, 2))
	require.False(t, exactRepairReleaseRoster([]uint32{0, 0, core.MetachainShardId}, 2), "duplicate shard")
	require.False(t, exactRepairReleaseRoster([]uint32{0, 1, 2}, 2), "a third execution shard cannot replace metachain")
	require.False(t, exactRepairReleaseRoster([]uint32{0, 2, core.MetachainShardId}, 2), "foreign shard")
	missingConvergence := &NativeConvergenceRecordOwner{gate: &LocalDependencyGate{codec: &registrationRecords{
		state: &protectedState{accounts: &x58MissingSystemAccount{}},
	}}}
	_, err = missingConvergence.record([]byte("synthetic retained head"))
	require.ErrorIs(t, err, ErrNativeConvergenceFamilyUnavailable)
}
