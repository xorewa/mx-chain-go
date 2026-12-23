package drwa

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	nativeSource "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC in-process funded route. The source original, continuing position,
// retained funding, destination credit/result, native terminal membership,
// source completion and EGLD refund share one signed original and real owners.
// The enclosing H/M/B proofs and route policy remain labelled test topology.

type X40FundedSourceContext struct {
	Owner       *NativeDirectHolderOwner
	Transaction *nativeTx.Transaction
	Hash        []byte
	Lease       *nativeSource.LeaseOriginalAuthentication
	Accounts    state.AccountsAdapter
	Source      nativeSource.NativeValidationSource
	BuiltInCost uint64
	Measurement bool
}

type X40FundedSourceExecutor func(*testing.T, X40FundedSourceContext) (*vmcommon.VMOutput, error)

// X40FundedDestinationOwner is the installed recipient, passed unchanged to
// the V2 publisher in the external-package same-original integration test.
type X40FundedDestinationOwner interface {
	ExecuteDestinationSettlement(*nativeTx.Transaction, []byte, *vmcommon.ContractCallInput, uint64,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
		func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error)
}

type X40FundedDestinationContext struct {
	Owner       X40FundedDestinationOwner
	Transaction *nativeTx.Transaction
	Hash        []byte
	Input       *vmcommon.ContractCallInput
	Reserved    uint64
	Accounts    state.AccountsAdapter
	Source      nativeSource.NativeValidationSource
	Coordinator sharding.Coordinator
	SourceEpoch uint32
}

type X40FundedPublisher func(*testing.T, X40FundedDestinationContext) (*vmcommon.VMOutput, *smartContractResult.SmartContractResult, error)

type x58R52UnavailableHeaderSource struct{ HeaderTimeSource }

func (*x58R52UnavailableHeaderSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return nil, ErrUnavailableHeaderTime
}

// X40RunPaidContinuationWithV2 runs one original through the installed V2
// source prepay/fee owner and destination publisher, then native completion.
func X40RunPaidContinuationWithV2(t *testing.T, source X40FundedSourceExecutor, publisher X40FundedPublisher) {
	require.NotNil(t, source)
	require.NotNil(t, publisher)
	x40RunPaidContinuation(t, source, publisher, false)
}

func X40RunPaidContinuationWithV2OwnerTerminal(t *testing.T, source X40FundedSourceExecutor, publisher X40FundedPublisher) {
	require.NotNil(t, source)
	require.NotNil(t, publisher)
	x40RunPaidContinuation(t, source, publisher, true)
}

func x40RunPaidContinuation(t *testing.T, source X40FundedSourceExecutor, publisher X40FundedPublisher, ownerTerminal bool) {
	x40RunPaidContinuationProfile(t, source, publisher, ownerTerminal,
		CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}, big.NewInt(7), false, false)
}

// X40RunPaidSourceV9Measurement isolates the V2 source admission and debit
// under the complete installed V9 native schedule. The provisional carrier
// price exists only in this test helper.
func X40RunPaidSourceV9Measurement(t *testing.T, source X40FundedSourceExecutor,
	price CarrierPrice, quantity *big.Int) {
	x40RunPaidContinuationProfile(t, source, nil, false, price, quantity, true, true)
}

func x40RunPaidContinuationProfile(t *testing.T, source X40FundedSourceExecutor, publisher X40FundedPublisher,
	ownerTerminal bool, price CarrierPrice, quantity *big.Int, measurement, sourceOnly bool) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomicsAtEpoch(t, 3)
	feeOwner, ok := fee.(interface {
		ComputeFeeForProcessingInEpoch(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
	})
	require.True(t, ok)
	leg, err := carrierLegGas(price)
	require.NoError(t, err)
	refundUnits := leg - price.Destination - price.Success - price.Completion
	initialBalance := big.NewInt(1_000_000_000_000_000_000)
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: initialBalance,
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + price.Source + leg, price: &price, preparePosition: true,
		quantity: quantity,
	})
	_, sourceEpoch, _, _, err := w.ctx.ExecutionCoordinates()
	require.NoError(t, err)
	require.EqualValues(t, 3, sourceEpoch, "native fee epoch must match the selected source block")
	// The selected synthetic FT/profile transfers seven units. Measure the
	// canonical native ESDT amount argument, not the 32-byte test-only bound.
	require.Equal(t, w.quantity.Bytes(), w.input().Arguments[1])
	require.Equal(t, len(quantity.Bytes()), len(w.input().Arguments[1]))
	require.LessOrEqual(t, len(w.input().Arguments[1]), core.MaxLenForESDTIssueMint)
	t.Logf("X40_AMOUNT family=Fungible profile=Q01-B-DIRECT_TRANSFER quantity=%s amount_bytes=%d", w.quantity, len(w.input().Arguments[1]))
	w, owner := x40DirectFTSourceFromPreparedWorld(t, w)
	profileInput := qualR50ProfileInput(t, []byte(`{"params":{"p1_position_bounds":{"max_legs":1,"max_keys":1,"leaf_version":0}}}`))
	profilePin := &qualR50ActiveProfilePin{pin: profileInput.Minimum.ProfileDigest}
	profileParams, err := NewActiveProfileParams(profileInput.Minimum, profileInput.ProfileParams, profilePin)
	require.NoError(t, err)
	current, err := NewNativeDirectPositionContext(w.setup, w.c.a)
	require.NoError(t, err)
	current.bounds = &nativeDirectPositionProfileBounds{setup: w.setup, params: profileParams}
	owner.args.Current = current
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	if measurement {
		active, e := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
		require.NoError(t, e)
		require.Equal(t, builtInCost, active[common.BuiltInCost][core.BuiltInFunctionESDTTransfer])
		owner.args.Builtins.GasMap = active
	} else {
		owner.args.Builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	}
	owner.args.GasSchedule = &sp279Notifier{schedule: owner.args.Builtins.GasMap}
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(owner.args.Builtins)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	owner.args.NativeContainer = creator.BuiltInFunctionContainer()
	owner.args.TransferParser, err = parsers.NewESDTTransferParser(w.source.ProtoMarshalizer)
	require.NoError(t, err)
	owner.args.Classifier = NewShardClassification(&qualSP225Classifier{regulated: map[string]bool{string(w.token): true}})
	owner.args.EnforcedAt = func(uint32, uint64) bool { return true }
	require.True(t, owner.SelectOriginal(w.tx), "the installed native owner must select this original")
	resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
		Setup: w.setup, Funding: w.funding, Source: w.source,
		DataBytes: 512, BaselineBytes: 64,
	})
	require.NoError(t, err)
	carrier, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: owner.args.GasSchedule,
		Continuation: resources, RecordBytes: claudeDirectFTLimits.recordBytes,
		AmountBytes: 32, // labelled test-only bound pending profile-wide review
	})
	require.NoError(t, err)
	owner.args.DirectSource = carrier
	sourceInput := w.input()
	sourceInput.GasProvided = w.tx.GasLimit - fee.ComputeGasLimit(w.tx)
	require.EqualValues(t, builtInCost+price.Source+leg, sourceInput.GasProvided)
	_, _, reader, err := owner.args.Setup.localState(owner.args.Current)
	require.NoError(t, err, "prepared source local state")
	_, err = owner.args.Holder.NativeHolderPolicy().directPolicyForOriginal(reader.current)
	require.NoError(t, err, "prepared source policy")
	_, err = owner.args.Current.CurrentDirectPositionBinding(w.selected().header, w.token)
	require.NoError(t, err, "prepared source position binding")
	payerBeforeSourceAccount, err := w.setup.args.Accounts.GetExistingAccount(payer)
	require.NoError(t, err)
	payerBeforeSource := new(big.Int).Set(payerBeforeSourceAccount.(state.UserAccountHandler).GetBalance())
	require.Equal(t, initialBalance, payerBeforeSource, "authentication fixture must not masquerade as a fee debit")
	prepaid := fee.ComputeTxFee(w.tx)
	require.Positive(t, prepaid.Sign())
	output, err := source(t, X40FundedSourceContext{Owner: owner, Transaction: w.tx,
		Hash: bytes.Clone(w.facts.OriginalHash), Lease: w.lease,
		Accounts: w.setup.args.Accounts, Source: w.source, BuiltInCost: builtInCost, Measurement: measurement})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.EqualValues(t, leg, output.GasRemaining)
	if measurement {
		t.Logf("Y07_O251_V2_SOURCE price=%+v amount_bytes=%d v9_builtin=%d allocated_source=%d reported_gas_used=%d retained_leg=%d", price,
			len(quantity.Bytes()), builtInCost, price.Source, sourceInput.GasProvided-output.GasRemaining, output.GasRemaining)
	}
	require.Zero(t, x25SourceBalance(t, w).Sign())
	payerAfterSourceAccount, err := w.setup.args.Accounts.GetExistingAccount(payer)
	require.NoError(t, err)
	payerAfterSource := new(big.Int).Set(payerAfterSourceAccount.(state.UserAccountHandler).GetBalance())
	require.Equal(t, new(big.Int).Sub(payerBeforeSource, prepaid), payerAfterSource,
		"installed V2 source prepay must debit exactly the native full fee")
	if sourceOnly {
		return
	}
	_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
	require.NoError(t, err)
	sourceProof := x40CommitFundedSourceAndOpenReturn(t, w)
	require.Equal(t, w.facts.OriginalHash, sourceProof.txHash)
	require.Equal(t, w.systemValue(t, w.recordKey(t)), sourceProof.records["source"])
	canonical := x40CanonicalOriginalFromFundedSource(t, w, sourceProof)
	canonical.hold(t, "source", "member", "funding", "receipt")
	nativeOriginal := canonical.original(t)
	require.Equal(t, sourceProof.txHash, nativeOriginal.originalHash)
	_, err = canonical.items(nativeOriginal, canonical.codec, canonical.domain, canonical.effects, canonical.funding)
	require.NoError(t, err)
	recipient := newX25RecipientSettlementForFundedSource(t, w, canonical)
	require.Equal(t, w.facts.OriginalHash, recipient.canonical.txHash)
	require.Equal(t, w.destination, recipient.tx.RcvAddr)
	destinationOutput, destinationResult, err := publisher(t, X40FundedDestinationContext{
		Owner: recipient.owner, Transaction: recipient.tx, Hash: bytes.Clone(sourceProof.txHash),
		Input: recipient.input, Reserved: recipient.input.GasProvided, Accounts: recipient.db,
		Source: w.source, Coordinator: recipient.canonical.coord, SourceEpoch: sourceProof.header.Epoch,
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, destinationOutput.ReturnCode)
	require.NotNil(t, destinationResult)
	keyAtRecipient := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...)
	accountAtRecipient, err := recipient.db.GetExistingAccount(w.destination)
	require.NoError(t, err)
	rawAtRecipient, _, err := accountAtRecipient.(state.UserAccountHandler).RetrieveValue(keyAtRecipient)
	require.NoError(t, err)
	valueAtRecipient := &esdt.ESDigitalToken{}
	require.NoError(t, recipient.owner.args.Source.ProtoMarshalizer.Unmarshal(valueAtRecipient, rawAtRecipient))
	require.Zero(t, valueAtRecipient.Value.Cmp(w.quantity))
	t.Logf("X40_FUNDED_DESTINATION original=%x destination_gas=%d result_gas=%d token_quantity=%s",
		sourceProof.txHash, price.Destination, destinationResult.GasLimit, valueAtRecipient.Value)
	membership := x40CanonicalDestinationResult(t, w, recipient, destinationResult)
	payerAccount, err := w.setup.args.Accounts.GetExistingAccount(payer)
	require.NoError(t, err)
	payerBeforeTerminal := new(big.Int).Set(payerAccount.(state.UserAccountHandler).GetBalance())
	require.Equal(t, payerAfterSource, payerBeforeTerminal)

	raw := w.systemValue(t, w.recordKey(t))
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, raw, claudeDirectFTLimits)
	require.NoError(t, err)
	original, err := w.source.ProtoMarshalizer.Marshal(w.tx)
	require.NoError(t, err)
	_, epoch, nonce, round, err := w.ctx.ExecutionCoordinates()
	require.NoError(t, err)
	r := &claudeDirectFTRetained{w: w, record: record, identity: record.identity,
		raw: raw, original: original, limits: directFTTerminalLimits{dataBytes: 512, baselineBytes: 64},
		executed: &block.HeaderV3{ShardID: w.source.Coordinator.ComputeId(w.destination),
			Epoch: epoch, Nonce: nonce, Round: round}}
	r.storage = r.store(func(key []byte, at uint32) ([]byte, error) {
		if !bytes.Equal(key, w.facts.OriginalHash) || at != record.origin.Epoch {
			return nil, errValueEffectCompletion
		}
		return bytes.Clone(original), nil
	})
	owner.args.OriginalStorage = r.storage
	result := destinationResult
	_, activeHeader, _, err := w.c.n.imp.executingBlock()
	require.NoError(t, err)
	consumer := &block.HeaderV3{}
	require.NoError(t, consumer.Unmarshal(activeHeader))
	require.Equal(t, consumer.Nonce, membership.member.projection.consumerHeader.GetNonce())
	boundary, err := NewRollbackContainment(w.setup.args.Accounts)
	require.NoError(t, err)
	var economics *NativeDirectFTTerminalEconomics
	quote := func(tx *nativeTx.Transaction, sourceEpoch uint32, destination, terminal, refund uint64) (*big.Int, *big.Int, error) {
		if !bytes.Equal(tx.SndAddr, payer) || destination != price.Destination ||
			terminal != price.Success+price.Completion || refund != refundUnits {
			return nil, nil, errValueEffectCompletion
		}
		return feeOwner.ComputeFeeForProcessingInEpoch(tx, terminal, sourceEpoch),
			feeOwner.ComputeFeeForProcessingInEpoch(tx, refund, sourceEpoch), nil
	}
	if ownerTerminal {
		resources, e := NewNativeDirectFTSourceTerminalResources(ArgsNativeDirectFTSourceTerminalResources{
			Carrier: carrier, OriginalBytes: len(original), DataBytes: r.limits.dataBytes,
			BaselineBytes: r.limits.baselineBytes,
		})
		require.NoError(t, e)
		owner.args.SourceTerminalResources = resources
		refuse := func(name string, specimen *smartContractResult.SmartContractResult, hash []byte,
			pricing func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error), want error) {
			t.Run(name, func(t *testing.T) {
				before, journal := qualSP224State(t, w.setup.args.Accounts)
				got, err := owner.ExecuteSourceTerminal(specimen, hash, pricing)
				require.Nil(t, got)
				require.ErrorIs(t, err, want)
				after, afterJournal := qualSP224State(t, w.setup.args.Accounts)
				require.Equal(t, before, after)
				require.Equal(t, journal, afterJournal)
			})
		}
		refuse("missing canonical result", nil, membership.member.memberHash, quote, vm.ErrDRWAExecution)
		refuse("short result hash", result, []byte("short"), quote, vm.ErrDRWAExecution)
		refuse("missing tariff callback", result, membership.member.memberHash, nil, vm.ErrDRWAExecution)
		wrongShard := *result
		wrongShard.RcvAddr = bytes.Clone(result.SndAddr)
		refuse("result not returned to source shard", &wrongShard, membership.member.memberHash, quote, vm.ErrDRWAExecution)
		retainedFinality := owner.args.Holder.finality
		owner.args.Holder.finality = nil
		refuse("missing finality owner", result, membership.member.memberHash, quote, vm.ErrDRWAExecution)
		owner.args.Holder.finality = retainedFinality
		retainedHeaderSource := owner.args.Setup.source
		owner.args.Setup.source = &x58R52UnavailableHeaderSource{}
		refuse("evaluated header unavailable", result, membership.member.memberHash, quote, ErrUnavailableHeaderTime)
		owner.args.Setup.source = retainedHeaderSource
		owner.args.SourceTerminalResources = &NativeDirectFTSourceTerminalResources{}
		refuse("missing terminal bounds", result, membership.member.memberHash, quote, vm.ErrDRWAExecution)
		owner.args.SourceTerminalResources = resources
		wrongHash := bytes.Clone(membership.member.memberHash)
		wrongHash[0] ^= 1
		refuse("result absent from canonical membership", result, wrongHash, quote, ErrFinalityImport)
		// Lane I item 3 (Y02 High 1): the terminal result and its miniblock are
		// read from this node's pools. Not yet in the pool is pending, a
		// miniblock miss node-local; ExecuteSourceTerminal keeps each class
		// (keepNodeLocalFault), only a refusal is public.
		pools := owner.args.Holder.finality.args.RecipientPools
		for _, tc := range []struct {
			name  string
			pools *laneI3RecipientPools
			class vm.DRWAErrorClass
		}{
			{"terminal result not in pool", &laneI3RecipientPools{PoolsHolder: pools, resultMiss: true}, vm.DRWAPending},
			{"terminal miniblock not in pool", &laneI3RecipientPools{PoolsHolder: pools, miniMiss: true}, vm.DRWANodeLocal},
		} {
			t.Run(tc.name, func(t *testing.T) {
				owner.args.Holder.finality.args.RecipientPools = tc.pools
				defer func() { owner.args.Holder.finality.args.RecipientPools = pools }()
				before, journal := qualSP224State(t, w.setup.args.Accounts)
				got, err := owner.ExecuteSourceTerminal(result, membership.member.memberHash, quote)
				require.Nil(t, got)
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.ErrorIs(t, err, ErrFinalityImport, "the cause is kept")
				require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
				after, afterJournal := qualSP224State(t, w.setup.args.Accounts)
				require.Equal(t, before, after)
				require.Equal(t, journal, afterJournal)
			})
		}
		wrongRaw := *result
		wrongRaw.Data = []byte("DRWASettlementReceipt@TEST-ONLY other")
		refuse("result bytes differ from canonical member", &wrongRaw, membership.member.memberHash, quote, errValueEffectCompletion)
		retainedStorage := owner.args.OriginalStorage
		owner.args.OriginalStorage = nil
		refuse("original archive missing", result, membership.member.memberHash, quote, errValueEffectCompletion)
		owner.args.OriginalStorage = retainedStorage
		retainedFunding := owner.args.ValueFunding
		invalidFunding := *retainedFunding
		invalidFunding.args.Limits = RegistrationResourceLimits{}
		owner.args.ValueFunding = &invalidFunding
		refuse("source receipt bounds unavailable", result, membership.member.memberHash, quote, ErrSourceReceiptInvalid)
		owner.args.ValueFunding = retainedFunding
		receiptKey, e := sourceReceiptKey(w.codec, record.roles.OriginalHash)
		require.NoError(t, e)
		originalReceiptRaw := w.systemValue(t, receiptKey)
		receipt, e := decodeSourceReceipt(w.codec, record.roles.OriginalHash, originalReceiptRaw)
		require.NoError(t, e)
		require.True(t, receipt.SourceFeeKnown)
		receipt.SourceFeeKnown = false
		receipt.EnvelopeHash = nil
		unknownFeeRaw, e := encodeSourceReceipt(w.codec, *receipt)
		require.NoError(t, e)
		unknownFee, e := decodeSourceReceipt(w.codec, record.roles.OriginalHash, unknownFeeRaw)
		require.NoError(t, e)
		require.False(t, unknownFee.SourceFeeKnown)
		require.Empty(t, unknownFee.EnvelopeHash)
		w.putSystem(t, receiptKey, unknownFeeRaw)
		refuse("source fee was never certified", result, membership.member.memberHash, quote, ErrSourceReceiptInvalid)
		w.putSystem(t, receiptKey, originalReceiptRaw)
		underfunded := *record
		underfunded.successGas++
		underfundedRaw, _, e := encodeDirectFTSourceRecord(w.codec, w.c.domain, &underfunded, claudeDirectFTLimits)
		require.NoError(t, e)
		w.putSystem(t, w.recordKey(t), underfundedRaw)
		refuse("result below retained success gas", result, membership.member.memberHash, quote, ErrCarrierUnderfunded)
		w.putSystem(t, w.recordKey(t), raw)
		wrongPrice := *record
		wrongPrice.priceIdentity = bytes.Clone(record.priceIdentity)
		wrongPrice.priceIdentity[0] ^= 1
		wrongPriceRaw, _, e := encodeDirectFTSourceRecord(w.codec, w.c.domain, &wrongPrice, claudeDirectFTLimits)
		require.NoError(t, e)
		w.putSystem(t, w.recordKey(t), wrongPriceRaw)
		refuse("retained funding identity differs", result, membership.member.memberHash, quote, errValueEffectCompletion)
		w.putSystem(t, w.recordKey(t), raw)
		refuse("terminal tariff refuses", result, membership.member.memberHash,
			func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error) {
				return nil, nil, errValueEffectCompletion
			}, errValueEffectCompletion)
		economics, err = owner.ExecuteSourceTerminal(result, membership.member.memberHash, quote)
		require.NoError(t, err)
		_, err = w.setup.args.Accounts.(*state.AccountsDB).Commit()
		require.NoError(t, err)
		before, journal := qualSP224State(t, w.setup.args.Accounts)
		duplicate, e := owner.ExecuteSourceTerminal(result, membership.member.memberHash, quote)
		require.NoError(t, e)
		require.Nil(t, duplicate)
		after, afterJournal := qualSP224State(t, w.setup.args.Accounts)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	} else {
		err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			completed, e := owner.completeNativeDirectFTSourceSuccess(op, w.ctx, membership,
				claudeDirectFTLimits, len(original), r.limits, price.Completion)
			if e != nil || completed == nil {
				return nil, e
			}
			receipts, e := newSourceReceiptRecords(w.codec, w.funding.args.Limits, boundary)
			if e != nil {
				return nil, e
			}
			economics, e = owner.settleNativeDirectFTTerminalEconomics(op, receipts, record, w.tx,
				result, membership.member.memberHash, membership.destination, quote)
			if e != nil {
				return nil, e
			}
			return []*vmcommon.VMOutput{completed}, nil
		})
		require.NoError(t, err)
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
	require.EqualValues(t, refundUnits, economics.RefundGas)
	payerAccount, err = w.setup.args.Accounts.GetExistingAccount(payer)
	require.NoError(t, err)
	require.Zero(t, payerAccount.(state.UserAccountHandler).GetBalance().Cmp(
		new(big.Int).Add(payerBeforeTerminal, economics.RefundAtomic)))
	finalBalance := new(big.Int).Set(payerAccount.(state.UserAccountHandler).GetBalance())
	retainedAtomic := fee.ComputeFeeForProcessing(w.tx, leg)
	require.NotNil(t, retainedAtomic)
	sourceFee := new(big.Int).Sub(new(big.Int).Set(prepaid), retainedAtomic)
	destinationFee := feeOwner.ComputeFeeForProcessingInEpoch(w.tx, price.Destination, sourceProof.header.Epoch)
	require.NotNil(t, destinationFee)
	consumed := new(big.Int).Add(new(big.Int).Add(sourceFee, destinationFee), economics.FeeAtomic)
	require.Equal(t, prepaid, new(big.Int).Add(new(big.Int).Set(consumed), economics.RefundAtomic),
		"the full prepay must partition into charged source/destination/terminal fees and return")
	require.Equal(t, consumed, new(big.Int).Sub(initialBalance, finalBalance),
		"payer net debit must equal consumed fee after the native refund")
	t.Logf("X40_CONSERVATION initial=%s prepaid=%s source_fee=%s destination_fee=%s terminal_fee=%s refund=%s final=%s",
		initialBalance, prepaid, sourceFee, destinationFee, economics.FeeAtomic, economics.RefundAtomic, finalBalance)
	require.Equal(t, payer, r.receipt(t).RefundBeneficiary)
	require.Equal(t, membership.member.memberHash, r.receipt(t).TerminalHash)
	require.True(t, r.receipt(t).GasFinal && r.receipt(t).RefundKnown)
	nativeBase := fee.ComputeGasLimit(w.tx)
	require.EqualValues(t, nativeBase+builtInCost+price.Source+leg, w.tx.GasLimit)
	t.Logf("X40_FULL_ROUTE gas_limit=%d native_base=%d built_in=%d source=%d retained_leg=%d destination=%d success_result=%d completion=%d refund_gas=%d outcome=settled",
		w.tx.GasLimit, nativeBase, builtInCost, price.Source, leg, price.Destination,
		price.Success, price.Completion, economics.RefundGas)
}
