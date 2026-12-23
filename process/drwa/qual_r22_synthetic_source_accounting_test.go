package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Entry 264, synthetic component state only. The real native processor
// authenticates a signed guarded V3 test original; the existing unavailable
// carrier refuses it. The independent accounting component runs on a fresh
// in-memory trie initialized by the real genesis writer. No carrier, finality,
// holder authorization, network execution, or positive-route credit is made.
func TestQualR22SyntheticNativeSourceAccountingWithGenuineOriginal(t *testing.T) {
	calls := 0
	qualNativeDirectHolderOwnerRefusesUnavailable(t, true, true, qualValueRemoteBatchSourceUnavailable, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
		unavailable := owner.args.BatchSource.(*qualF6UnavailableBatchSource)
		selected, err := owner.selectedOriginal(tx)
		require.NoError(t, err)
		unavailable.observe = func(header *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) {
			calls++
			require.True(t, auth.MatchesOriginal(tx, owner.args.Setup.args.Coordinator.SelfId()))
			r22ExerciseSyntheticNativeSourceAccounting(t, header, auth, selected.token, selected.destination)
		}
	})
	require.Equal(t, 1, calls)
}

func r22ExerciseSyntheticNativeSourceAccounting(t *testing.T, header *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization, token, destination []byte) {
	t.Helper()
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	require.NoError(t, err)
	facts := auth.Snapshot()
	require.Equal(t, shard, facts.SourceShard)
	require.True(t, facts.Guarded && facts.Relayed)

	// Separate test-only store, no mutations of the processor's read-only
	// source observation. All retained record writes use the real writers.
	args := qualReaderArgs(false)
	db := &sp222FaultStore{qualNativeStore: &qualNativeStore{AccountsAdapter: qualGenesisAccountsFromArgs(t, args)}}
	input, limits := qualStageAData(t)
	require.NoError(t, InitializeProgrammeGenesis(db, input, limits, args.Marshaller, args.Hasher, epoch))
	_, err = db.Commit()
	require.NoError(t, err)
	class := "DIRECT_BATCH"
	price := sp279Old // existing synthetic fixture tariff, not adopted
	notifier := &sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{class: price})}
	prices, err := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	resource := RegistrationResourceLimits{Records: limits.Records, RetainedBytes: limits.RetainedBytes, NewRecordsPerEpoch: limits.NewRecordsPerEpoch}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: db, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Block:  &sp223Block{epoch: epoch, hash: []byte("synthetic component block"), header: []byte("synthetic component header")},
		Prices: prices, Limits: resource, RecordBytes: limits.RecordBytes})
	require.NoError(t, err)
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: db, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: limits.RecordBytes})
	require.NoError(t, err)
	identity := valueEffectIdentity{class: class, token: bytes.Clone(token), effect: args.Hasher.Compute("synthetic component effect"), commitment: args.Hasher.Compute("synthetic component commitment")}
	total := sp279Total(price, 1)
	newAccounting := func(gas uint64) *nativeValueSourceAccounting {
		return &nativeValueSourceAccounting{token: bytes.Clone(token), source: bytes.Clone(facts.Sender), destination: bytes.Clone(destination),
			sourceAuth: auth, funding: funding, effects: effects, available: gas, remote: true, stores: []state.AccountsAdapter{db}}
	}
	// If the accumulator is absent, a successful funding write must be
	// rolled back with the failed member write.
	noAccumulatorRoot, err := db.RootHash()
	require.NoError(t, err)
	noAccumulator, err := NewRollbackContainment(db)
	require.NoError(t, err)
	err = noAccumulator.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(noAccumulator, db, func() error {
			return newAccounting(total).reserve(class, identity)
		})
	})
	require.ErrorIs(t, err, ErrOpenEffects)
	held, err := funding.Read(class, identity.effect)
	require.NoError(t, err)
	require.Nil(t, held)
	current, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, noAccumulatorRoot, current)
	require.Zero(t, db.JournalLen())
	require.NoError(t, effects.Initialize(token))
	root, err := db.Commit()
	require.NoError(t, err)

	absence := func(boundary *RollbackContainment) {
		retained, e := funding.Read(class, identity.effect)
		require.NoError(t, e)
		require.Nil(t, retained)
		count, _, e := effects.Read(token)
		require.NoError(t, e)
		require.Zero(t, count)
		rr, e := newSourceReceiptRecords(funding.codec, resource, boundary)
		require.NoError(t, e)
		_, e = rr.readLocal(facts.OriginalHash)
		require.ErrorIs(t, e, ErrSourceReceiptNotFound)
		current, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, current)
		require.Zero(t, db.JournalLen())
	}
	fault := errors.New("synthetic later component failure")
	clock := qualHeaderTimeOwner(t)
	otherShard, err := clock.Begin(&block.HeaderV3{ShardID: shard + 1, Epoch: 10, Nonce: nonce, Round: round, TimestampMs: 20, ChainID: []byte("synthetic")})
	require.NoError(t, err)
	defer clock.End(otherShard)
	expiredClock := qualHeaderTimeOwner(t)
	expired, err := expiredClock.Begin(&block.HeaderV3{ShardID: shard, Epoch: 10, Nonce: nonce, Round: round, TimestampMs: 20, ChainID: []byte("synthetic")})
	require.NoError(t, err)
	expiredClock.End(expired)
	_, _, _, _, expiryError := expired.ExecutionCoordinates()
	require.Error(t, expiryError)

	for _, tc := range []struct {
		name                       string
		gas                        uint64
		fail                       error
		reserveFault, receiptFault string
		receiptFaultAt             int
		receiptWithoutBoundary     bool
		alter                      func(*nativeValueSourceAccounting)
		receiptHeader              *HeaderTimeContext
	}{
		{name: "local operation has no remote reservation", gas: total, fail: errOrderedBatch, alter: func(a *nativeValueSourceAccounting) { a.remote = false }},
		{name: "original source does not match bound observation", gas: total, fail: errOrderedBatch, alter: func(a *nativeValueSourceAccounting) { a.source = bytes.Clone(destination) }},
		{name: "source system account unavailable", gas: total, fail: errSP222Fault, reserveFault: "load"},
		{name: "prior source receipt read unavailable", gas: total, fail: errSP222Fault, reserveFault: "read"},
		{name: "underfunded", gas: total - 1, fail: ErrCarrierUnderfunded},
		{name: "wrong owning shard header", gas: total, fail: errOrderedBatch, receiptHeader: otherShard},
		{name: "expired header lease", gas: total, fail: expiryError, receiptHeader: expired},
		{name: "receipt writer unavailable without owning rollback", gas: total, fail: ErrSourceReceiptInvalid, receiptWithoutBoundary: true},
		{name: "receipt save unavailable", gas: total, fail: errSP222Fault, receiptFault: "save", receiptFaultAt: 1},
		{name: "receipt readback unavailable", gas: total, fail: errSP222Fault, receiptFault: "load", receiptFaultAt: 2},
		{name: "rollback after retained receipt", gas: total, fail: fault},
		{name: "committed component", gas: total},
	} {
		t.Run(tc.name, func(t *testing.T) {
			boundary, e := NewRollbackContainment(db)
			require.NoError(t, e)
			accounting := newAccounting(tc.gas)
			require.True(t, accounting.readyToReserve())
			if tc.alter != nil {
				tc.alter(accounting)
			}
			e = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				db.kind, db.at, db.count = tc.reserveFault, 1, 0
				e := op.withWrite(boundary, db, func() error { return accounting.reserve(class, identity) })
				db.kind = ""
				if e != nil {
					return nil, e
				}
				require.Equal(t, total, accounting.reservation.Total)
				require.Equal(t, sp279Leg(price), accounting.reservation.LegGas)
				require.Zero(t, accounting.reservation.Remaining)
				require.True(t, sameNativeValueEffect(identity, *accounting.identity))
				require.NoError(t, accounting.verifyOpen())
				if tc.receiptHeader == nil {
					tc.receiptHeader = header
				}
				db.kind, db.at, db.count = tc.receiptFault, tc.receiptFaultAt, 0
				receiptBoundary := boundary
				if tc.receiptWithoutBoundary {
					receiptBoundary = nil
				}
				e = accounting.recordPendingSourceReceipt(op, receiptBoundary, tc.receiptHeader)
				db.kind = ""
				if e != nil {
					return nil, e
				}
				if tc.fail != nil {
					return nil, tc.fail
				}
				return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
			})
			if tc.fail != nil {
				require.ErrorIs(t, e, tc.fail)
				absence(boundary)
				return
			}
			require.NoError(t, e)
			roots, outputs, e := boundary.Commit()
			require.NoError(t, e)
			require.Len(t, roots, 1)
			require.Len(t, outputs, 1)
			require.NotEqual(t, root, roots[0])
			require.Zero(t, db.JournalLen())
			retained, e := funding.Read(class, identity.effect)
			require.NoError(t, e)
			require.Equal(t, CarrierOpen, retained.Phase)
			require.Equal(t, price, retained.Price)
			require.False(t, retained.HasOutcome(0))
			count, _, e := effects.Read(token)
			require.NoError(t, e)
			require.EqualValues(t, 1, count)
			next, e := NewRollbackContainment(db)
			require.NoError(t, e)
			rr, e := newSourceReceiptRecords(funding.codec, resource, next)
			require.NoError(t, e)
			receipt, e := rr.readLocal(facts.OriginalHash)
			require.NoError(t, e)
			require.Equal(t, facts.FeePayer, receipt.Payer)
			require.Equal(t, SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}, receipt.Source)
			require.Equal(t, receipt.Source, receipt.Updated)
			require.Equal(t, SourceReceiptPending, receipt.Outcome)
			require.False(t, receipt.Completed)
			require.False(t, receipt.GasFinal)
			require.False(t, receipt.RefundKnown)
			require.Equal(t, make([]byte, len(core.SystemAccountAddress)), receipt.RefundBeneficiary)
			duplicate := newAccounting(total)
			e = next.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				e := op.withWrite(next, db, func() error { return duplicate.reserve(class, identity) })
				return nil, e
			})
			require.ErrorIs(t, e, errOrderedBatch)
			current, e := db.RootHash()
			require.NoError(t, e)
			require.Equal(t, roots[0], current)
			require.Zero(t, db.JournalLen())

			// Retained native state must remain open on both ledgers.
			// Each storage fault is genuinely read from the same component
			// store, and neither a missing member nor a terminal funding
			// record can be mistaken for an open liability.
			for _, at := range []int{1, 2, 3} {
				db.kind, db.at, db.count = "read", at, 0
				require.ErrorIs(t, accounting.verifyOpen(), errSP222Fault)
				db.kind = ""
				require.NoError(t, accounting.verifyOpen())
			}
			for _, phase := range []string{"closed funding", "removed member"} {
				rollback, e := NewRollbackContainment(db)
				require.NoError(t, e)
				e = rollback.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, op.withWrite(rollback, db, func() error {
						if phase == "closed funding" {
							out, e := funding.Outcome(class, identity.effect, 0, price.Completion)
							require.NoError(t, e)
							require.True(t, out.Terminal)
						} else {
							require.NoError(t, effects.Remove(token, identity.effect, identity.commitment))
						}
						return accounting.verifyOpen()
					})
				})
				require.ErrorIs(t, e, errOrderedBatch)
				current, e := db.RootHash()
				require.NoError(t, e)
				require.Equal(t, roots[0], current)
				require.Zero(t, db.JournalLen())
				require.NoError(t, accounting.verifyOpen())
			}
		})
	}
}

// Install every available concrete native reader and accounting owner on the
// normal signed transaction fixture. The independent source-effect interface
// still has no concrete producer in this candidate; the explicitly refusing
// dependency proves that current/position prerequisites precede its use.
func TestQualR22NativeValueInstalledComponentReadersStillNeedProducer(t *testing.T) {
	for _, row := range []struct {
		name            string
		route           qualNativeValueRoute
		guardian, relay bool
	}{
		{"local", qualValueLocalFT, false, false},
		{"remote", qualValueRemoteFTSource, false, false},
		{"guarded remote", qualValueRemoteFTSource, true, false},
		{"relayed remote", qualValueRemoteFTSource, false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			unavailable := &f2UncalledNativeSourceEffectOwner{}
			qualNativeDirectHolderOwnerRefusesUnavailable(t, row.guardian, row.relay, row.route, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
				require.NoError(t, owner.args.Holder.BindNativeCurrentControl(owner.args.Setup))
				current, err := NewNativeDirectPositionContext(owner.args.Setup, owner.args.Holder)
				require.NoError(t, err)
				owner.args.Current = current
				selected, err := owner.selectedOriginal(tx)
				require.NoError(t, err)
				_, epoch, _, _, err := selected.header.ExecutionCoordinates()
				require.NoError(t, err)
				notifier := &sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: sp279Old})}
				prices, err := NewGasScheduleCarrierPricing(notifier)
				require.NoError(t, err)
				codec := owner.args.Setup.codec
				funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: owner.args.Setup.args.Accounts, Marshaller: codec.marshaller, Hasher: codec.hasher,
					Block:  &sp223Block{epoch: epoch, hash: []byte("synthetic fixture"), header: []byte("synthetic fixture")},
					Prices: prices, Limits: sp223Ample(), RecordBytes: codec.maxBytes})
				require.NoError(t, err)
				owner.args.ValueFunding = funding
				owner.args.DirectSource = unavailable
				owner.args.PositiveAmountBytes = 32 // labelled synthetic width, not a resource grant
				owner.args.DirectHolderGas = sp279Old.Source
				_, err = current.CurrentDirectPositionBinding(selected.header, selected.token)
				require.ErrorIs(t, err, errDirectHolderRoute)
			})
			require.Zero(t, unavailable.calls)
		})
	}
}

// Valid ordinary token and application envelopes stay outside the protected
// holder selector. Disabling enforcement or losing an existing native
// provider cannot select the genuine original on the test owner.
func TestQualR22NativeValueSelectorOrdinaryClassesAndProviders(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTSource, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
		ordinary := *tx
		ordinary.RcvAddr = bytes.Clone(tx.SndAddr)
		ordinary.Data = []byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@02@%x@00@01@%x@00@01", tx.RcvAddr, []byte("ORDINARY-abcdef"), []byte(vmcommon.EGLDIdentifier)))
		require.False(t, owner.SelectOriginal(&ordinary))
		ordinary.Data = []byte(fmt.Sprintf("ESDTNFTTransfer@%x@01@01@%x", []byte("ORDINARY-abcdef"), tx.RcvAddr))
		require.False(t, owner.SelectOriginal(&ordinary))
		ordinary.RcvAddr = bytes.Clone(tx.RcvAddr)
		ordinary.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@01@%x", []byte("ORDINARY-abcdef"), []byte("application")))
		require.False(t, owner.SelectOriginal(&ordinary))
		disabled := *owner
		disabled.args.EnforcedAt = func(uint32, uint64) bool { return false }
		require.False(t, disabled.SelectOriginal(tx))
		missingClass := *owner
		missingClass.args.Classifier = NewShardClassification(nil)
		_, err := missingClass.selectedOriginal(tx)
		require.ErrorIs(t, err, ErrClassificationUnresolved)
		require.False(t, missingClass.SelectOriginal(tx))
		missingBuiltIn := *owner
		missingBuiltIn.args.NativeContainer = nativeBuiltins.NewBuiltInFunctionContainer()
		require.False(t, missingBuiltIn.SelectOriginal(tx))
		require.True(t, owner.SelectOriginal(tx))
	})
}

// Synthetic in-process observations only. The selected signed native
// original reaches the real local account and final-head reader; missing
// state cannot authorize or reserve a protected source effect.
func TestQualR22NativeFTGateRefusesMissingActualLocalState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		route qualNativeValueRoute
		want  error
	}{
		{"source lacks both FINAL heads", qualValueRemoteFTSource, errDirectHolderRoute},
		{"remote original has no local sender account", qualValueRemoteFTDestination, state.ErrAccNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, tc.route, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
				selected, err := owner.selectedOriginal(tx)
				require.NoError(t, err)
				parsed, err := owner.args.TransferParser.ParseESDTTransfers(tx.SndAddr, tx.RcvAddr, selected.function, selected.arguments)
				require.NoError(t, err)
				require.Len(t, parsed.ESDTTransfers, 1)
				store := owner.args.Setup.args.Accounts
				boundary := &RollbackContainment{stores: []state.AccountsAdapter{store}, nativeOwned: true}
				current, err := owner.args.Setup.currentLifecycleInBoundary(boundary)
				require.NoError(t, err)
				host, err := NewNativeDirectPositionContext(owner.args.Setup, owner.args.Holder)
				require.NoError(t, err)
				reader, err := newSetupLocalStateReader(current, host, owner.args.Setup.args.AmountBytes)
				require.NoError(t, err)
				noSource := &f2UncalledNativeSourceEffectOwner{}
				gate := &nativeDirectFTSourceGate{
					owner: noSource, reader: reader, header: selected.header,
					binding:    positionTransferBinding{token: selected.token},
					accounting: &nativeValueSourceAccounting{source: tx.SndAddr, destination: selected.destination},
					quantity:   new(big.Int).Set(parsed.ESDTTransfers[0].ESDTValue),
				}
				err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, op.withWrite(boundary, store, func() error {
						return gate.CheckTransfer(selected.function, tx.SndAddr, parsed, nil)
					})
				})
				require.ErrorIs(t, err, tc.want)
				require.Zero(t, noSource.calls)
				require.Nil(t, gate.identity)
				require.Nil(t, gate.accounting.reservation)
				require.Empty(t, gate.record)
				require.Empty(t, boundary.outputs)
			})
		})
	}
}

// The destination check is not a generic execution or source admission
// path. Observe genuine signed originals in the native fixture while
// the recipient context is absent or this shard is not their destination.
func TestQualR22DestinationOriginalRefusesUnavailableContext(t *testing.T) {
	for _, tc := range []struct {
		name  string
		route qualNativeValueRoute
	}{
		{"batch has no direct FT recipient context", qualValueLocalBatch},
		{"source shard is not the recipient", qualValueRemoteFTSource},
		{"recipient has no native VM input", qualValueRemoteFTDestination},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, tc.route, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
				hash, err := core.CalculateHash(owner.args.Source.ProtoMarshalizer, owner.args.Source.Hasher, tx)
				require.NoError(t, err)
				got := owner.CheckDestinationOriginal(tx, hash, nil)
				require.ErrorIs(t, got, vm.ErrDRWAExecution)
				if tc.name == "recipient has no native VM input" {
					require.ErrorIs(t, got, errDirectHolderRoute)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
				}
			})
		})
	}
}
