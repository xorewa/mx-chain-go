package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test supplier of an unavailable native builtin container.
type dep2Round25UnavailableBuiltins struct {
	vmcommon.BuiltInFunctionContainer
	err error
	fn  vmcommon.BuiltinFunction
}

func (c *dep2Round25UnavailableBuiltins) Get(string) (vmcommon.BuiltinFunction, error) {
	return c.fn, c.err
}

func TestDep2Round25OrdinaryClassificationAvailability(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTDestination, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			// All variations are detached ordinary descriptors, not signed
			// originals and not supplied to a transfer executor.
			ordinary := *tx
			ordinary.Data = []byte(fmt.Sprintf("ESDTTransfer@%x@01", []byte("ORDINARY-abcdef")))
			ordinary.Signature = nil
			_, err := owner.selectedOriginal(&ordinary)
			require.ErrorIs(t, err, errDirectHolderRoute)
			for _, tc := range []struct {
				name string
				edit func(*nativeTx.Transaction)
			}{
				{"short address", func(x *nativeTx.Transaction) { x.RcvAddr = nil }},
				{"non-hex call data", func(x *nativeTx.Transaction) { x.Data = []byte("ordinary@zz") }},
				{"incomplete ordinary transfer", func(x *nativeTx.Transaction) { x.Data = []byte("ESDTTransfer") }},
				{"receiver-side NFT", func(x *nativeTx.Transaction) {
					x.Data = []byte(fmt.Sprintf("ESDTNFTTransfer@%x@01@01@%x", []byte("ORDINARY-abcdef"), x.RcvAddr))
				}},
				{"contract call", func(x *nativeTx.Transaction) { x.Data = append(bytes.Clone(x.Data), []byte("@72656164")...) }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					desc := ordinary
					tc.edit(&desc)
					_, err := owner.selectedOriginal(&desc)
					require.Error(t, err)
					require.False(t, owner.SelectOriginal(&desc))
				})
			}

			// An ordinary native multi-transfer can contain an EGLD leg;
			// only the token leg is classified by the registry.
			batch := ordinary
			batch.SndAddr, batch.RcvAddr = ordinary.RcvAddr, ordinary.RcvAddr
			batch.Data = []byte(fmt.Sprintf("MultiESDTNFTTransfer@%x@02@%x@00@01@%x@00@01",
				ordinary.SndAddr, []byte(vmcommon.EGLDIdentifier), []byte("ORDINARY-abcdef")))
			_, err = owner.selectedOriginal(&batch)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.False(t, owner.SelectOriginal(&batch))

			// No registry response may be interpreted as ordinary selection.
			unavailable := *owner
			unavailable.args.Classifier = NewShardClassification(nil)
			_, err = unavailable.selectedOriginal(&ordinary)
			require.ErrorIs(t, err, ErrClassificationUnresolved)
			require.False(t, unavailable.SelectOriginal(&ordinary))

			disabled := *owner
			disabled.args.EnforcedAt = func(uint32, uint64) bool { return false }
			_, err = disabled.selectedOriginal(&ordinary)
			require.ErrorIs(t, err, errDirectHolderRoute)

			missing := *owner
			builtinCause := errors.New("test supplier: native builtin unavailable")
			missing.args.NativeContainer = &dep2Round25UnavailableBuiltins{
				BuiltInFunctionContainer: owner.args.NativeContainer,
				err:                      builtinCause,
			}
			_, err = missing.selectedOriginal(&ordinary)
			require.ErrorIs(t, err, errDirectHolderRoute)
			_, err = missing.selectedOriginal(tx)
			require.ErrorIs(t, err, builtinCause)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.False(t, missing.SelectOriginal(tx))
			noGate := *owner
			noGate.args.NativeContainer = &dep2Round25UnavailableBuiltins{
				BuiltInFunctionContainer: owner.args.NativeContainer,
				fn: &mock.BuiltInFunctionStub{ProcessBuiltinFunctionCalled: func(vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
					t.Fatal("identifier lookup must not execute a builtin without an identifier gate")
					return nil, vm.ErrDRWAExecution
				}},
			}
			_, err = noGate.selectedOriginal(&ordinary)
			require.ErrorIs(t, err, errDirectHolderRoute)

			// Independent copies have no evaluated header; the fixture's
			// actual source stays installed for its subsequent native refusal.
			headerUnavailable := *owner
			setupCopy := *owner.args.Setup
			headerUnavailable.args.Setup = &setupCopy
			setupCopy.source = sp238HIssued{err: ErrInactiveHeaderTime}
			_, err = headerUnavailable.selectedOriginal(&ordinary)
			require.ErrorIs(t, err, ErrInactiveHeaderTime)
			invalidHeader := headerUnavailable
			invalidSetup := setupCopy
			invalidSetup.source = sp238HIssued{}
			invalidHeader.args.Setup = &invalidSetup
			_, err = invalidHeader.selectedOriginal(&ordinary)
			require.Error(t, err)

			// Incoming ordinary SCRs must remain on the upstream path.
			scr := &smartContractResult.SmartContractResult{
				SndAddr: bytes.Clone(ordinary.SndAddr), RcvAddr: bytes.Clone(ordinary.RcvAddr),
				Value: big.NewInt(0), Data: bytes.Clone(ordinary.Data),
			}
			protectedSCR := &smartContractResult.SmartContractResult{
				SndAddr: bytes.Clone(tx.SndAddr), RcvAddr: bytes.Clone(tx.RcvAddr),
				Value: big.NewInt(0), Data: bytes.Clone(tx.Data),
			}
			selected, err := owner.CheckIncomingValueSCR(scr, nil)
			require.NoError(t, err)
			require.False(t, selected)
			for _, tc := range []struct {
				name string
				edit func(*smartContractResult.SmartContractResult)
			}{
				{"short address", func(x *smartContractResult.SmartContractResult) { x.RcvAddr = nil }},
				{"invalid value", func(x *smartContractResult.SmartContractResult) { x.Value = nil }},
				{"same shard", func(x *smartContractResult.SmartContractResult) { x.SndAddr = x.RcvAddr }},
				{"ordinary non-transfer", func(x *smartContractResult.SmartContractResult) { x.Data = []byte("ordinary") }},
				{"malformed call", func(x *smartContractResult.SmartContractResult) { x.Data = []byte("ordinary@zz") }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					desc := *scr
					tc.edit(&desc)
					selected, err := owner.CheckIncomingValueSCR(&desc, nil)
					require.NoError(t, err)
					require.False(t, selected)
				})
			}
			for _, candidate := range []*NativeDirectHolderOwner{nil, &disabled, &missing, &noGate, &headerUnavailable} {
				selected, err := candidate.CheckIncomingValueSCR(scr, nil)
				require.NoError(t, err)
				require.False(t, selected)
			}
			claimed, contextErr := headerUnavailable.CheckIncomingValueSCR(protectedSCR, nil)
			require.True(t, claimed)
			require.ErrorIs(t, contextErr, ErrInactiveHeaderTime)
			require.NotErrorIs(t, contextErr, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(contextErr))
			// Even an unissued or expired context does not select an ordinary
			// SCR. A protected SCR below exercises the DRWA-only fault path.
			before, err := owner.args.Setup.args.Accounts.RootHash()
			require.NoError(t, err)
			journal := owner.args.Setup.args.Accounts.JournalLen()
			claimed, contextErr = invalidHeader.CheckIncomingValueSCR(scr, nil)
			require.False(t, claimed)
			require.NoError(t, contextErr)
			// A source that claims a header capability but supplies an unissued
			// zero value is a local execution-context fault on protected value.
			claimed, contextErr = invalidHeader.CheckIncomingValueSCR(protectedSCR, nil)
			require.True(t, claimed)
			require.ErrorIs(t, contextErr, ErrInactiveHeaderTime)
			require.ErrorIs(t, contextErr, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(contextErr))
			after, err := owner.args.Setup.args.Accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, owner.args.Setup.args.Accounts.JournalLen())
			// A real, previously issued capability can expire after the
			// source supplied it. Its own refusal remains deterministic.
			clock := qualHeaderTimeOwner(t)
			bound, err := clock.Begin(&block.HeaderV3{Epoch: 10, ShardID: owner.args.Setup.args.Coordinator.SelfId(), Round: 1, TimestampMs: 1000})
			require.NoError(t, err)
			require.True(t, bound.WasBound())
			clock.End(bound)
			expired := *owner
			expiredSetup := *owner.args.Setup
			expiredSetup.source = &y04FixedRecipientHeaderSource{HeaderTimeSource: owner.args.Setup.source, context: bound}
			expired.args.Setup = &expiredSetup
			claimed, contextErr = expired.CheckIncomingValueSCR(scr, nil)
			require.False(t, claimed)
			require.NoError(t, contextErr)
			claimed, contextErr = expired.CheckIncomingValueSCR(protectedSCR, nil)
			require.True(t, claimed)
			require.ErrorIs(t, contextErr, ErrInactiveHeaderTime)
			require.NotErrorIs(t, contextErr, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(contextErr))
			after, err = owner.args.Setup.args.Accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, owner.args.Setup.args.Accounts.JournalLen())
			protected, protectedErr := missing.CheckIncomingValueSCR(protectedSCR, nil)
			require.True(t, protected)
			require.ErrorIs(t, protectedErr, builtinCause)
			require.ErrorIs(t, protectedErr, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(protectedErr))
			selected, err = unavailable.CheckIncomingValueSCR(scr, nil)
			require.True(t, selected)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, ErrClassificationUnresolved)
			// A native incoming multi-transfer descriptor is likewise
			// ordinary, not a protected destination settlement.
			incomingBatch := *scr
			incomingBatch.Data = []byte(fmt.Sprintf("MultiESDTNFTTransfer@02@%x@00@01@%x@00@01",
				[]byte(vmcommon.EGLDIdentifier), []byte("ORDINARY-abcdef")))
			selected, err = owner.CheckIncomingValueSCR(&incomingBatch, nil)
			require.NoError(t, err)
			require.False(t, selected)
			// A detached ordinary destination descriptor is not selected.
			destinationErr := owner.CheckDestinationOriginal(&ordinary, nil, nil)
			require.ErrorIs(t, destinationErr, vm.ErrDRWAExecution)
			require.ErrorIs(t, destinationErr, errDirectHolderRoute)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(destinationErr))

			// A missing accounting owner has no reserved liability.
			b := &nativeValueSourceAccounting{remote: true}
			require.ErrorIs(t, b.reserve("ordinary", valueEffectIdentity{}), errOrderedBatch)
			require.Nil(t, b.reservation)
			require.Nil(t, b.identity)
		})
}

func TestDep2Round25MissingFundingReadback(t *testing.T) {
	w := sp279Default(t)
	// TEST ONLY lookup label; no source authority, record or effect is written.
	effect := []byte("absent test label")
	held, err := w.funding.Read("A", effect)
	require.NoError(t, err)
	require.Nil(t, held)
	effects, err := NewOpenEffects(ArgsOpenEffects{
		Accounts: w.store, Marshaller: w.funding.args.Marshaller, Hasher: w.hasher, RecordBytes: 4096,
	})
	require.NoError(t, err)
	b := &nativeValueSourceAccounting{
		funding: w.funding, effects: effects,
		identity:    &valueEffectIdentity{class: "A", effect: effect},
		reservation: &CarrierReservation{},
	}
	w.unchanged("absent funding", errOrderedBatch, b.verifyOpen)
	invalid := *b.identity
	invalid.class = ""
	invalidLookup := *b
	invalidLookup.identity = &invalid
	w.unchanged("invalid lookup", ErrCarrierFunding, invalidLookup.verifyOpen)
	require.Nil(t, b.sourceAuth)
	require.False(t, b.readyToReserve())
	require.ErrorIs(t, b.recordPendingSourceReceipt(nil, nil, nil), errOrderedBatch)
	held, err = w.funding.Read("A", effect)
	require.NoError(t, err)
	require.Nil(t, held)
}
