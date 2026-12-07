package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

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
			missing.args.NativeContainer = &dep2Round25UnavailableBuiltins{
				BuiltInFunctionContainer: owner.args.NativeContainer,
				err:                      errors.New("test supplier: native builtin unavailable"),
			}
			_, err = missing.selectedOriginal(&ordinary)
			require.ErrorIs(t, err, errDirectHolderRoute)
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
			for _, candidate := range []*NativeDirectHolderOwner{nil, &disabled, &missing, &noGate, &headerUnavailable, &invalidHeader} {
				selected, err := candidate.CheckIncomingValueSCR(scr, nil)
				require.NoError(t, err)
				require.False(t, selected)
			}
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
			require.ErrorIs(t, owner.CheckDestinationOriginal(&ordinary, nil, nil), vm.ErrDRWAExecution)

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
