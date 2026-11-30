package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6), round 2: the whole of carrierFunding.go's
// under-90 functions on 11a2f259ab — acceptWrite (L355–365) and admitsAccept
// (L373–390).
//
// Expected behaviour, fixed first from the functions' contract (L351–354 and
// L367–372, DEFECTS item 37): both are read-only forms of Accept and write
// nothing. A record that cannot be encoded within the node's record bound is no
// admissible record: acceptWrite and admitsAccept refuse with ErrCarrierFunding,
// exactly as Accept refuses. An unreadable executing block is returned by
// admitsAccept unchanged. In every case the journal is unchanged.

type lanetCovFailingBlock struct{ err error }

func (b *lanetCovFailingBlock) ExecutingBlock() ([]byte, []byte, uint32, error) {
	return nil, nil, 0, b.err
}
func (b *lanetCovFailingBlock) IsInterfaceNil() bool { return b == nil }

func lanetCovFunding(t *testing.T, recordBytes int, block ConvergenceBlockSource) (*CarrierFunding, *qualNativeStore) {
	t.Helper()
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	budget := make([]byte, 32)
	budget[7], budget[15], budget[23] = 1, byte(len(sp223BudgetKey)+32), 10
	qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
	_, err := store.Commit()
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: block, Prices: &sp238ActivationPrices{},
		Limits: RegistrationResourceLimits{Records: 1 << 20, RetainedBytes: 1 << 40, NewRecordsPerEpoch: 1 << 20}, RecordBytes: recordBytes})
	require.NoError(t, err)
	return funding, store
}

func TestQualLanetCovCarrierFundingReadOnlyForms(t *testing.T) {
	effect := qualA38Hash([]byte("lanet-cov effect"))
	okBlock := func() ConvergenceBlockSource {
		return &sp223Block{epoch: 10, hash: qualA38Hash([]byte("block")), header: []byte("header")}
	}

	t.Run("control: both forms admit under an ample record bound", func(t *testing.T) {
		funding, store := lanetCovFunding(t, 4096, okBlock())
		journal := store.JournalLen()
		write, err := funding.acceptWrite(ActivationStateCarrierClass, effect, 3)
		require.NoError(t, err)
		require.NotEmpty(t, write.value)
		require.NoError(t, funding.admitsAccept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal))
		require.Equal(t, journal, store.JournalLen())
	})

	t.Run("a record that does not fit the record bound is refused by both forms and by Accept", func(t *testing.T) {
		// The smallest bound for which the effect's binding still frames (the
		// plan is reached) but its full record does not.
		var funding *CarrierFunding
		var store *qualNativeStore
		for bound := 64; bound < 4096; bound++ {
			f, s := lanetCovFunding(t, bound, okBlock())
			if _, _, _, _, err := f.acceptPlan(ActivationStateCarrierClass, effect, 3); err != nil {
				continue
			}
			if _, err := f.acceptWrite(ActivationStateCarrierClass, effect, 3); err != nil {
				funding, store = f, s
				break
			}
		}
		require.NotNil(t, funding, "fixture: a bound admits the plan but not the record")
		journal := store.JournalLen()
		_, err := funding.acceptWrite(ActivationStateCarrierClass, effect, 3)
		require.ErrorIs(t, err, ErrCarrierFunding)
		require.ErrorIs(t, funding.admitsAccept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal), ErrCarrierFunding)
		reservation, err := funding.Accept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal)
		require.Error(t, err, "Accept refuses what its read-only forms refuse")
		require.Nil(t, reservation)
		require.Equal(t, journal, store.JournalLen())
	})

	t.Run("an unreadable executing block is returned by admitsAccept", func(t *testing.T) {
		blockErr := errors.New("lanet-cov: no executing block")
		funding, store := lanetCovFunding(t, 4096, &lanetCovFailingBlock{err: blockErr})
		journal := store.JournalLen()
		require.ErrorIs(t, funding.admitsAccept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal), blockErr)
		require.Equal(t, journal, store.JournalLen())
	})
}
