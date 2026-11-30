package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

// Lane T coverage (Contract §6), round 2, taken with Lane E's agreement:
// RegistryRegistration.fundingWrite (registryRegistration.go L353–369) and
// withheldWrite (L376–394) on 11a2f259ab, reached as the product reaches them:
// through the CANDIDATE the registration owner binds (registrationCandidate
// .fundingWrite/.withheldWrite, L126–139, asked by
// RegistrationAdmission.checkAuthenticatedCreation L201–219).
//
// Expected behaviour, fixed first from the functions' contract (L348–352,
// L371–375, DEFECTS item 37): the read-only check asks, before the lease is
// issued, what the registration will retain; whatever cannot say it refuses:
//   - a registration count that cannot be read is returned (no funding record);
//   - a funding owner that cannot plan the member's delta record refuses it
//     (the funding owner's own error);
//   - an effects owner that cannot state its withheld bound is refused with
//     ErrInvalidRegistryRegistration, never passed over;
//   - an effects owner whose bound for the token cannot be formed returns that
//     error.
// Each refusal returns no write.

type lanetCovAsking interface {
	fundingWrite(account state.UserAccountHandler, tokenID []byte) ([]scopedAdmissionWrite, error)
	withheldWrite(tokenID []byte) ([]scopedAdmissionWrite, error)
}

func lanetCovCandidatePath(t *testing.T, r *sp238Registration) lanetCovAsking {
	t.Helper()
	owner, err := r.w.candidate.BindIntent(r.ctx.intentID, r.ctx.intentHash, ReservedManagerAddress(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	_, isCandidate := owner.registration.(*registrationCandidate)
	require.True(t, isCandidate, "the product path binds the candidate")
	asking, answers := owner.registration.(lanetCovAsking)
	require.True(t, asking != nil && answers)
	return asking
}

// lanetCovSilentEffects is an effects owner that cannot state its withheld bound.
type lanetCovSilentEffects struct{}

func (lanetCovSilentEffects) AcknowledgmentGas() uint64 { return 1 }
func (lanetCovSilentEffects) Withhold(state.AccountsAdapter, []byte, uint64, []WithheldEffect) error {
	return nil
}
func (lanetCovSilentEffects) IsInterfaceNil() bool { return false }

func TestQualLanetCovRegistryReadOnlyWritesOnTheCandidatePath(t *testing.T) {
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	token := []byte("TOKEN-000000")
	system := func(t *testing.T, r *sp238Registration) state.UserAccountHandler {
		t.Helper()
		a, err := r.w.store.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		return a.(state.UserAccountHandler)
	}

	t.Run("control: the funding and withheld records of the next member", func(t *testing.T) {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		r.composeWith(limits)
		asking := lanetCovCandidatePath(t, r)
		funding, err := asking.fundingWrite(system(t, r), token)
		require.NoError(t, err)
		require.Len(t, funding, 1)
		withheld, err := asking.withheldWrite(token)
		require.NoError(t, err)
		require.Len(t, withheld, 1)
	})

	t.Run("an unreadable registration count", func(t *testing.T) {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		r.composeWith(limits)
		asking := lanetCovCandidatePath(t, r)
		malformed := &stateMock.UserAccountStub{Address: bytes.Clone(core.SystemAccountAddress),
			RetrieveValueCalled: func(key []byte) ([]byte, uint32, error) { return []byte{1, 2, 3}, 0, nil }}
		writes, err := asking.fundingWrite(malformed, token)
		require.ErrorIs(t, err, ErrInvalidRegistryRegistration)
		require.Nil(t, writes)
	})

	t.Run("a funding owner that cannot plan the member's delta record", func(t *testing.T) {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		// A funding owner whose price source prices no registry delta.
		funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			Block: &sp238Clock{r}, Prices: &sp238ActivationPrices{}, Limits: limits, RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, r.w.candidate.writer.SetCarrierFunding(funding))
		asking := lanetCovCandidatePath(t, r)
		writes, err := asking.fundingWrite(system(t, r), token)
		require.ErrorIs(t, err, ErrCarrierFunding)
		require.Nil(t, writes)
	})

	t.Run("an effects owner that cannot state its withheld bound", func(t *testing.T) {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		require.NoError(t, r.w.candidate.writer.SetRegistrationEffects(lanetCovSilentEffects{}))
		asking := lanetCovCandidatePath(t, r)
		writes, err := asking.withheldWrite(token)
		require.ErrorIs(t, err, ErrInvalidRegistryRegistration)
		require.Nil(t, writes)
	})

	t.Run("an effects owner whose bound for the token cannot be formed", func(t *testing.T) {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		_, effects := r.composeWith(limits)
		bad := bytes.Repeat([]byte{'T'}, effects.codec.maxBytes+1)
		_, keyErr := effects.key(bad)
		require.Error(t, keyErr, "fixture: no key is formed for this token")
		asking := lanetCovCandidatePath(t, r)
		writes, err := asking.withheldWrite(bad)
		require.ErrorIs(t, err, keyErr)
		require.Nil(t, writes)
	})
}
