package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Use the existing owner-level cancellation fixture and a canonical retained
// convergence phase. Its authority and native-state proofs are synthetic, as
// in the existing cancellation tests: only the funding predicate is tested.
func fix64FundingFixture(t *testing.T, x *qualT46Fixture) (*CarrierFunding, []byte) {
	t.Helper()
	r := x.f.owner.records
	intent, _, err := r.registeredToken(x.token)
	require.NoError(t, err)
	shards := x.f.owner.shards
	ids := make([][]byte, shards)
	list := make([]uint32, shards)
	for i := range ids {
		ids[i], list[i] = binary.BigEndian.AppendUint32(nil, uint32(i)), uint32(i)
	}
	set, err := r.frame(ids...)
	require.NoError(t, err)
	lineage, err := r.frame(intent.body.networkDomain, x.token, x.f.owner.id, intent.digest, []byte("CONSUMED"))
	require.NoError(t, err)
	transition := convergenceTransition{
		action: x.f.owner.id, digest: intent.digest, token: x.token, version: 1,
		target: r.hasher.Compute("fixture target"), dependencies: r.hasher.Compute("fixture dependencies"),
		requiredSet: r.hasher.Compute(string(set)), shards: list,
		context: &convergencePhaseContext{family: []byte(ConvergenceFamilyBootstrap), phase: []byte(bootstrapReadinessPhase),
			lineage: lineage, predecessor: r.hasher.Compute("fixture predecessor")},
	}
	records := &convergenceRecords{codec: r, maxShards: int(shards)}
	key, binding, err := records.encode(transition)
	require.NoError(t, err)
	progress := &convergenceProgress{status: "PENDING", bitmap: make([]byte, (shards+7)/8), acks: make([][]byte, shards)}
	require.NoError(t, records.save(key, binding, progress))
	preimage, err := r.frame([]byte(bootstrapStateEffectTag), binding)
	require.NoError(t, err)
	effect := r.hasher.Compute(string(preimage))
	funding, err := NewCarrierFunding(ArgsCarrierFunding{
		Accounts: x.f.store, Marshaller: r.marshaller, Hasher: r.hasher, RecordBytes: r.maxBytes,
		Block:  &sp223Block{epoch: 10, hash: []byte("fixture block")},
		Prices: &sp279PriceStub{price: CarrierPrice{Source: 1, Destination: 2, Success: 3, Refund: 4, Completion: 5}},
		Limits: x.c.limits,
	})
	require.NoError(t, err)
	return funding, effect
}

func TestFix64RegistrationCancellationRequiresTerminalBootstrapFunding(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fund     bool
		outcomes uint32
		deny     bool
	}{
		{name: "one-leg-open", fund: true, outcomes: 2, deny: true},
		{name: "several-legs-open", fund: true, deny: true},
		{name: "all-legs-terminal", fund: true, outcomes: 3},
		{name: "no-funding-record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := qualT46New(t, core.FungibleESDT)
			t.Cleanup(x.f.end)
			funding, effect := fix64FundingFixture(t, x)
			require.Equal(t, uint32(3), x.f.owner.shards)
			if tc.fund {
				_, err := funding.Accept(BootstrapStateCarrierClass, effect, x.f.owner.shards, 100)
				require.NoError(t, err)
				for leg := uint32(0); leg < tc.outcomes; leg++ {
					result, err := funding.Outcome(BootstrapStateCarrierClass, effect, leg, 5)
					require.NoError(t, err)
					require.True(t, result.Applied)
				}
			}
			beforeFunding, err := funding.Read(BootstrapStateCarrierClass, effect)
			require.NoError(t, err)
			if tc.fund {
				require.NotNil(t, beforeFunding)
				for leg := uint32(0); leg < x.f.owner.shards; leg++ {
					require.Equal(t, leg < tc.outcomes, beforeFunding.HasOutcome(leg))
				}
			} else {
				require.Nil(t, beforeFunding)
			}
			_, err = x.f.store.Commit()
			require.NoError(t, err)
			root, err := x.f.store.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal, outputs := x.f.store.JournalLen(), len(x.f.boundary.outputs)
			activationKey := registrationActivationPrefix + string(x.token)
			activation := bytes.Clone(qualRegistryValue(t, x.f.store, activationKey))
			err = x.cancel(x.f.owner.id)
			if tc.deny {
				require.ErrorIs(t, err, errInvalidRegistrationRecord)
				after, err := x.f.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, x.f.store.JournalLen())
				require.Len(t, x.f.boundary.outputs, outputs)
				require.Equal(t, activation, qualRegistryValue(t, x.f.store, activationKey))
			} else {
				require.NoError(t, err)
				require.Equal(t, qualRecordFrame(x.token, x.f.owner.id, []byte("RetiredDeny"), x.native, x.state, x.pa, x.co),
					qualRegistryValue(t, x.f.store, activationKey))
				require.Equal(t, []byte{1}, qualRegistryValue(t, x.f.store, registryMemberKeyPrefix+string(x.token)))
			}
			afterFunding, err := funding.Read(BootstrapStateCarrierClass, effect)
			require.NoError(t, err)
			require.Equal(t, beforeFunding, afterFunding)
		})
	}
}
