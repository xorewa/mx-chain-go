package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func x71ActivationLinkedHost(t *testing.T, f *canonicalTestFixture) *ConvergenceHost {
	t.Helper()
	_, protected := qualProtectedFixture(t, false)
	window := &metaLinkWindow{state: protected, entries: qualF3MetaLinkEntries(t), hashBytes: f.r.codec.hasher.Size()}
	f.reader.proofs = &qualF3ProofReadiness{canonicalTestProofVerifier: f.oracle}
	for i, header := range f.metas {
		require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{
			Nonce: header.Nonce + 1, PrevHash: f.hash(f.w.MetaHeaders[i]),
		}))
	}
	codec, err := newRegistrationRecords(f.s, f.reader.accounts.args.Marshaller, f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	host, err := NewConvergenceHost(ArgsConvergenceHost{
		Accounts: f.s, Records: codec, Reader: f.reader,
		Block:  &sp223Block{hash: f.bHash, header: f.w.Consumer, epoch: 10},
		Limits: sp223Ample(), EvidenceBytes: 1 << 20, // TEST-ONLY bound for native C8 item proofs.
	})
	require.NoError(t, err)
	host.link = &canonicalR1Inputs{window: window, shards: 1, requireActivation: true, sizes: &testscommon.FieldsSizeCheckerMock{
		IsProofSizeValidCalled: func(p data.HeaderProofHandler) bool { return len(p.GetAggregatedSignature()) != 0 },
	}}
	return host
}

// The installed registry receiver uses ReadFinalItem's linked R1 branch.
// Activation of the source execution era is required even when every S/H/M/B
// header and account proof is otherwise accepted. The fixture's proof oracle
// is synthetic; this is a refusal test, not a live receiving claim.
func TestQualX71RegistryLinkedReceivingRequiresSourceActivation(t *testing.T) {
	f := newCanonicalTestFixture(t, 0, core.MetachainShardId)
	host := x71ActivationLinkedHost(t, f)
	evidence := sp223Evidence(t, f.w)
	root, err := f.s.RootHash()
	require.NoError(t, err)
	journal := f.s.JournalLen()
	activated := 0
	f.reader.activation = func(uint32, uint64) error { activated++; return nil }
	origin, value, err := host.ReadFinalItem(f.producer, f.originKey, evidence)
	require.NoError(t, err)
	require.Equal(t, f.hash(f.w.Account.ExecutedHeader), origin)
	require.Equal(t, f.expected, value)
	denied := errors.New("source activation refused")
	source, err := f.reader.header(f.w.Account.ExecutedHeader, f.producer)
	require.NoError(t, err)
	sourceCalls := 0
	f.reader.activation = func(epoch uint32, round uint64) error {
		if epoch == source.GetEpoch() && round == source.GetRound() {
			sourceCalls++
			return denied
		}
		return nil
	}
	origin, value, err = host.ReadFinalItem(f.producer, f.originKey, evidence)
	require.ErrorIs(t, err, denied)
	require.Nil(t, origin)
	require.Nil(t, value)
	require.Positive(t, activated, "the linked positive control reached activation")
	require.Positive(t, sourceCalls, "source execution era must be checked")
	after, err := f.s.RootHash()
	require.NoError(t, err)
	require.True(t, bytes.Equal(root, after))
	require.Equal(t, journal, f.s.JournalLen())
}

func TestQualX71RegistryLinkedReceivingRefusesMissingActivationSupplier(t *testing.T) {
	f := newCanonicalTestFixture(t, 0, core.MetachainShardId)
	host := x71ActivationLinkedHost(t, f)
	// The shared canonical fixture may install a synthetic accepting callback
	// for proof tests. Remove it here to exercise the absent native supplier.
	f.reader.activation = nil
	root, err := f.s.RootHash()
	require.NoError(t, err)
	journal := f.s.JournalLen()
	origin, value, err := host.ReadFinalItem(f.producer, f.originKey, sp223Evidence(t, f.w))
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.Nil(t, origin)
	require.Nil(t, value)
	after, err := f.s.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.s.JournalLen())

	_, err = NewNativeConvergenceHost(ArgsNativeConvergenceHost{RequireR1Activation: true})
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	_, err = NewNativeConvergenceHost(ArgsNativeConvergenceHost{
		RequireR1Activation: true, Activation: func(uint32, uint64) error { return nil },
	})
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
}
