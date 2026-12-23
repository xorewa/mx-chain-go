package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

type y09FinalRootDrift struct {
	state.AccountsAdapter
	calls   int
	changed []byte
}

func (s *y09FinalRootDrift) RootHash() ([]byte, error) {
	s.calls++
	if s.calls >= 2 {
		return s.changed, nil
	}
	return s.AccountsAdapter.RootHash()
}

func TestQualY09QualifiedFinalReadKeepsEachStoreFailure(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
	profileKey, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	_, decisionCommitment, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	_, profileCommitment, err := c.n.imp.Final(profileKey)
	require.NoError(t, err)
	c.clock.End(ctx)
	c.n.commit(b)
	finalHeads := &pendingFinalRecords{codec: c.a.codec}
	decisionHeadKey, err := finalHeads.key("final", view.Key)
	require.NoError(t, err)
	profileHeadKey, err := finalHeads.key("final", profileKey)
	require.NoError(t, err)
	decisionBindingKey, err := c.codec.holderBindingKey(decisionCommitment)
	require.NoError(t, err)
	profileLinkKey, err := c.codec.holderProfileBindingKey(profileCommitment)
	require.NoError(t, err)
	decisionAssociationKey, err := c.codec.holderSuccessKey(decisionCommitment)
	require.NoError(t, err)

	for _, tc := range []struct {
		name, logical string
		failKey       []byte
	}{
		{"decision final head", string(view.Key), decisionHeadKey},
		{"decision binding", string(view.Key), decisionBindingKey},
		{"decision association", string(view.Key), decisionAssociationKey},
		{"profile final head", string(profileKey), profileHeadKey},
		{"profile link", string(profileKey), profileLinkKey},
		{"profile association", string(profileKey), decisionAssociationKey},
		{"profile founding decision binding", string(profileKey), decisionBindingKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := errors.New("synthetic store read failure")
			got, err := verifyQualifiedHolderFinal(func(key []byte) ([]byte, error) {
				if bytes.Equal(key, tc.failKey) {
					return nil, failure
				}
				return finalHeads.read(key)
			}, c.a.codec, c.codec, c.n.imp.args.Hasher, c.n.imp.args.SelfShardID, []byte(tc.logical))
			require.ErrorIs(t, err, failure)
			require.Empty(t, got.Envelope)
		})
	}

	// A readable but malformed final envelope is a content refusal.
	got, err := verifyQualifiedHolderFinal(func(key []byte) ([]byte, error) {
		if bytes.Equal(key, decisionHeadKey) {
			return []byte("malformed head"), nil
		}
		return finalHeads.read(key)
	}, c.a.codec, c.codec, c.n.imp.args.Hasher, c.n.imp.args.SelfShardID, view.Key)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, got.Envelope)
}

func TestQualY09QualifiedFinalReadChecksViewAfterReading(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
	c.clock.End(ctx)
	c.n.commit(b)
	root, err := c.n.store.RootHash()
	require.NoError(t, err)
	args := c.n.imp.args
	_, err = ReadQualifiedHolderFinalHead(nil, root, args.Marshaller, args.Hasher,
		args.MaxRecordBytes, args.SelfShardID, view.Key)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = ReadQualifiedHolderFinalHead(c.n.store, root, nil, args.Hasher,
		args.MaxRecordBytes, args.SelfShardID, view.Key)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	spy := &y09FinalRootDrift{AccountsAdapter: c.n.store, changed: args.Hasher.Compute("changed final root")}
	_, err = ReadQualifiedHolderFinalHead(spy, root, args.Marshaller, args.Hasher,
		args.MaxRecordBytes, args.SelfShardID, view.Key)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.GreaterOrEqual(t, spy.calls, 2, "the view is rechecked after the qualified read")
	after, err := c.n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, c.n.store.JournalLen())
}
