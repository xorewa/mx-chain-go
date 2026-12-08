package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Check the fixed native framing width with genuine account trie commitments.
// These detached hashes exercise encoding only; neither represents an admitted
// holder decision or success association. No protected records are written.
func TestQualR38HolderSuccessKeyNativeWidth(t *testing.T) {
	store := qualContainmentStore(t)
	native := sp238SCodec(t, store)
	codec, err := newHolderRecordCodec(native, native.hasher.Size())
	require.NoError(t, err)

	account, err := store.LoadAccount(bytes.Repeat([]byte{0x65}, 32))
	require.NoError(t, err)
	require.NoError(t, store.SaveAccount(account))
	first, err := store.Commit()
	require.NoError(t, err)
	account, err = store.LoadAccount(account.AddressBytes())
	require.NoError(t, err)
	account.(state.UserAccountHandler).IncreaseNonce(1)
	require.NoError(t, store.SaveAccount(account))
	second, err := store.Commit()
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	root, journal := qualSP224State(t, store)

	keys := make([][]byte, 0, 2)
	for _, commitment := range [][]byte{first, second} {
		require.Len(t, commitment, 32)
		frame, err := batch.New(commitment).Marshal()
		require.NoError(t, err)
		require.Len(t, frame, 34)
		key, err := codec.holderSuccessKey(commitment)
		require.NoError(t, err)
		require.Len(t, key, holderSuccessKeyBytes)
		require.Equal(t, append([]byte(pendingFinalPrefix+holderSuccessAssociationKind+"@"), frame...), key)
		keys = append(keys, key)
	}
	require.NotEqual(t, keys[0], keys[1])
	afterRoot, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, afterJournal)
}

// Native class registration precedes installation of the finality/history
// owner. A read on the actual registered class during that lifecycle must
// remain unavailable; a real account and a local CEB alone are not a FINAL.
func TestQualR38HolderNativeReadBeforeFinalityInstallation(t *testing.T) {
	world := sp241SNewOn(t, 0, "preserve-and-close", "OPEN")
	account, err := world.n.store.LoadAccount(world.holder)
	require.NoError(t, err)
	require.NoError(t, world.n.store.SaveAccount(account))
	world.commit()

	admission, err := NewHolderDecisionAdmission(world.a.args)
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(admission)
	require.NoError(t, err)
	require.NoError(t, writer.BindNativeRecordOwners(nil, nil, nil))
	require.Nil(t, admission.NativeHolderPolicy())
	root, journal := qualSP224State(t, world.n.store)
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		token := []byte(sp238SToken)
		key, err := HolderDecisionKey(class, token, world.holder)
		require.NoError(t, err)
		got, err := writer.decision.CurrentHolderFinalState(world.n.context, HolderDecisionView{
			Class: class, Token: token, Holder: world.holder, Key: key, CEBEpoch: 1,
		})
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		require.Equal(t, holderFinalReadState{}, got)
	}
	afterRoot, afterJournal := qualSP224State(t, world.n.store)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, afterJournal)
}
