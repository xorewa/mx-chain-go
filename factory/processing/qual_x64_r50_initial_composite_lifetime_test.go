package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50InitialCompositeKeepsOnlySameBindingProgress(t *testing.T) {
	first := drwa.NativeInitialPlaneBinding{Executing: []byte("first selected native execution")}
	second := drwa.NativeInitialPlaneBinding{Executing: []byte("second selected native execution")}
	var absent *drwaFinalityEvidence
	require.ErrorIs(t, absent.BeginNativeInitialComposite(first), drwa.ErrFinalityImport)
	absent.EndNativeInitialComposite(false)

	evidence := &drwaFinalityEvidence{hasher: blake2b.NewBlake2b()}
	require.ErrorIs(t, evidence.BeginNativeInitialComposite(first), drwa.ErrFinalityImport)
	evidence.history = &nativeAcceptedHistory{}
	require.NoError(t, evidence.BeginNativeInitialComposite(first))
	require.True(t, evidence.initialCompositeActive)
	firstIdentity := bytes.Clone(evidence.initialCompositeBinding)
	require.NotEmpty(t, firstIdentity)
	evidence.initialCompositeDone = map[uint8]bool{initialNativeState: true}
	evidence.initialCompositeMetaHash = []byte("authenticated meta checkpoint")
	evidence.initialNativeCursor = &initialNativeHistoryCursor{Mode: initialNativeState, Completed: true}

	require.NoError(t, evidence.BeginNativeInitialComposite(first))
	require.Equal(t, firstIdentity, evidence.initialCompositeBinding)
	require.True(t, evidence.initialCompositeDone[initialNativeState], "same binding retains completed mode")
	require.NotEmpty(t, evidence.initialCompositeMetaHash)
	evidence.EndNativeInitialComposite(true)
	require.False(t, evidence.initialCompositeActive)
	require.Equal(t, firstIdentity, evidence.initialCompositeBinding, "incomplete work retains its binding")
	require.True(t, evidence.initialCompositeDone[initialNativeState])
	require.NotNil(t, evidence.initialNativeCursor)

	require.NoError(t, evidence.BeginNativeInitialComposite(second))
	require.NotEqual(t, firstIdentity, evidence.initialCompositeBinding)
	require.Nil(t, evidence.initialCompositeDone, "another selected history cannot inherit prior completion")
	require.Nil(t, evidence.initialCompositeMetaHash)
	evidence.initialCompositeDone = map[uint8]bool{initialNativeCanonical: true}
	evidence.initialNativeCursor = &initialNativeHistoryCursor{Mode: initialNativeCanonical}
	evidence.EndNativeInitialComposite(false)
	require.False(t, evidence.initialCompositeActive)
	require.Nil(t, evidence.initialCompositeBinding)
	require.Nil(t, evidence.initialCompositeDone)
	require.Nil(t, evidence.initialCompositeMetaHash)
	require.Nil(t, evidence.initialNativeCursor, "complete work clears the replay cursor")
}
