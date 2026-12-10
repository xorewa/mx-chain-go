package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Supporting evidence for the P3-033 equivalence candidate
// (nativeInitialSupplyActionPolicy.go:153): every first-supply argument the
// P05 decoder accepts and the owner binds re-encodes to exactly the same
// bytes. Starting from the TEST ONLY labelled synthetic call data, each
// single-byte change of the first argument is either refused by the decoder
// or the binder, or re-encodes to itself; no accepted non-canonical form of
// an accepted action exists in this neighbourhood.
func TestQualClaudeR31P3BoundPayloadIsTheDecodedArgument(t *testing.T) {
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	origin := bytes.Clone(w.ceb.body.supplyOrigin)
	callData, raw, _ := claudeF09P3Payload(t, w.setup, origin, w.ceb.body.token, 20)
	parts := bytes.Split(callData, []byte("@"))
	require.Len(t, parts, 3)
	pair, err := hex.DecodeString(string(parts[2]))
	require.NoError(t, err)
	policy, err := w.ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.NoError(t, err)
	limits := claudeF09P3Limits()
	root, journal := qualSP224State(t, w.store)

	// bind mirrors bindInitialSupplyAction L142-152 for a signer equal to
	// the decoded origin.
	bind := func(arg0 []byte) (*nativeInitialSupplyBoundAction, error) {
		decoded, e := decodeFirstSupplyPhysical(w.setup.codec, [][]byte{arg0, pair}, limits)
		if e != nil {
			return nil, e
		}
		inner := &vmcommon.ContractCallInput{Function: decoded.body.function, RecipientAddr: bytes.Clone(decoded.body.origin),
			VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(decoded.body.origin), CallValue: big.NewInt(0), CallType: vm.DirectCall,
				Arguments: decoded.inner.Arguments}}
		return policy.bindAuthenticatedOrigin(bytes.Clone(decoded.body.origin), decoded.body, inner, limits)
	}
	bound, err := bind(raw)
	require.NoError(t, err)
	require.Equal(t, raw, bound.payload)

	accepted, refused := 0, 0
	check := func(arg0 []byte) {
		got, e := bind(arg0)
		if e != nil {
			require.Nil(t, got)
			refused++
			return
		}
		accepted++
		require.Equal(t, arg0, got.payload, "an accepted argument re-encodes to itself")
	}
	for i := range raw {
		for _, mask := range []byte{0x01, 0x80, 0xff} {
			changed := bytes.Clone(raw)
			changed[i] ^= mask
			check(changed)
		}
		check(append(bytes.Clone(raw[:i]), raw[i+1:]...))
		check(append(append(bytes.Clone(raw[:i]), 0), raw[i:]...))
	}
	check(append(bytes.Clone(raw), 0))
	require.Positive(t, refused)
	t.Logf("single-byte neighbourhood of %d bytes: %d accepted (each re-encoded to itself), %d refused", len(raw), accepted, refused)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
