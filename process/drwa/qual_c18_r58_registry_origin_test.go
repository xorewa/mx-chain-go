package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// c18MetaProofFault refuses the proof of every metachain header; other
// shards' proofs are verified by the native verifier.
type c18MetaProofFault struct {
	process.InterceptedHeaderSigVerifier
	cause error
	calls int
}

func (f *c18MetaProofFault) VerifyHeaderProof(p data.HeaderProofHandler) error {
	if p.GetHeaderShardId() == core.MetachainShardId {
		f.calls++
		return f.cause
	}
	return f.InterceptedHeaderSigVerifier.VerifyHeaderProof(p)
}

func c18DeltaCall(in *vmcommon.ContractCallInput, edit func(*vmcommon.ContractCallInput)) *vmcommon.ContractCallInput {
	c := *in
	c.Arguments = make([][]byte, len(in.Arguments))
	for i, argument := range in.Arguments {
		c.Arguments[i] = bytes.Clone(argument)
	}
	c.CallerAddr = bytes.Clone(in.CallerAddr)
	edit(&c)
	return &c
}

// The registry delta's origin is the one native SCR of the executing block:
// the delivered call must be that SCR exactly. A call whose arguments,
// caller or gas differ from the retained SCR is refused deterministically
// with nothing written, and the real call keeps its origin.
func TestC18R58RegistryDeltaOriginMustBeTheExactNativeSCR(t *testing.T) {
	w, b, input := r17RegistryCoverageWorld(t)
	s := w.registry.settlement
	w.beginRegistry(b)
	root, journal := w.root(), w.store.JournalLen()
	nonce, origin, err := s.sourceOrigin(input)
	require.NoError(t, err)
	require.NotZero(t, nonce)
	require.Len(t, origin, w.imp.args.Hasher.Size())

	for name, edit := range map[string]func(*vmcommon.ContractCallInput){
		"token argument":   func(c *vmcommon.ContractCallInput) { c.Arguments[0] = []byte("OTHER-abcdef") },
		"ordinal argument": func(c *vmcommon.ContractCallInput) { c.Arguments[1][7] ^= 1 },
		"limit argument":   func(c *vmcommon.ContractCallInput) { c.Arguments[2][7] ^= 1 },
		"caller":           func(c *vmcommon.ContractCallInput) { c.CallerAddr[0] ^= 1 },
		"gas beyond the SCR": func(c *vmcommon.ContractCallInput) {
			c.GasProvided = ^uint64(0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			refusedNonce, refused, err := s.sourceOrigin(c18DeltaCall(input, edit))
			require.Same(t, ErrInvalidRegistryDelta, err)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			require.Zero(t, refusedNonce)
			require.Nil(t, refused)
			require.Equal(t, root, w.root())
			require.Equal(t, journal, w.store.JournalLen())
		})
	}
	again, originAgain, err := s.sourceOrigin(input)
	require.NoError(t, err)
	require.Equal(t, nonce, again)
	require.Equal(t, origin, originAgain)

	// A metachain link whose proof the native verifier refuses is no
	// origin: its own error and class are returned.
	proofs := w.imp.reader.proofs
	defer func() { w.imp.reader.proofs = proofs }()
	for _, cause := range []error{errors.New("synthetic refused metachain proof"),
		vm.DRWAMarkNodeLocal(vm.ErrDRWAValidatorSetUnavailable)} {
		fault := &c18MetaProofFault{InterceptedHeaderSigVerifier: proofs, cause: cause}
		w.imp.reader.proofs = fault
		refusedNonce, refused, err := s.sourceOrigin(input)
		require.Positive(t, fault.calls)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.ClassOfDRWAError(cause), vm.ClassOfDRWAError(err))
		require.Zero(t, refusedNonce)
		require.Nil(t, refused)
		require.Equal(t, root, w.root())
	}
}
