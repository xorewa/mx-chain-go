package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type retainedMetaFixture struct {
	raw   map[string][]byte
	reads int
}

func TestY04RetainedMetaAncestryPreservesMarshalCause(t *testing.T) {
	cause := errors.New("synthetic executing meta marshal failure")
	h := blake2b.NewBlake2b()
	mar := &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, cause }}
	got := VerifyRetainedMetaAncestry(&retainedMetaFixture{}, mar, h, &block.MetaBlockV3{}, make([]byte, h.Size()), nil, 0, 1)
	require.ErrorIs(t, got, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got), "marshal cause retains its deterministic class")
}

func TestY04RetainedMetaAncestryPreservesDecodeCause(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"deterministic", func(err error) error { return err }, vm.DRWADeterministic},
		{"node-local", func(err error) error { return vm.DRWALocalRecordFault("synthetic retained decode", err) }, vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("synthetic retained meta decode failure")
			h := blake2b.NewBlake2b()
			anchorRaw := []byte("retained anchor encoding")
			anchorHash := h.Compute(string(anchorRaw))
			b := &block.MetaBlockV3{Nonce: 2, PrevHash: anchorHash}
			bRaw := []byte("executing B encoding")
			mar := &marshallerMock.MarshalizerStub{
				MarshalCalled:   func(interface{}) ([]byte, error) { return bRaw, nil },
				UnmarshalCalled: func(interface{}, []byte) error { return tc.wrap(cause) },
			}
			source := &retainedMetaFixture{raw: map[string][]byte{string(anchorHash): anchorRaw}}
			got := VerifyRetainedMetaAncestry(source, mar, h, b, h.Compute(string(bRaw)), anchorHash, 1, 1)
			require.Equal(t, 1, source.reads, "hash-matched retained header reached the decoder")
			require.ErrorIs(t, got, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(got))
		})
	}
}

func (s *retainedMetaFixture) IsInterfaceNil() bool { return s == nil }
func (s *retainedMetaFixture) RetainedMetaHeader(hash []byte) ([]byte, error) {
	s.reads++
	raw, ok := s.raw[string(hash)]
	if !ok {
		return nil, errors.New("native record not pinned")
	}
	return raw, nil
}

func TestQualSP222RetainedMetaAncestry(t *testing.T) {
	const window = 596000 / 4000 // Q2's 149 complete block intervals; inclusive endpoints.
	mar, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	source := &retainedMetaFixture{raw: map[string][]byte{}}
	hashes := make([][]byte, window+2)
	var b *block.MetaBlockV3
	for nonce := 1; nonce < len(hashes); nonce++ {
		b = &block.MetaBlockV3{Nonce: uint64(nonce), Round: uint64(nonce), PrevHash: hashes[nonce-1]}
		raw, err := mar.Marshal(b)
		require.NoError(t, err)
		hashes[nonce] = h.Compute(string(raw))
		source.raw[string(hashes[nonce])] = raw
	}
	verify := func(metaHash []byte, nonce uint64) error {
		source.reads = 0
		return VerifyRetainedMetaAncestry(source, mar, h, b, hashes[window+1], metaHash, nonce, window)
	}
	require.NoError(t, verify(hashes[1], 1))
	require.Equal(t, window, source.reads)
	require.NoError(t, verify(hashes[window], window))
	require.Equal(t, 1, source.reads)
	require.ErrorIs(t, verify(h.Compute("earlier"), 0), ErrRetainedMetaOutsideWindow)
	require.Zero(t, source.reads)
	require.ErrorIs(t, verify(hashes[window+1], window+1), ErrRetainedMetaOutsideWindow)
	require.Zero(t, source.reads)
	require.ErrorIs(t, verify(h.Compute("different authenticated branch"), 1), ErrRetainedMetaNotAncestor)
	require.Equal(t, window, source.reads)
	raw := source.raw[string(hashes[window])]
	delete(source.raw, string(hashes[window]))
	require.ErrorIs(t, verify(hashes[1], 1), vm.ErrDRWAExecution)
	require.Equal(t, 1, source.reads)
	source.raw[string(hashes[window])] = []byte("different bytes")
	require.ErrorIs(t, verify(hashes[1], 1), vm.ErrDRWAExecution)
	source.raw[string(hashes[window])] = raw
	// The executing block is owner input; a mismatch is a node fault.
	require.ErrorIs(t, VerifyRetainedMetaAncestry(source, mar, h, b, h.Compute("wrong B"), hashes[1], 1, window), vm.ErrDRWAExecution)
	require.ErrorIs(t, VerifyRetainedMetaAncestry(nil, mar, h, b, hashes[window+1], hashes[1], 1, window), vm.ErrDRWAExecution)
	require.ErrorIs(t, VerifyRetainedMetaAncestry(source, mar, h, b, hashes[window+1], hashes[1], 1, 0), vm.ErrDRWAExecution)
	// A native source record with an authenticated hash but invalid nonce or
	// predecessor is still a fatal committed-context fault, not client refusal.
	bad := &block.MetaBlockV3{Nonce: 7, Round: 7}
	badRaw, err := mar.Marshal(bad)
	require.NoError(t, err)
	badHash := h.Compute(string(badRaw))
	source.raw[string(badHash)] = badRaw
	consumer := &block.MetaBlockV3{Nonce: 9, PrevHash: badHash}
	consumerRaw, err := mar.Marshal(consumer)
	require.NoError(t, err)
	require.ErrorIs(t, VerifyRetainedMetaAncestry(source, mar, h, consumer, h.Compute(string(consumerRaw)), badHash, 8, window), vm.ErrDRWAExecution)
	consumer.Nonce = 8
	consumerRaw, err = mar.Marshal(consumer)
	require.NoError(t, err)
	require.ErrorIs(t, VerifyRetainedMetaAncestry(source, mar, h, consumer, h.Compute(string(consumerRaw)), hashes[1], 1, window), vm.ErrDRWAExecution)
}
