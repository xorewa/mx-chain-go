package drwa

import (
	"bytes"
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY11RegistrationAcquireNativeWitnessReadCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	meta := &block.MetaBlockV3{Nonce: 4, Round: 15, Epoch: 10, ChainID: []byte("unit-chain"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw, err := w.mar.Marshal(meta)
	require.NoError(t, err)
	metaHash := w.owner.args.Hasher.Compute(string(raw))
	w.source.headers[string(metaHash)] = meta
	missingExecuted := bytes.Repeat([]byte{0xa5}, w.owner.args.Hasher.Size())
	service := &RegistrationAckWitnessService{selection: &RegistrationAckSelection{owner: w.owner}}
	_, err = service.acquireNativeWitnessWithSource(selectedRegistrationAck{target: RegistrationAckTarget{
		Shard: 0, MetaHash: metaHash, MetaNonce: meta.Nonce,
	}}, nativeRegistrationAppliedSource{hash: missingExecuted, nonce: w.header.Nonce}, nil)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Equal(t, []string{"h:" + string(metaHash), "h:" + string(missingExecuted)}, w.source.asked[len(w.source.asked)-2:])
}

func TestY11RegistrationCaptureSourceReadCause(t *testing.T) {
	w := newClaudeRegackWorld(t)
	missingExecuted := bytes.Repeat([]byte{0xa6}, w.owner.args.Hasher.Size())
	service := &RegistrationAckWitnessService{
		selection: &RegistrationAckSelection{owner: w.owner},
		source:    &y11FirstFaultSource{},
		retention: w.observer,
	}
	err := service.captureRegistrationSource(context.Background(), w.token,
		selectedRegistrationAck{target: RegistrationAckTarget{Shard: w.ref.Shard}},
		nativeRegistrationAppliedSource{hash: missingExecuted, nonce: w.header.Nonce,
			root: bytes.Repeat([]byte{0x07}, w.owner.args.Hasher.Size())})
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Equal(t, "h:"+string(missingExecuted), w.source.asked[len(w.source.asked)-1])
}
