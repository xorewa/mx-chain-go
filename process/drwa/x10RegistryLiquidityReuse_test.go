package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	native "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	vmMock "github.com/multiversx/mx-chain-vm-common-go/mock"
	"github.com/stretchr/testify/require"
)

func TestX10RegistryRetentionAnchorRejectsUnreadableOrMalformedValue(t *testing.T) {
	reader := &holderPriorReader{codec: &registrationRecords{hasher: sha256.NewSha256()}}
	readErr := errors.New("selected root is unavailable")
	tracker := &trieMock.DataTrieTrackerStub{
		RetrieveValueCalled: func(key []byte) ([]byte, uint32, error) {
			require.Equal(t, []byte(registryRetentionAnchorKey), key)
			return nil, 0, readErr
		},
	}
	anchor, legacy, err := readRegistryRetentionAnchor(reader, tracker)
	require.ErrorIs(t, err, readErr)
	require.Nil(t, anchor)
	require.False(t, legacy)

	tracker.RetrieveValueCalled = func(_ []byte) ([]byte, uint32, error) {
		return []byte("truncated registry commitment"), 0, nil
	}
	anchor, legacy, err = readRegistryRetentionAnchor(reader, tracker)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Nil(t, anchor)
	require.False(t, legacy)
}

func TestX10RegistryReuseAcrossNativeCrossShardLiquidity(t *testing.T) {
	w := qualT4World(t)
	const regulated = "TOKEN-abcdef"
	const second = "OTHER-abcdef"
	meta := sp238ERegistryWith(t, sp238ERegistryDeltaPriced)
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(regulated, sp279Total(sp238ERegistryDeltaPriced, 3))))
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(second, sp279Total(sp238ERegistryDeltaPriced, 3))))
	_, outputs, err := meta.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 2)
	b, in := w.delivery(regulated, sp279Deltas(t, outputs[0])[0], true)
	w.beginRegistry(b)
	_, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	w.commitRegistry(b)

	sender, recipient := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sender[31], recipient[31] = 0, 1
	coordinator, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	require.NotEqual(t, coordinator.ComputeId(sender), coordinator.ComputeId(recipient))
	args := routeBuiltinArgs(w.store, coordinator, sender)
	liquidity, err := native.NewESDTDataStorage(native.ArgsNewESDTDataStorage{
		Accounts: args.Accounts, Marshalizer: args.Marshalizer, ShardCoordinator: coordinator,
		EnableEpochsHandler: args.EnableEpochsHandler, GlobalSettingsHandler: &vmMock.GlobalSettingsHandlerStub{},
	})
	require.NoError(t, err)
	key := []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + "ORDINARY-abcdef")
	entry := &esdt.ESDigitalToken{Type: uint32(core.DynamicSFT), Value: big.NewInt(10), Reserved: []byte{1},
		TokenMetaData: &esdt.MetaData{Nonce: 1, Name: []byte("ordinary liquidity")}}
	raw, err := args.Marshalizer.Marshal(entry)
	require.NoError(t, err)
	root := qualT4Commit(t, w, map[string][]byte{string(append(bytes.Clone(key), 1)): raw})
	systemRoot := func() []byte {
		system, err := w.store.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		return bytes.Clone(system.(state.UserAccountHandler).GetRootHash())
	}
	oldRoot, oldSystemRoot := bytes.Clone(root), systemRoot()
	record := w.value("pending", registryFinalKey([]byte(regulated)))
	require.NotEmpty(t, record)
	decoder := &x10RegistryRecordDecoder{Marshalizer: w.imp.args.Marshaller, record: record}
	w.imp.args.Marshaller = decoder
	read := w.registry.settlement.retentionOriginReader()
	require.NotNil(t, read)
	want := map[string]struct{}{string(w.hash(b)): {}}
	w.registry.settlement.readiness = func() error {
		got, err := read(root)
		if err == nil {
			require.Equal(t, want, got)
		}
		return err
	}
	checkProtected := func() {
		require.NoError(t, w.registry.BeginExecution())
		member, err := w.registry.ClassifyToken([]byte(regulated))
		require.NoError(t, err)
		require.True(t, member)
	}
	checkProtected()
	reads := decoder.reads
	require.Positive(t, reads)
	// The ordinary upstream ESDTNFTTransfer sender calls this exact storage path
	// with the negative cross-shard transfer quantity.
	require.NoError(t, liquidity.AddToLiquiditySystemAcc(key, entry.Type, 1, big.NewInt(-3), false))
	root, err = w.store.Commit()
	require.NoError(t, err)
	require.NoError(t, w.registry.Committed())
	require.NotEqual(t, oldRoot, root)
	require.NotEqual(t, oldSystemRoot, systemRoot())
	got, err := liquidity.GetMetaDataFromSystemAccount(key, 1)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(7), got.Value)
	checkProtected()
	require.Equal(t, reads, decoder.reads, "native liquidity must not decode the unchanged registry again")

	b2, in2 := w.delivery(second, sp279Deltas(t, outputs[1])[0], true, 1)
	w.beginRegistry(b2)
	_, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in2)
	require.NoError(t, err)
	w.commitRegistry(b2)
	root = w.root()
	want[string(w.hash(b2))] = struct{}{}
	checkProtected()
	require.Greater(t, decoder.reads, reads, "a native registry mutation must reverify the changed inventory")
}
