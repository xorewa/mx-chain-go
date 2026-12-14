package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestX10InstalledLifecycleWaitsForRegistryHistory(t *testing.T) {
	n := qualSP268SelfAuthNode(t)
	shard := n.pcf.bootstrapComponents.ShardCoordinator().SelfId()
	// Synthetic destination with installed lifecycle routes and a registered
	// token. The original-generation pin and selected history are unavailable.
	source := &drwaFinalityEvidence{persistedRegistryShard: &shard}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	recipient := pools.CreatePoolsHolder(1, shard)
	t.Cleanup(func() { require.NoError(t, recipient.Close()) })
	importer, err := drwa.NewFinalityImport(drwa.ArgsFinalityImport{
		Accounts: n.store, Marshaller: n.pcf.coreData.InternalMarshalizer(), Hasher: n.pcf.coreData.Hasher(),
		SelfShardID: shard, Source: source, Validator: &factoryMock.HeaderValidatorStub{},
		Proofs: &consensusMock.HeaderSigVerifierMock{}, Integrity: &factoryMock.HeaderIntegrityVerifierStub{},
		Exclusions: exclusions, MaxRecordBytes: 4096, RecipientPools: recipient, RecipientEvidenceBytes: 1 << 16,
	})
	require.NoError(t, err)
	require.NoError(t, importer.BindRegistrySettlement(n.handler.(*drwa.ShardRegistry), 8))

	token, epoch, limit := []byte(qualSP222Fresh), qualSP268Uint64(1), qualSP268Uint64(40)
	cases := []struct {
		name string
		args [][]byte
	}{
		{drwa.LifecycleSealFunctionName, [][]byte{token, epoch, []byte("SETUP_SEALED"), []byte("synthetic binding"), limit}},
		{drwa.SetupPhaseFunctionName, [][]byte{token, epoch, []byte("SETUP_READY_ACK"), []byte("synthetic binding"), limit}},
		{drwa.ActivationStateFunctionName, [][]byte{token, []byte("binding"), []byte("record"), []byte("body"), []byte("material"), limit}},
		{drwa.BootstrapStateFunctionName, [][]byte{token, []byte("binding"), []byte("intent"), []byte("FNG"), []byte("profile"), []byte("manager"),
			[]byte("effect-0"), []byte("effect-1"), []byte("schema"), []byte("network"), []byte("material"), limit}},
	}
	for _, clock := range []struct {
		label string
		epoch uint32
	}{{"before-enforcement", 11}, {"enforced", 12}} {
		t.Run(clock.label, func(t *testing.T) {
			require.NoError(t, n.hook.SetCurrentHeader(&block.Header{Epoch: clock.epoch, Round: 440, Nonce: 5}))
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					installed, err := n.builtIns.Get(tc.name)
					require.NoError(t, err)
					require.False(t, installed.IsInterfaceNil())
					input := qualSP237Seal(tc.args...)
					input.Function = tc.name
					root, err := n.store.RootHash()
					require.NoError(t, err)
					before := n.store.JournalLen()
					output, err := n.hook.ProcessBuiltInFunction(input)
					require.Nil(t, output)
					require.ErrorIs(t, err, vm.ErrDRWAExecution)
					require.ErrorIs(t, err, drwa.ErrFinalityImport)
					after, err := n.store.RootHash()
					require.NoError(t, err)
					require.Equal(t, root, after)
					require.Equal(t, before, n.store.JournalLen())

					input.CallerAddr = n.sender
					output, err = n.hook.ProcessBuiltInFunction(input)
					require.Nil(t, output)
					require.Error(t, err)
					require.NotErrorIs(t, err, vm.ErrDRWAExecution, "the owner's native sender check is deterministic")
					require.Equal(t, before, n.store.JournalLen())
				})
			}
		})
	}

	// A deterministic native error on an ordinary call survives both modes.
	ordinary := qualSP237Seal()
	ordinary.Function = core.BuiltInFunctionSaveKeyValue
	_, withheld := n.hook.ProcessBuiltInFunction(ordinary)
	require.Error(t, withheld)
	require.NotErrorIs(t, withheld, vm.ErrDRWAExecution)
	source.persistedRegistryShard = nil
	_, available := n.hook.ProcessBuiltInFunction(ordinary)
	require.Equal(t, available, withheld)
}

func TestX10RegistryOriginBindingAndOrdinaryRetention(t *testing.T) {
	source := &drwaFinalityEvidence{
		retention: &drwaFinalityEvidenceRetention{}, windowValidity: 1,
	}
	read := func([]byte) (map[string]struct{}, error) { return map[string]struct{}{}, nil }
	// A fresh deployed path still requires a settled selector at bind.
	require.ErrorIs(t, source.BindRegistryOriginRetention(read), vm.ErrDRWAExecution)
	require.Nil(t, source.registryOrigins)
	require.NoError(t, source.RegistrySettlementReady(), "no persisted registry history applies")
	_, scoped := source.registryRetentionShard()
	require.False(t, scoped, "ordinary and metachain paths have no registry retention scope")

	source.marshaller = &marshal.GogoProtoMarshalizer{}
	source.hasher = blake2b.NewBlake2b()
	source.windowTimeFlags = qualWindowTimeFlags()
	source.windowValidity, source.windowFrontier = 100, 1101
	shard := uint32(1)
	header := &block.HeaderV3{ShardID: shard, Nonce: 1, Round: 2, TimestampMs: 1000}
	raw, err := source.marshaller.Marshal(header)
	require.NoError(t, err)
	hash := source.hasher.Compute(string(raw))
	unit := dataRetriever.GetHeadersDataUnit(shard)
	// The early return needs neither the protected retention journal nor a
	// replacement native write. Unscoped and foreign old headers still expire.
	require.NoError(t, source.PinNativeWindowRecord(unit, header, hash, raw, nil, nil))
	persisted := uint32(0)
	source.persistedRegistryShard = &persisted
	require.NoError(t, source.PinNativeWindowRecord(unit, header, hash, raw, nil, nil))
}
