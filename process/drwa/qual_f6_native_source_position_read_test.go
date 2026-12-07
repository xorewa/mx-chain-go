package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Native ordinary amounts are used solely for read-only position arithmetic.
// This does not invoke a protected source operation, certify any current
// policy, write a position or admit a carrier.
func TestQualF6NativeSourcePositionPreparationOrdinaryReadOnly(t *testing.T) {
	fixture := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "source")
	native := fixture.operation(t)
	parser, err := parsers.NewESDTTransferParser(fixture.args.Marshalizer)
	require.NoError(t, err)
	parsed, err := parser.ParseESDTTransfers(fixture.input.CallerAddr, fixture.input.RecipientAddr, fixture.input.Function, fixture.input.Arguments)
	require.NoError(t, err)
	token := []byte("ORDINARY-abcdef")
	codec := &registrationRecords{marshaller: fixture.args.Marshalizer, hasher: sha256.NewSha256(), maxBytes: 4096}
	records, err := newRootLeafRecords(codec, 32)
	require.NoError(t, err)
	reader := &setupLocalStateReader{current: &currentLifecycleReader{coordinator: fixture.args.ShardCoordinator}, records: records}
	position := &initializedPositionState{token: token, family: core.Fungible}
	plan := &nativePositionTransfer{reader: reader, local: localSetupState{positions: position},
		binding: positionTransferBinding{maxKeys: 1, maxLegs: 1}}
	root, err := fixture.store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := fixture.store.JournalLen()

	// Existing local-only owner continues to reject a remote holder.
	require.ErrorIs(t, plan.prepare(native, fixture.source, parsed), errSetupLocalState)
	// Explicit source-only arithmetic observes the actual local native
	// quantity and prepares one debit; it does not load or credit remote.
	plan.sourceOnly = true
	require.NoError(t, plan.prepare(native, fixture.source, parsed))
	require.Len(t, plan.balances, 1)
	require.Equal(t, fixture.source, plan.balances[0].holder)
	require.Equal(t, []byte{100}, plan.balances[0].change.before)
	require.Equal(t, []byte{90}, plan.balances[0].change.final)
	require.Equal(t, uint32(core.Fungible), parsed.ESDTTransfers[0].ESDTTokenType)
	require.Equal(t, int64(100), fixture.balance(t, fixture.source).Int64())
	require.Equal(t, int64(20), fixture.balance(t, fixture.destination).Int64())
	after, err := fixture.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, fixture.store.JournalLen())
	require.NoError(t, native.guard.finish())
	require.True(t, (*nativeDirectFTSourceGate)(nil).IsInterfaceNil())
}
