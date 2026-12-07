package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Read-only calculation from genuine native ordinary balances. No source
// evidence, admitting policy, protected credit, terminal result or proof is
// constructed by this fixture.
func TestQualF6NativeRecipientPositionPreparationOrdinaryReadOnly(t *testing.T) {
	fixture := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "receiver")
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

	require.ErrorIs(t, plan.prepare(native, fixture.source, parsed), errSetupLocalState)
	plan.destinationOnly = true
	require.NoError(t, plan.prepare(native, fixture.source, parsed))
	require.Len(t, plan.balances, 1)
	require.Equal(t, fixture.destination, plan.balances[0].holder)
	require.Equal(t, []byte{20}, plan.balances[0].change.before)
	require.Equal(t, []byte{30}, plan.balances[0].change.final)
	sender, receiver, err := resolveDirectFTRecipientAccounts(native.accounts, fixture.input)
	require.NoError(t, err)
	require.Nil(t, sender)
	require.Equal(t, fixture.destination, receiver.AddressBytes())
	require.NoError(t, native.bindUser(sender, fixture.source))
	require.NoError(t, native.bindUser(receiver, fixture.destination))
	require.Equal(t, int64(100), fixture.balance(t, fixture.source).Int64())
	require.Equal(t, int64(20), fixture.balance(t, fixture.destination).Int64())
	after, err := fixture.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, fixture.store.JournalLen())
	require.NoError(t, native.guard.finish())
}
