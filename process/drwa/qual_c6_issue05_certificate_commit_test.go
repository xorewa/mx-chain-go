package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C6 / Issue 05: the Supernova headers executor runs ShardRegistry.Committed
// after every executed block, which replaces the registry retention
// certificate, while the block-commit path reads the registry at the settled
// header's root. The actual registry, native store and reader are used; the
// executor's commit is placed between the reader's certificate capture and
// its trie read (the reader's first flag query, as in the Y17 race tests).
func qualC6ExecutorDuringRead(t *testing.T, w *registrySettlementWorld, execute func()) *bool {
	t.Helper()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	executed := false
	flags.IsFlagEnabledCalled = func(flag core.EnableEpochFlag) bool {
		if !executed && flag == common.AutoBalanceDataTriesFlag {
			executed = true
			execute()
		}
		return false
	}
	w.imp.args.RecipientProofFlags = flags
	return &executed
}

// qualC6ExecuteOrdinaryBlock commits one executed block with an ordinary
// account change, then the native registry's commit hook.
func qualC6ExecuteOrdinaryBlock(t *testing.T, w *registrySettlementWorld, address string) []byte {
	t.Helper()
	account, err := w.store.LoadAccount([]byte(address))
	require.NoError(t, err)
	require.NoError(t, w.store.SaveAccount(account))
	root, err := w.store.Commit()
	require.NoError(t, err)
	require.NoError(t, w.registry.Committed())
	return root
}

func TestQualC6Issue05RegistryReadAcrossExecutorCommit(t *testing.T) {
	// Idle chain: the settled root is the certified committed root, and the
	// executor commits a block that changes neither root nor generation. The
	// certificate pointer is replaced with identical content.
	t.Run("empty executed block on the certified root", func(t *testing.T) {
		w := qualT4World(t)
		root := qualT4Commit(t, w, qualT4PendingMember(qualT4Token))
		require.NoError(t, w.registry.Committed())
		before := w.registry.retentionCertificate.Load()
		require.NotNil(t, before)
		require.Equal(t, root, before.root)
		executed := qualC6ExecutorDuringRead(t, w, func() { require.NoError(t, w.registry.Committed()) })
		read := w.registry.settlement.retentionOriginReader()
		got, err := read(root)
		require.True(t, *executed)
		after := w.registry.retentionCertificate.Load()
		require.NotSame(t, before, after, "the executor replaced the certificate")
		require.Equal(t, before.root, after.root)
		require.Equal(t, before.generation, after.generation)
		require.NoError(t, err, "an unchanged certificate is not a changed registry owner")
		require.Equal(t, map[string]struct{}{string(qualT4Origin()): {}}, got)
		require.Equal(t, root, w.root())
	})

	// Busy chain: the executor's committed root is already past the settled
	// root, and it commits another ordinary block during the read. The
	// selected root was never certified; the certificate plays no part in
	// the authenticated read of that root.
	t.Run("ordinary executed block past an uncertified settled root", func(t *testing.T) {
		w := qualT4World(t)
		settled := qualT4Commit(t, w, qualT4PendingMember(qualT4Token))
		require.NoError(t, w.registry.Committed())
		tip := qualC6ExecuteOrdinaryBlock(t, w, "labelled-ordinary-account-ahead-00")
		require.NotEqual(t, settled, tip)
		before := w.registry.retentionCertificate.Load()
		require.Equal(t, tip, before.root)
		var raced []byte
		executed := qualC6ExecutorDuringRead(t, w, func() {
			raced = qualC6ExecuteOrdinaryBlock(t, w, "labelled-ordinary-account-race-00")
		})
		read := w.registry.settlement.retentionOriginReader()
		got, err := read(settled)
		require.True(t, *executed)
		require.Equal(t, raced, w.registry.retentionCertificate.Load().root)
		require.NoError(t, err, "an executor commit past an uncertified settled root is not a registry read refusal")
		require.Equal(t, map[string]struct{}{string(qualT4Origin()): {}}, got)
	})

	// Control (Y17): an observation the certificate certified still retries
	// when the certified generation changes during the read.
	t.Run("certified root with changed generation stays pending", func(t *testing.T) {
		w := qualT4World(t)
		root := qualT4Commit(t, w, qualT4PendingMember(qualT4Token))
		w.registry.retentionCertificate.Store(&registryRetentionCertificate{root: root, generation: 1})
		executed := qualC6ExecutorDuringRead(t, w, func() {
			w.registry.retentionCertificate.Store(&registryRetentionCertificate{root: root, generation: 2})
		})
		read := w.registry.settlement.retentionOriginReader()
		got, err := read(root)
		require.True(t, *executed)
		require.Nil(t, got)
		require.ErrorIs(t, err, ErrInvalidRegistryDelta)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
		got, err = read(root)
		require.NoError(t, err)
		require.Contains(t, got, string(qualT4Origin()))
	})
}
