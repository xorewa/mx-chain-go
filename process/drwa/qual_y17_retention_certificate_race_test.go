package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The certificate changes after the reader captures it but before it opens
// the selected root. The read is discarded, then the same committed root is
// accepted once the certificate is stable.
func TestQualY17CertificateSwapDuringRegistryRootReadIsPending(t *testing.T) {
	w := qualT4World(t)
	root := qualT4Commit(t, w, qualT4PendingMember(qualT4Token))
	w.registry.retentionCertificate.Store(&registryRetentionCertificate{root: root, generation: 1})
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	changed := false
	flags.IsFlagEnabledCalled = func(core.EnableEpochFlag) bool {
		if !changed {
			changed = true
			w.registry.retentionCertificate.Store(&registryRetentionCertificate{root: root, generation: 2})
		}
		return false
	}
	w.imp.args.RecipientProofFlags = flags
	read := w.registry.settlement.retentionOriginReader()
	got, err := read(root)
	require.True(t, changed)
	require.Nil(t, got)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
	got, err = read(root)
	require.NoError(t, err)
	require.Contains(t, got, string(qualT4Origin()))
}

func TestQualY17ModeSwapDuringRegistryLastUseReadIsPending(t *testing.T) {
	w := qualT4World(t)
	root := qualT4Commit(t, w, qualT4PendingMember(qualT4Token))
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	reads := 0
	flags.IsFlagEnabledCalled = func(flag core.EnableEpochFlag) bool {
		if flag == common.AutoBalanceDataTriesFlag {
			reads++
			return reads > 1
		}
		return false
	}
	w.imp.args.RecipientProofFlags = flags
	got, err := w.registry.settlement.retentionLastUseReader()(root)
	require.Nil(t, got)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
}
