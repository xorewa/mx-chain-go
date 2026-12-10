package hooks_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

// SP2-24 24.3 (Claude helper lane): the ordinary readback of the headers the
// active typed installer test (qual_claude_sp224_active_installer_test.go)
// installs, on a hook built exactly as upstream builds it (no hasher, no DRWA
// predicate). This file uses only upstream API so that it runs unchanged on
// the upstream reference tree; the active test asserts that the DRWA typed
// installer leaves the same values. The expected values are fixed here and
// follow from the native header-time rules: from the Supernova epoch a V3
// header carries milliseconds, before it a header carries seconds.

type qualClaudeSP224Reading struct {
	seconds, milliseconds, round, nonce uint64
	epoch                               uint32
}

type qualClaudeSP224PlainCase struct {
	name   string
	header func() data.HeaderHandler
	want   qualClaudeSP224Reading
}

// Synthetic fixture coordinates: Supernova from epoch 10; the active test's
// DRWA activation predicate is (epoch >= 11 and round >= 30).
func qualClaudeSP224PlainCases() []qualClaudeSP224PlainCase {
	return []qualClaudeSP224PlainCase{
		{"shard_first_enforced", func() data.HeaderHandler {
			return &block.HeaderV3{Epoch: 11, Round: 30, Nonce: 52, TimestampMs: 1234567, ChainID: []byte("c")}
		}, qualClaudeSP224Reading{1234, 1234567, 30, 52, 11}},
		{"meta_first_enforced", func() data.HeaderHandler {
			return &block.MetaBlockV3{Epoch: 11, Round: 30, Nonce: 52, TimestampMs: 1234567, ChainID: []byte("c")}
		}, qualClaudeSP224Reading{1234, 1234567, 30, 52, 11}},
		{"shard_round_before", func() data.HeaderHandler {
			return &block.HeaderV3{Epoch: 11, Round: 29, Nonce: 52, TimestampMs: 1234567, ChainID: []byte("c")}
		}, qualClaudeSP224Reading{1234, 1234567, 29, 52, 11}},
		{"shard_epoch_before", func() data.HeaderHandler {
			return &block.HeaderV3{Epoch: 10, Round: 30, Nonce: 52, TimestampMs: 1234567, ChainID: []byte("c")}
		}, qualClaudeSP224Reading{1234, 1234567, 30, 52, 10}},
		{"shard_other_nonce", func() data.HeaderHandler {
			return &block.HeaderV3{Epoch: 11, Round: 30, Nonce: 53, TimestampMs: 1234999, ChainID: []byte("c")}
		}, qualClaudeSP224Reading{1234, 1234999, 30, 53, 11}},
		{"shard_time_zero", func() data.HeaderHandler {
			return &block.HeaderV3{Epoch: 11, Round: 30, Nonce: 52, ChainID: []byte("c")}
		}, qualClaudeSP224Reading{0, 0, 30, 52, 11}},
		{"shard_before_supernova", func() data.HeaderHandler {
			return &block.Header{Epoch: 9, Round: 30, Nonce: 52, TimeStamp: 1234, ChainID: []byte("c")}
		}, qualClaudeSP224Reading{1234, 1234000, 30, 52, 9}},
	}
}

func qualClaudeSP224PlainHook(t *testing.T) *hooks.BlockChainHookImpl {
	t.Helper()
	args := createMockBlockChainHookArgs()
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	flags, err := enablers.NewEnableEpochsHandler(config.EnableEpochs{SupernovaEnableEpoch: 10}, &epochNotifier.EpochNotifierStub{})
	require.NoError(t, err)
	args.EnableEpochsHandler = flags
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hook.Close()) })
	return hook
}

func qualClaudeSP224Read(hook *hooks.BlockChainHookImpl) qualClaudeSP224Reading {
	return qualClaudeSP224Reading{hook.CurrentTimeStamp(), hook.CurrentTimeStampMs(), hook.CurrentRound(), hook.CurrentNonce(), hook.CurrentEpoch()}
}

func TestQualClaudeSP224PlainReadbackOfTheActiveInstallerHeaders(t *testing.T) {
	for _, tc := range qualClaudeSP224PlainCases() {
		t.Run(tc.name, func(t *testing.T) {
			hook := qualClaudeSP224PlainHook(t)
			require.NoError(t, hook.SetCurrentHeader(tc.header()))
			require.Equal(t, tc.want, qualClaudeSP224Read(hook))
			// The ordinary nil-header refusal leaves the readback as it was.
			require.ErrorIs(t, hook.SetCurrentHeader(nil), hooks.ErrNilCurrentHeader)
			require.Equal(t, tc.want, qualClaudeSP224Read(hook))
		})
	}
}
