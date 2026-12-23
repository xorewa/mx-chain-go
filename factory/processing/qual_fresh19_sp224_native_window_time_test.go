package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func qualWindowTimeFlags() common.EnableEpochsHandler {
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
		return flag == common.SupernovaFlag
	}
	return flags
}

// Labelled synthetic operation lease for the retained-only historical
// fixtures; the installed-hook test below uses the actual processing owner.
func qualReadNativeWindowRecord(t *testing.T, source *drwaFinalityEvidence, unit dataRetriever.UnitType, origin data.HeaderHandler, hash []byte, evaluated data.HeaderHandler, evaluatedHash []byte) ([]byte, error) {
	t.Helper()
	if evaluated == nil {
		return source.ReadNativeWindowRecord(unit, origin, hash, evaluated, evaluatedHash, nil)
	}
	clock, err := drwa.NewEvaluatedHeaderTime(source.windowTimeFlags, source.marshaller, source.hasher)
	require.NoError(t, err)
	context, err := clock.BeginBound(evaluated, func() (func(), error) { return func() {}, nil }, func() error { return nil })
	require.NoError(t, err)
	defer clock.Reset()
	return source.ReadNativeWindowRecord(unit, origin, hash, evaluated, evaluatedHash, context)
}

func TestQualFresh19SP224NativeWindowUsesInstalledHeaderTime(t *testing.T) {
	const validity = 596000 // selected synthetic certificate window.
	user := qualSP225GenesisStore(t)
	node := qualSP224MetaNode(t, true, user)
	service := dataRetriever.NewChainStorer()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	pins, err := openDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hasher.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	source := &drwaFinalityEvidence{marshaller: mar, hasher: hasher, retention: pins, windowValidity: validity, windowTimeFlags: node.pcf.coreData.EnableEpochsHandler()}
	header := func(ms uint64) data.HeaderHandler {
		return &block.MetaBlockV3{Epoch: 12, Round: 440, Nonce: 5, TimestampMs: ms, ChainID: []byte("SP2-24 fixture"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
	}
	encode := func(h data.HeaderHandler) ([]byte, []byte) {
		raw, err := mar.Marshal(h)
		require.NoError(t, err)
		return raw, hasher.Compute(string(raw))
	}
	origin := header(1000)
	raw, hash := encode(origin)
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, origin, hash, raw, nil, nil))
	root, err := user.RootHash()
	require.NoError(t, err)
	journal := user.JournalLen()
	snapshot, err := pins.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	checkUnchanged := func() {
		actual, err := user.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, actual)
		require.Equal(t, journal, user.JournalLen())
		persisted, err := pins.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.Equal(t, snapshot, persisted)
	}
	for _, boundary := range []struct {
		name         string
		milliseconds uint64
		want         error
	}{
		{"before-origin", 999, drwa.ErrRetainedMetaOutsideWindow},
		{"at-origin", 1000, nil},
		{"inside-window", 1000 + validity - 1, nil},
		{"at-inclusive-end", 1000 + validity, nil},
		{"after-inclusive-end", 1000 + validity + 1, drwa.ErrRetainedMetaOutsideWindow},
	} {
		t.Run(boundary.name, func(t *testing.T) {
			evaluated := header(boundary.milliseconds)
			_, evaluatedHash := encode(evaluated)
			context, end, err := qualSP224Evaluate(t, node.hook, evaluated)
			require.NoError(t, err)
			defer end()
			got, err := source.ReadNativeWindowRecord(dataRetriever.MetaBlockUnit, origin, hash, evaluated, evaluatedHash, context)
			if boundary.want != nil {
				require.ErrorIs(t, err, boundary.want)
				require.Nil(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, raw, got)
			}
			checkUnchanged()
		})
	}
	t.Run("wrong-or-ended-evaluation", func(t *testing.T) {
		evaluated := header(1000)
		_, evaluatedHash := encode(evaluated)
		another := header(1001)
		foreign, end, err := qualSP224Evaluate(t, node.hook, another)
		require.NoError(t, err)
		got, err := source.ReadNativeWindowRecord(dataRetriever.MetaBlockUnit, origin, hash, evaluated, evaluatedHash, foreign)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Nil(t, got)
		checkUnchanged()
		end()
		got, err = source.ReadNativeWindowRecord(dataRetriever.MetaBlockUnit, origin, hash, evaluated, evaluatedHash, foreign)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Nil(t, got)
		checkUnchanged()
	})
	t.Run("not-supernova", func(t *testing.T) {
		legacy := &block.MetaBlockV3{Epoch: 11, Round: 439, Nonce: 5, TimestampMs: 1000}
		legacyRaw, legacyHash := encode(legacy)
		err := source.PinNativeWindowRecord(dataRetriever.MetaBlockUnit, legacy, legacyHash, legacyRaw, nil, nil)
		require.ErrorIs(t, err, headertime.ErrUnavailableHeaderTime)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
		checkUnchanged()
	})
}
