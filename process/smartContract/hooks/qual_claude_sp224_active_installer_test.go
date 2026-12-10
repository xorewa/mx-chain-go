package hooks_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/config"
	ht "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

// SP2-24 24.3 (Claude helper lane): the ACTIVE typed installer of the native
// hook (evaluatedHeaderTime.go install, the path BeginDRWAHeaderEvaluationForHeader
// returns when the per-header activation predicate is true), as the block
// processors use it. The hook is built with a hasher and the activation
// predicate; everything else is the upstream mock set and the same native
// epoch handler as qualClaudeSP224PlainHook. For each case: the typed answer
// (an accepted context with its exact coordinates, or the exact refusal when
// one input changes) and, next to it, the ordinary readback, which must equal
// the plain upstream-shaped hook's readback of the same header
// (TestQualClaudeSP224PlainReadbackOfTheActiveInstallerHeaders, also run on
// the upstream reference).
//
// The activation coordinate (epoch 11, round 30) is a synthetic fixture
// value, not an admitted enforcement epoch or round.
func qualClaudeSP224ActiveHook(t *testing.T, closeAtCleanup bool) *hooks.BlockChainHookImpl {
	t.Helper()
	args := createMockBlockChainHookArgs()
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	flags, err := enablers.NewEnableEpochsHandler(config.EnableEpochs{SupernovaEnableEpoch: 10}, &epochNotifier.EpochNotifierStub{})
	require.NoError(t, err)
	args.EnableEpochsHandler = flags
	args.Hasher = blake2b.NewBlake2b()
	args.DRWAHeaderTimeEnabled = func() bool { return true }
	args.DRWAHeaderTimeEnabledAt = func(epoch uint32, round uint64) bool { return epoch >= 11 && round >= 30 }
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	require.True(t, hook.DRWAHeaderTimeBound())
	if closeAtCleanup {
		t.Cleanup(func() { require.NoError(t, hook.Close()) })
	}
	return hook
}

func qualClaudeSP224Plain(t *testing.T, name string) qualClaudeSP224PlainCase {
	t.Helper()
	for _, tc := range qualClaudeSP224PlainCases() {
		if tc.name == name {
			return tc
		}
	}
	require.FailNow(t, "no plain case "+name)
	return qualClaudeSP224PlainCase{}
}

func qualClaudeSP224Identity(t *testing.T, header data.HeaderHandler) []byte {
	t.Helper()
	identity, err := core.CalculateHash(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), header)
	require.NoError(t, err)
	return identity
}

func TestQualClaudeSP224ActiveTypedInstaller(t *testing.T) {
	// Accepted: the first enforced header, on a shard and on the metachain.
	for _, accepted := range []struct {
		name  string
		locus uint32
	}{{"shard_first_enforced", 0}, {"meta_first_enforced", core.MetachainShardId}} {
		t.Run("accepted/"+accepted.name, func(t *testing.T) {
			tc := qualClaudeSP224Plain(t, accepted.name)
			hook := qualClaudeSP224ActiveHook(t, true)
			header := tc.header()
			install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(header)
			require.NoError(t, err)
			defer end()
			require.NoError(t, install(header))
			context, err := hook.EvaluatedHeaderTimeContext()
			require.NoError(t, err)
			at, err := context.Milliseconds()
			require.NoError(t, err)
			require.EqualValues(t, 1234567, at)
			identity, locus := context.HeaderIdentity()
			require.Equal(t, qualClaudeSP224Identity(t, header), identity)
			require.Equal(t, accepted.locus, locus)
			shard, epoch, nonce, round, err := context.ExecutionCoordinates()
			require.NoError(t, err)
			require.Equal(t, accepted.locus, shard)
			require.EqualValues(t, 11, epoch)
			require.EqualValues(t, 52, nonce)
			require.EqualValues(t, 30, round)
			again, err := hook.EvaluatedHeaderTimeContext()
			require.NoError(t, err)
			require.Same(t, context, again, "one context per evaluated header")
			require.Equal(t, tc.want, qualClaudeSP224Read(hook), "ordinary readback unchanged by the typed installer")

			end()
			_, err = context.Milliseconds()
			require.ErrorIs(t, err, ht.ErrInactiveHeaderTime, "the context ends with its block")
			_, err = hook.EvaluatedHeaderTimeContext()
			require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
			require.NotErrorIs(t, err, ht.ErrHeaderTimeBeforeEnforcement)
			require.Equal(t, tc.want, qualClaudeSP224Read(hook), "the end leaves the native header installed")
		})
	}

	// Refusals: one input changed against the accepted shard case each time.
	for _, refusal := range []struct {
		name, plain string
		want        error
		before      bool // the distinct before-enforcement answer
	}{
		{"round_before_activation", "shard_round_before", ht.ErrHeaderTimeBeforeEnforcement, true},
		{"epoch_before_activation", "shard_epoch_before", ht.ErrHeaderTimeBeforeEnforcement, true},
		{"header_before_supernova", "shard_before_supernova", ht.ErrHeaderTimeBeforeEnforcement, true},
		{"header_time_zero", "shard_time_zero", ht.ErrUnavailableHeaderTime, false},
	} {
		t.Run("refused/"+refusal.name, func(t *testing.T) {
			tc := qualClaudeSP224Plain(t, refusal.plain)
			hook := qualClaudeSP224ActiveHook(t, true)
			header := tc.header()
			install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(header)
			require.NoError(t, err, "beginning never fails for a native proposal")
			defer end()
			require.NoError(t, install(header), "native installation keeps its own outcome")
			context, err := hook.EvaluatedHeaderTimeContext()
			require.Nil(t, context)
			require.ErrorIs(t, err, refusal.want)
			if refusal.before {
				require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
			} else {
				require.NotErrorIs(t, err, ht.ErrInactiveHeaderTime)
			}
			require.Equal(t, tc.want, qualClaudeSP224Read(hook))
		})
	}

	t.Run("refused/installed_header_is_not_the_candidate", func(t *testing.T) {
		hook := qualClaudeSP224ActiveHook(t, true)
		candidate := qualClaudeSP224Plain(t, "shard_first_enforced").header()
		other := qualClaudeSP224Plain(t, "shard_other_nonce")
		install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(candidate)
		require.NoError(t, err)
		defer end()
		require.NoError(t, install(other.header()))
		context, err := hook.EvaluatedHeaderTimeContext()
		require.Nil(t, context)
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
		require.NotErrorIs(t, err, ht.ErrHeaderTimeBeforeEnforcement)
		require.Equal(t, other.want, qualClaudeSP224Read(hook), "the installed header is read back, as upstream")
	})

	t.Run("refused/raw_installation_inside_the_evaluation", func(t *testing.T) {
		hook := qualClaudeSP224ActiveHook(t, true)
		tc := qualClaudeSP224Plain(t, "shard_first_enforced")
		other := qualClaudeSP224Plain(t, "shard_other_nonce")
		header := tc.header()
		install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(header)
		require.NoError(t, err)
		defer end()
		require.NoError(t, install(header))
		context, err := hook.EvaluatedHeaderTimeContext()
		require.NoError(t, err)
		require.NoError(t, hook.SetCurrentHeader(other.header()))
		_, err = context.Milliseconds()
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime, "an issued context does not survive a raw replacement")
		_, err = hook.EvaluatedHeaderTimeContext()
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
		require.Equal(t, other.want, qualClaudeSP224Read(hook))
	})

	t.Run("refused/nil_header", func(t *testing.T) {
		hook := qualClaudeSP224ActiveHook(t, true)
		plain := qualClaudeSP224PlainHook(t)
		tc := qualClaudeSP224Plain(t, "shard_first_enforced")
		require.NoError(t, hook.SetCurrentHeader(tc.header()))
		require.NoError(t, plain.SetCurrentHeader(tc.header()))
		install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(tc.header())
		require.NoError(t, err)
		defer end()
		require.ErrorIs(t, install(nil), hooks.ErrNilCurrentHeader, "the native error, as the plain setter returns it")
		require.ErrorIs(t, plain.SetCurrentHeader(nil), hooks.ErrNilCurrentHeader)
		context, err := hook.EvaluatedHeaderTimeContext()
		require.Nil(t, context)
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
		require.Equal(t, qualClaudeSP224Read(plain), qualClaudeSP224Read(hook))
		require.Equal(t, tc.want, qualClaudeSP224Read(hook))
	})

	t.Run("refused/closed_hook", func(t *testing.T) {
		hook := qualClaudeSP224ActiveHook(t, false)
		require.NoError(t, hook.Close())
		tc := qualClaudeSP224Plain(t, "shard_first_enforced")
		header := tc.header()
		install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(header)
		require.NoError(t, err, "native proposal processing still finishes during shutdown")
		defer end()
		require.NoError(t, install(header))
		context, err := hook.EvaluatedHeaderTimeContext()
		require.Nil(t, context)
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
		require.NotErrorIs(t, err, ht.ErrHeaderTimeBeforeEnforcement)
		require.Equal(t, tc.want, qualClaudeSP224Read(hook))
	})
}
