package drwa

import (
	"bytes"
	"fmt"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

var x02LocalClasses = []string{
	"RETIRE_PROGRAM", "SAFETY_PROFILE_MIGRATION", "REQUALIFY_CEB", "HIGH_IMPACT_CEB_CHANGE",
	"ROTATE_PROGRAM_OPERATIONAL_AUTHORITY", "RECOVER_PROGRAM_OPERATIONAL_AUTHORITY",
	"RECOVER_PROGRAM_OPERATIONAL_AUTHORITY_HIGH_IMPACT", "RECOVER_PROGRAM_ADMINISTRATION_AUTHORITY",
	"RECOVER_PROGRAM_RECOVERY_AUTHORITY", "RECOVER_PROGRAM_ADMINISTRATION_AND_RECOVERY_AUTHORITIES",
}

const x02ApprovalWindowMS = 60_000

func x02Expiry(t *testing.T, earliest HeaderMilliseconds) HeaderMilliseconds {
	t.Helper()
	until, err := core.SafeAddUint64(uint64(earliest), x02ApprovalWindowMS)
	require.NoError(t, err)
	return HeaderMilliseconds(until)
}

// The proposal envelope uses the selected specimen geometry. The class host
// supplies synthetic admission, authority and effect predicates. AccountsDB,
// rollback, evaluated header time and the GAS record owner are native.
func x02ProposedAction(t *testing.T, class, purpose string, proposed, earliest, expiry HeaderMilliseconds) (
	*qualGovernedActionFixture, *sp253ArmHost, []byte,
) {
	t.Helper()
	f := qualGovernedActionNew(t)
	f.p.class, f.p.earliest, f.p.until = []byte(class), earliest, expiry
	require.LessOrEqual(t, proposed, earliest)
	require.Less(t, earliest, expiry)
	f.h.minimum = earliest - proposed
	// A fixture-only ceiling independent of the selected envelope expiry.
	f.h.maximum = min(300_000, math.MaxUint64-proposed)
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, uint64(proposed))
	host := &sp253ArmHost{qualGovernedActionHost: f.h,
		binding: administrativeTransferBinding{source: sp253Address(1), destination: sp253Address(0), shard: 1,
			purpose: purpose, authorizationClass: purpose},
		bounds: projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}}
	if purpose != "" {
		f.h.arm = true
		f.p.payload = []byte(purpose)
		f.g.host = host
	}
	f.initialize(t)
	return f, host, f.propose(t)
}

func x02Authorize(t *testing.T, f *qualGovernedActionFixture, id []byte, at HeaderMilliseconds) HeaderMilliseconds {
	t.Helper()
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, uint64(at))
	require.NoError(t, f.g.authorize(f.x, id, []byte("synthetic-full-authorize")))
	approved, err := f.x.Milliseconds()
	require.NoError(t, err)
	return approved
}

func x02Restart(t *testing.T, f *qualGovernedActionFixture) {
	t.Helper()
	host := f.g.host
	root := f.commit(t)
	require.NoError(t, f.s.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	f.reopen(t, f.s)
	f.g.host = host
	require.Zero(t, f.s.JournalLen())
}

func TestQualX02SP245ApprovalWindowByClass(t *testing.T) {
	cases := []struct{ class, purpose string }{}
	for _, class := range x02LocalClasses {
		cases = append(cases, struct{ class, purpose string }{class: class})
	}
	for _, purpose := range []string{"HOLDER_RECOVERY", "REDEMPTION", "EXTERNAL_ORDER", "PROGRAM_WIND_DOWN"} {
		cases = append(cases, struct{ class, purpose string }{administrativeTransferClass, purpose})
	}
	for _, tc := range cases {
		label := tc.class
		if tc.purpose != "" {
			label += "/" + tc.purpose
		}
		t.Run(label, func(t *testing.T) {
			proposed, earliest := HeaderMilliseconds(100), HeaderMilliseconds(600)
			switch tc.class {
			case "RECOVER_PROGRAM_OPERATIONAL_AUTHORITY":
				earliest = proposed + 60_000
			case "RECOVER_PROGRAM_OPERATIONAL_AUTHORITY_HIGH_IMPACT":
				earliest = proposed + 120_000
			case "RECOVER_PROGRAM_ADMINISTRATION_AUTHORITY", "RECOVER_PROGRAM_RECOVERY_AUTHORITY",
				"RECOVER_PROGRAM_ADMINISTRATION_AND_RECOVERY_AUTHORITIES":
				earliest = proposed + 180_000
			}
			expiry := x02Expiry(t, earliest)
			for _, elapsed := range []uint64{0, 59_999, 60_000, 60_001} {
				t.Run(fmt.Sprint(elapsed), func(t *testing.T) {
					f, arm, id := x02ProposedAction(t, tc.class, tc.purpose, proposed, earliest, expiry)
					approved := x02Authorize(t, f, id, earliest)
					require.Equal(t, earliest, approved)
					startTime, err := core.SafeAddUint64(uint64(approved), elapsed)
					require.NoError(t, err)
					if elapsed != 0 {
						x02Restart(t, f)
						f.x = qualGovernedContext(t, f.c, core.MetachainShardId, startTime)
					}
					initial, _, retained, err := f.g.load(id)
					require.NoError(t, err)
					require.Equal(t, "EXECUTABLE", initial.status)
					envelope, digest, expectedID := f.expected(uint64(proposed))
					require.Equal(t, expectedID, id)
					require.Equal(t, envelope, initial.envelope)
					require.Equal(t, digest, initial.digest)
					require.Equal(t, governedActionWindow{proposed, earliest, expiry}, initial.window)
					start := func() error { return f.g.start(f.x, id, []byte("synthetic-current-start")) }
					nonce := bytes.Clone(qualRegistryValue(t, f.s, string(f.counter())))
					if elapsed >= x02ApprovalWindowMS {
						f.h.hooks["start"] = func() { t.Fatal("class revalidation reached after expiry") }
						f.h.hooks["authorize"] = func() { t.Fatal("class authorization reached after expiry") }
						f.denied(t, func() error {
							err := f.g.authorize(f.x, id, []byte("synthetic-full-authorize"))
							require.ErrorIs(t, err, errGovernedActionTime)
							return err
						})
						f.denied(t, func() error {
							err := start()
							require.ErrorIs(t, err, errGovernedActionTime)
							return err
						})
						require.Zero(t, f.h.effects)
						require.Zero(t, arm.emits)
						r, _, raw, err := f.g.load(id)
						require.NoError(t, err)
						require.Equal(t, initial, r)
						require.Equal(t, retained, raw)
						qualAssertContainmentBalance(t, f.s, 100)
					} else {
						require.NoError(t, start())
						r, _, _, err := f.g.load(id)
						require.NoError(t, err)
						require.Equal(t, "IN_PROGRESS", r.status)
						require.EqualValues(t, startTime, r.started)
						require.Equal(t, initial.window, r.window)
						require.Equal(t, initial.digest, r.digest)
						qualAssertContainmentBalance(t, f.s, 97)
						require.Equal(t, 1, f.h.effects)
						if tc.purpose != "" {
							require.Equal(t, 1, arm.emits)
							require.Equal(t, r.started+7, arm.projection.expiry)
							require.Equal(t, id, arm.projection.action)
							require.Equal(t, initial.digest, arm.projection.digest)
						} else {
							require.Zero(t, r.expiry)
						}
					}
					require.Equal(t, nonce, qualRegistryValue(t, f.s, string(f.counter())))
				})
			}
		})
	}
}

func TestQualX02SP245ApprovalWindowOrdering(t *testing.T) {
	const proposed, earliest, laterApproval = 100, 105, 305
	expiry := x02Expiry(t, earliest)
	f, _, id := x02ProposedAction(t, "RETIRE_PROGRAM", "", proposed, earliest, expiry)
	nonce := bytes.Clone(qualRegistryValue(t, f.s, string(f.counter())))
	start := func() error { return f.g.start(f.x, id, []byte("synthetic-current-start")) }
	authorize := func() error { return f.g.authorize(f.x, id, []byte("synthetic-full-authorize")) }

	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, earliest-1)
	f.denied(t, func() error {
		err := authorize()
		require.ErrorIs(t, err, errGovernedActionTime)
		return err
	})
	for _, at := range []uint64{earliest, laterApproval - 1, laterApproval} {
		f.x = qualGovernedContext(t, f.c, core.MetachainShardId, at)
		f.denied(t, func() error {
			err := start()
			require.ErrorIs(t, err, errGovernedActionRecord)
			return err
		})
	}
	require.Equal(t, nonce, qualRegistryValue(t, f.s, string(f.counter())))
	require.Zero(t, f.h.effects)
	qualAssertContainmentBalance(t, f.s, 100)
	// A fresh authorization at the stored expiry must also refuse.
	for _, at := range []HeaderMilliseconds{expiry, expiry + 1} {
		f.x = qualGovernedContext(t, f.c, core.MetachainShardId, uint64(at))
		f.denied(t, func() error {
			err := authorize()
			require.ErrorIs(t, err, errGovernedActionTime)
			return err
		})
	}
	require.Equal(t, nonce, qualRegistryValue(t, f.s, string(f.counter())))

	// Later approval leaves less time before the same immutable expiry.
	for _, tc := range []struct {
		at      HeaderMilliseconds
		elapsed uint64
		wantErr error
	}{
		{expiry - 1, 59_799, nil},
		{expiry, 59_800, errGovernedActionTime},
		{expiry + 1, 59_801, errGovernedActionTime},
	} {
		t.Run(fmt.Sprint(tc.elapsed), func(t *testing.T) {
			f, _, id := x02ProposedAction(t, "RETIRE_PROGRAM", "", proposed, earliest, expiry)
			approved := x02Authorize(t, f, id, laterApproval)
			require.EqualValues(t, laterApproval, approved)
			x02Restart(t, f)
			f.x = qualGovernedContext(t, f.c, core.MetachainShardId, uint64(tc.at))
			require.GreaterOrEqual(t, tc.at, approved)
			require.Equal(t, tc.elapsed, uint64(tc.at-approved))
			start := func() error { return f.g.start(f.x, id, []byte("synthetic-current-start")) }
			if tc.wantErr == nil {
				require.NoError(t, start())
				require.Equal(t, 1, f.h.effects)
			} else {
				f.denied(t, func() error {
					err := start()
					require.ErrorIs(t, err, tc.wantErr)
					return err
				})
				require.Zero(t, f.h.effects)
			}
		})
	}
}

func TestQualX02SP245ApprovalWindowNativeArithmetic(t *testing.T) {
	const earliest HeaderMilliseconds = math.MaxUint64 - x02ApprovalWindowMS - 1
	expiry := x02Expiry(t, earliest)
	for _, at := range []HeaderMilliseconds{expiry - 1, expiry, expiry + 1} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			f, _, id := x02ProposedAction(t, "RETIRE_PROGRAM", "", earliest-10, earliest, expiry)
			require.EqualValues(t, earliest, x02Authorize(t, f, id, earliest))
			f.x = qualGovernedContext(t, f.c, core.MetachainShardId, uint64(at))
			start := func() error { return f.g.start(f.x, id, []byte("synthetic-current-start")) }
			if at < expiry {
				require.NoError(t, start())
			} else {
				f.denied(t, func() error {
					err := start()
					require.ErrorIs(t, err, errGovernedActionTime)
					return err
				})
			}
		})
	}
	t.Run("overflow_and_reversed_windows", func(t *testing.T) {
		_, err := core.SafeAddUint64(math.MaxUint64-x02ApprovalWindowMS+1, x02ApprovalWindowMS)
		require.Error(t, err)
		f := qualGovernedActionNew(t)
		f.x = qualGovernedContext(t, f.c, core.MetachainShardId, math.MaxUint64-10)
		_, err = newGovernedActionWindow(f.x, 11, 0, math.MaxUint64-1, math.MaxUint64)
		require.Error(t, err)
		_, err = newGovernedActionWindow(f.x, 1, 11, math.MaxUint64-1, math.MaxUint64)
		require.Error(t, err)
		for _, until := range []HeaderMilliseconds{math.MaxUint64 - 2, math.MaxUint64 - 1} {
			_, err = newGovernedActionWindow(f.x, 1, 10, math.MaxUint64-1, until)
			require.ErrorIs(t, err, errGovernedActionTime)
		}
	})
}

func TestQualX02SP245ApprovalWindowPreservesF06(t *testing.T) {
	f, arm, id := x02ProposedAction(t, administrativeTransferClass, "HOLDER_RECOVERY", 100, 105, x02Expiry(t, 105))
	require.EqualValues(t, 105, x02Authorize(t, f, id, 105))
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 60_104)
	require.NoError(t, f.g.start(f.x, id, []byte("synthetic-current-start")))
	x02Restart(t, f)
	p := arm.projection
	require.EqualValues(t, 60_111, p.expiry)
	for _, at := range []uint64{60_110, 60_111, 60_112} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			source := sp253Source(t, 1, p)
			source.context = qualGovernedContext(t, source.clock, 1, at)
			if at < uint64(p.expiry) {
				sp253DeniedSource(t, source, func() error { return source.close("EXPIRED") })
				require.NoError(t, source.consume())
				source.assertState(t, "CONSUMED", "", source.host.effect)
				source.context = qualGovernedContext(t, source.clock, 1, at+10)
				sp253DeniedSource(t, source, func() error { return source.close("EXPIRED") })
				return
			}
			sp253DeniedSource(t, source, source.consume)
			require.NoError(t, source.close("EXPIRED"))
			source.assertState(t, "CLOSED_UNUSED", "EXPIRED", nil)
			require.Zero(t, source.host.effectCalls)
		})
	}
}

func TestQualX02SP245DelayedDestinationAdmission(t *testing.T) {
	r := newClaudeCovRecipientWorld(t)
	// The same retained source effect and allocation are used at either age.
	// Advance the destination evaluated header far beyond the fixture origin.
	shard := r.w.args.ShardCoordinator.SelfId()
	hook, _ := qualT42Hook(t, r.w.db, shard, true)
	ctx, _ := qualT42Install(t, hook, shard, 180_000)
	r.selected.header, r.w.setup.context = ctx, ctx
	r.w.reader.current.source = hook
	r.current.err = errClaudeCovNative
	root, journal, outputs := r.state(t)
	_, _, _, err := r.settle(r.settlementCall(t))
	require.ErrorIs(t, err, errClaudeCovNative)
	r.requireUnchanged(t, root, journal, outputs)
	r.current.err = nil
	out, result, _, err := r.settle(r.settlementCall(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.NotNil(t, result)
	require.EqualValues(t, 4, r.balance(t, r.dest).Int64())
}
