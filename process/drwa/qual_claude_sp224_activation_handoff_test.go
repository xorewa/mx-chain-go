package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// SP2-24 24.3 (Claude helper lane): local native-owner activation of the
// typed time for every consumer timing rule of qualClaudeSP224Rules that is
// bound to a hook, and restart in the middle of the metachain-to-source
// operation handoff. Local component evidence only: no validator, localnet
// or network run, and no canonical runtime admission (that stays with
// SP2-13 and the tracker L65 T40 EXISTING-39 obligation).

// Synthetic activation coordinate of this fixture (not an admitted value).
const (
	qualClaudeSP224ActivationEpoch uint32 = 11
	qualClaudeSP224ActivationRound uint64 = 30
)

func qualClaudeSP224Enforced(epoch uint32, round uint64) bool {
	return epoch >= qualClaudeSP224ActivationEpoch && round >= qualClaudeSP224ActivationRound
}

// qualClaudeSP224EnforcedFrom is qualClaudeSP224Enforced with the given
// activation epoch.
func qualClaudeSP224EnforcedFrom(activation uint32) func(uint32, uint64) bool {
	return func(epoch uint32, round uint64) bool {
		return epoch >= activation && round >= qualClaudeSP224ActivationRound
	}
}

// qualClaudeSP224AdmittedAndRefused returns the rule's first admitted and
// first refused tested time and the refusal's error.
func qualClaudeSP224AdmittedAndRefused(t *testing.T, rule qualClaudeSP224Rule) (uint64, uint64, error) {
	t.Helper()
	var admitted, refused uint64
	var want error
	for _, at := range qualClaudeSP224Sorted(rule.times) {
		if rule.times[at] == nil && admitted == 0 {
			admitted = at
		}
		if rule.times[at] != nil && refused == 0 {
			refused, want = at, rule.times[at]
		}
	}
	require.NotZero(t, admitted)
	require.NotZero(t, refused)
	return admitted, refused, want
}

func TestQualClaudeSP224ConsumersAtTheNativeOwnerActivation(t *testing.T) {
	for _, rule := range qualClaudeSP224Rules() {
		if !rule.rebind {
			continue
		}
		// The fixed-epoch rows' synthetic verifiers accept only header epoch
		// 10 (qual_sp224_consumer_matrix_more_test.go:55, :77, :91). Their
		// native activation epoch is therefore E = 10: E-1 = 9 is refused by
		// the hook before any verifier runs, and E = 10 is the verifiable
		// accepted case. At E+1 the hook is active and the verifier's epoch
		// binding refuses.
		activation := qualClaudeSP224ActivationEpoch
		if rule.fixedEpoch {
			activation = 10
		}
		in := qualClaudeSP224HookInputs{enabledAt: qualClaudeSP224EnforcedFrom(activation)}
		admitted, refused, refusal := qualClaudeSP224AdmittedAndRefused(t, rule)
		for _, coordinate := range []struct {
			name   string
			epoch  uint32
			round  uint64
			active bool
		}{
			{"epoch_just_before", activation - 1, qualClaudeSP224ActivationRound, false},
			{"round_just_before", activation, qualClaudeSP224ActivationRound - 1, false},
			{"at_activation", activation, qualClaudeSP224ActivationRound, true},
			{"round_just_after", activation, qualClaudeSP224ActivationRound + 1, true},
			{"epoch_just_after", activation + 1, qualClaudeSP224ActivationRound, true},
		} {
			t.Run(fmt.Sprintf("%s/%s", rule.name, coordinate.name), func(t *testing.T) {
				// The same fixture and the same admitted header time; only the
				// block's epoch and round differ between the cases.
				c, _ := rule.build(t, in, admitted)
				require.True(t, c.hook.DRWAHeaderTimeBound())
				header := qualClaudeSP224Header(c.shard, coordinate.epoch, coordinate.round, admitted)
				context, end, err := qualClaudeSP224Evaluate(t, c.hook, header)
				defer end()
				if !coordinate.active {
					require.Nil(t, context)
					require.ErrorIs(t, err, ErrHeaderTimeBeforeEnforcement)
					// The consumer, given no context, refuses (with the typed
					// view's inactive answer, or its own exact refusal where
					// it checks the context first) and changes nothing.
					want := rule.noContext
					if want == nil {
						want = ErrInactiveHeaderTime
					}
					if c.ownLookup {
						// The consumer reads the hook itself, inside the
						// refused block's evaluation: the hook's distinct
						// before-enforcement answer.
						want = ErrHeaderTimeBeforeEnforcement
					}
					require.ErrorIs(t, qualClaudeSP224Outcome(t, c, nil, rule.readOnly), want)
					return
				}
				require.NoError(t, err)
				_, epoch, _, round, coordinatesErr := context.ExecutionCoordinates()
				require.NoError(t, coordinatesErr)
				require.Equal(t, coordinate.epoch, epoch)
				require.Equal(t, coordinate.round, round)
				if rule.fixedEpoch && coordinate.epoch != 10 {
					// Active, but the synthetic verifier binds epoch 10.
					require.ErrorIs(t, qualClaudeSP224Outcome(t, c, context, rule.readOnly), errInvalidRegistrationRecord)
					return
				}
				require.NoError(t, qualClaudeSP224Outcome(t, c, context, rule.readOnly))
			})
		}
		// At the activation coordinate the consumer's own time rule still
		// decides: the first refused time is refused with the rule's error.
		t.Run(rule.name+"/at_activation_rule_still_applies", func(t *testing.T) {
			c, _ := rule.build(t, in, refused)
			header := qualClaudeSP224Header(c.shard, activation, qualClaudeSP224ActivationRound, refused)
			context, end, err := qualClaudeSP224Evaluate(t, c.hook, header)
			defer end()
			require.NoError(t, err)
			require.ErrorIs(t, qualClaudeSP224Outcome(t, c, context, rule.readOnly), refusal)
		})
		// A context issued before activation does not exist; one issued at
		// activation ends with its block and is refused afterwards.
		t.Run(rule.name+"/ended_activation_context", func(t *testing.T) {
			c, _ := rule.build(t, in, admitted)
			header := qualClaudeSP224Header(c.shard, activation, qualClaudeSP224ActivationRound, admitted)
			context, end, err := qualClaudeSP224Evaluate(t, c.hook, header)
			require.NoError(t, err)
			end()
			require.ErrorIs(t, qualClaudeSP224Outcome(t, c, context, rule.readOnly), ErrInactiveHeaderTime)
		})
	}
}

// The consumers that compare the evaluated header's epoch with their own
// configured enforcement epoch (registrationAdmission.go:122 creation, :386
// retention; registrationCancellation.go:117), at, just before and just after
// it, with the exact refusal and unchanged state
// (TestQualSP224EnforcementEpochBound... in the T42 matrix asserts only that
// an error occurs). The bootstrap proof (bootstrapProofMechanics.go) has no
// enforcement epoch of its own; its activation is the hook's, qualified in
// TestQualClaudeSP224ConsumersAtTheNativeOwnerActivation.
func TestQualClaudeSP224ConsumerEnforcementEpochExact(t *testing.T) {
	for _, enable := range []uint32{9, 10, 11} {
		admitted := enable <= 10 // evaluated header epoch 10
		t.Run(fmt.Sprintf("registration_creation/enable_%d", enable), func(t *testing.T) {
			f := qualRegistrationAdmission(t, core.FungibleESDT)
			f.admit.enableEpoch = enable
			root, journal := qualSP224State(t, f.store)
			err := f.register(t, qualRegistrationCreator(t, "TOKEN-abcdef"))
			if admitted {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errInvalidRegistrationRecord)
			after, afterJournal := qualSP224State(t, f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
		t.Run(fmt.Sprintf("bootstrap_cancellation/enable_%d", enable), func(t *testing.T) {
			c, x := qualSP224CancellationConsumer(t)
			x.c.enableEpoch = enable
			err := qualClaudeSP224Run(t, c, 100, false)
			if admitted {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errInvalidRegistrationRecord)
		})
		t.Run(fmt.Sprintf("registration_retention/enable_%d", enable), func(t *testing.T) {
			c, f := qualClaudeSP224Registration(t, "retain_intent", 50, qualClaudeSP224HookInputs{}, 10)
			f.admit.enableEpoch = enable
			err := qualClaudeSP224Run(t, c, 10, false)
			if admitted {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errInvalidRegistrationRecord)
		})
	}
}

// qualClaudeSP224Crash opens a new accounts database over the same persisted
// data at the last committed root, discarding the uncommitted block, as a
// node restarted before the block's commit does.
func qualClaudeSP224Crash(t *testing.T, store *qualNativeStore, committed []byte) *qualNativeStore {
	t.Helper()
	cfg, _ := qualContainmentArgs(t, store.backing)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
	root, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, committed, root)
	return &qualNativeStore{AccountsAdapter: db, backing: store.backing}
}

type qualClaudeSP224Meta struct {
	f    *qualGovernedActionFixture
	id   []byte
	hook *hooks.BlockChainHookImpl
}

// qualClaudeSP224ArmedAction returns an EXECUTABLE (authorised) arming GAS,
// committed, with a hook and records over the committed store.
func qualClaudeSP224ArmedAction(t *testing.T) (*qualClaudeSP224Meta, []byte) {
	t.Helper()
	_, f, id := qualSP224GASConsumer(t, "start") // proposed at 100, authorised at 105
	f.h.arm = true                               // lifetime 7 from the arm header
	m := &qualClaudeSP224Meta{f: f, id: id}
	committed, err := f.s.Commit()
	require.NoError(t, err)
	m.reopen(t, qualClaudeSP224Crash(t, f.s, committed))
	return m, committed
}

func (m *qualClaudeSP224Meta) reopen(t *testing.T, store *qualNativeStore) {
	t.Helper()
	owner, err := NewRollbackContainment(store)
	require.NoError(t, err)
	m.hook, _ = qualT42Hook(t, store, core.MetachainShardId, true)
	m.f.s, m.f.o, m.f.h.store = store, owner, store
	m.f.g, err = newGovernedActionRecords(store, owner, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, []byte("n"), 4, 2, 2, m.f.h, m.hook)
	require.NoError(t, err)
}

func (m *qualClaudeSP224Meta) start(t *testing.T, at uint64) (*HeaderTimeContext, func(), error) {
	t.Helper()
	context, end, err := qualSP224Begin(t, m.hook, qualT42Header(core.MetachainShardId, at))
	require.NoError(t, err)
	return context, end, m.f.g.start(context, m.id, []byte("synthetic-current-start"))
}

func (m *qualClaudeSP224Meta) record(t *testing.T) *governedActionRecord {
	t.Helper()
	r, _, _, err := m.f.g.load(m.id)
	require.NoError(t, err)
	return r
}

type qualClaudeSP224Source struct {
	f    *qualSourceGrantFixture
	hook *hooks.BlockChainHookImpl
}

// qualClaudeSP224SourceFor builds the source-shard grant fixture for the
// projection whose expiry the metachain arm block produced. The projection
// body and its expiry stay synthetic host data (no lawful G3/funding).
func qualClaudeSP224SourceFor(t *testing.T, expiry HeaderMilliseconds) *qualClaudeSP224Source {
	t.Helper()
	f := qualSourceGrantNew(t)
	f.p.expiry = expiry
	f.body = qualRecordFrame(f.p.token, f.p.source, f.p.action, f.p.digest, binary.BigEndian.AppendUint64(nil, uint64(expiry)), f.p.body)
	f.host.projection = f.body
	s := &qualClaudeSP224Source{f: f}
	s.reopen(t, f.store)
	return s
}

func (s *qualClaudeSP224Source) reopen(t *testing.T, store *qualNativeStore) {
	t.Helper()
	owner, err := NewRollbackContainment(store)
	require.NoError(t, err)
	s.hook, _ = qualT42Hook(t, store, 1, true)
	s.f.store, s.f.owner, s.f.host.store = store, owner, store
	s.f.records, err = newSourceGrantRecords(store, owner, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 1, s.f.host, s.hook)
	require.NoError(t, err)
}

func (s *qualClaudeSP224Source) at(t *testing.T, at uint64, operation func() error) error {
	t.Helper()
	context, end, err := qualSP224Begin(t, s.hook, qualT42Header(1, at))
	require.NoError(t, err)
	defer end()
	s.f.context = context
	root, journal := qualSP224State(t, s.f.store)
	err = operation()
	if err != nil {
		after, afterJournal := qualSP224State(t, s.f.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	return err
}

// refused evaluates a block at time at, runs the operation, which must be
// refused with want, and compares the store's full root and journal with
// those before the block: immediately after the refusal, after the block's
// end and after the read-only observations.
func (s *qualClaudeSP224Source) refused(t *testing.T, at uint64, operation func() error, want error, observe func()) {
	t.Helper()
	root, journal := qualSP224State(t, s.f.store)
	context, end, err := qualSP224Begin(t, s.hook, qualT42Header(1, at))
	require.NoError(t, err)
	s.f.context = context
	require.ErrorIs(t, operation(), want)
	qualClaudeSP224Unchanged(t, s.f.store, root, journal)
	end()
	qualClaudeSP224Unchanged(t, s.f.store, root, journal)
	observe()
	qualClaudeSP224Unchanged(t, s.f.store, root, journal)
}

func qualClaudeSP224Unchanged(t *testing.T, store qualSP224Store, root []byte, journal int) {
	t.Helper()
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after, "root")
	require.Equal(t, journal, afterJournal, "journal")
}

func TestQualClaudeSP224RestartInTheMiddleOfTheHandoff(t *testing.T) {
	// The metachain arm block executes start at 110 (E would be 117) and the
	// node restarts before that block is committed. The arm is lost with it:
	// the action is EXECUTABLE again with no expiry, and the projection
	// expiry comes only from the arm block that is committed after restart.
	t.Run("metachain_arm_block_lost_before_commit", func(t *testing.T) {
		m, committed := qualClaudeSP224ArmedAction(t)
		require.Equal(t, "EXECUTABLE", m.record(t).status)
		effects := m.f.h.effects
		old, _, err := m.start(t, 110)
		require.NoError(t, err)
		r := m.record(t)
		require.Equal(t, "IN_PROGRESS", r.status)
		require.EqualValues(t, 110, r.started)
		require.EqualValues(t, 117, r.expiry)
		require.Equal(t, effects+1, m.f.h.effects)

		oldStore := m.f.s
		m.reopen(t, qualClaudeSP224Crash(t, oldStore, committed))
		r = m.record(t)
		require.Equal(t, "EXECUTABLE", r.status, "the uncommitted arm is not retained")
		require.Zero(t, r.started)
		require.Zero(t, r.expiry)
		qualAssertContainmentBalance(t, m.f.s, 100)

		// The context of the lost block, still alive in the old process's
		// hook, is no context of the restarted hook.
		root, journal := qualSP224State(t, m.f.s)
		require.ErrorIs(t, m.f.g.start(old, m.id, []byte("synthetic-current-start")), ErrInactiveHeaderTime)
		after, afterJournal := qualSP224State(t, m.f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)

		// Restarted at the window end: refused by the window rule, unchanged.
		root, journal = qualSP224State(t, m.f.s)
		_, end, err := m.start(t, 120)
		require.ErrorIs(t, err, errGovernedActionTime)
		end()
		after, afterJournal = qualSP224State(t, m.f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.Equal(t, "EXECUTABLE", m.record(t).status)

		// Restarted inside the window at 112: the expiry is 112 + 7. This
		// replacement arm block is committed, and a further restart keeps
		// exactly its coordinates.
		_, end, err = m.start(t, 112)
		require.NoError(t, err)
		end()
		r = m.record(t)
		require.Equal(t, "IN_PROGRESS", r.status)
		require.EqualValues(t, 112, r.started)
		require.EqualValues(t, 119, r.expiry)
		replacement, err := m.f.s.Commit()
		require.NoError(t, err)
		m.reopen(t, qualClaudeSP224Crash(t, m.f.s, replacement))
		r = m.record(t)
		require.Equal(t, "IN_PROGRESS", r.status)
		require.EqualValues(t, 112, r.started)
		require.EqualValues(t, 119, r.expiry)
		qualAssertContainmentBalance(t, m.f.s, 97)
	})

	// The arm block is committed and the metachain restarts: the retained
	// expiry is the one of the committed arm header; a second start is
	// refused and leaves it unchanged.
	t.Run("metachain_restart_after_commit_keeps_the_arm", func(t *testing.T) {
		m, _ := qualClaudeSP224ArmedAction(t)
		_, end, err := m.start(t, 110)
		require.NoError(t, err)
		end()
		committed, err := m.f.s.Commit()
		require.NoError(t, err)
		m.reopen(t, qualClaudeSP224Crash(t, m.f.s, committed))
		r := m.record(t)
		require.Equal(t, "IN_PROGRESS", r.status)
		require.EqualValues(t, 117, r.expiry)
		root, journal := qualSP224State(t, m.f.s)
		_, end, err = m.start(t, 111)
		require.ErrorIs(t, err, errGovernedActionRecord, "IN_PROGRESS is not startable again")
		end()
		after, afterJournal := qualSP224State(t, m.f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.EqualValues(t, 117, m.record(t).expiry)
	})

	// Source shard, grant with E = 117 from the committed arm, installed and
	// committed. The consuming block runs and the node restarts before its
	// commit. After restart the grant is OPEN with no debit; the redriven
	// block decides by its own header time against the same E.
	sourceAfterLostConsume := func(t *testing.T) (*qualClaudeSP224Source, *HeaderTimeContext) {
		t.Helper()
		s := qualClaudeSP224SourceFor(t, 117)
		require.NoError(t, s.at(t, 111, func() error { return s.f.records.install(s.f.context, s.f.p, []byte("synthetic-canonical-proof")) }))
		committed, err := s.f.store.Commit()
		require.NoError(t, err)
		s.reopen(t, qualClaudeSP224Crash(t, s.f.store, committed))
		s.f.assertState(t, "OPEN", "", nil)

		context, end, err := qualSP224Begin(t, s.hook, qualT42Header(1, 116))
		require.NoError(t, err)
		s.f.context = context
		require.NoError(t, s.f.consume())
		end()
		s.f.assertState(t, "CONSUMED", "", s.f.host.effect)
		qualAssertContainmentBalance(t, s.f.store, 97)
		require.Equal(t, 1, s.f.host.effectCalls)

		s.reopen(t, qualClaudeSP224Crash(t, s.f.store, committed))
		s.f.assertState(t, "OPEN", "", nil)
		qualAssertContainmentBalance(t, s.f.store, 100)
		return s, context
	}
	for _, tc := range []struct {
		name  string
		at    uint64
		admit bool
	}{{"redriven_just_before_expiry", 116, true}, {"redriven_at_expiry", 117, false}, {"redriven_after_expiry", 118, false}} {
		t.Run("source_consume_lost_before_commit/"+tc.name, func(t *testing.T) {
			s, lost := sourceAfterLostConsume(t)
			// The lost block's context is refused by the restarted records.
			s.f.context = lost
			root, journal := qualSP224State(t, s.f.store)
			require.ErrorIs(t, s.f.consume(), ErrInactiveHeaderTime)
			after, afterJournal := qualSP224State(t, s.f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)

			if tc.admit {
				require.NoError(t, s.at(t, tc.at, s.f.consume))
				s.f.assertState(t, "CONSUMED", "", s.f.host.effect)
				qualAssertContainmentBalance(t, s.f.store, 97)
				require.Equal(t, 2, s.f.host.effectCalls, "one lost and one retained execution")
				// Committed; a later redrive after E is acknowledged without
				// a second debit.
				_, commitErr := s.f.store.Commit()
				require.NoError(t, commitErr)
				require.NoError(t, s.at(t, 118, s.f.consume))
				require.Equal(t, 2, s.f.host.effectCalls)
				qualAssertContainmentBalance(t, s.f.store, 97)
				return
			}
			s.refused(t, tc.at, s.f.consume, errSourceGrant, func() {
				s.f.assertState(t, "OPEN", "", nil)
				qualAssertContainmentBalance(t, s.f.store, 100)
			})
			// At and after E the restarted shard can close it as EXPIRED
			// (with the synthetic non-consumption proof only).
			require.NoError(t, s.at(t, tc.at, func() error { return s.f.close("EXPIRED") }))
			s.f.assertState(t, "CLOSED_UNUSED", "EXPIRED", nil)
			require.Equal(t, 1, s.f.host.effectCalls)
			qualAssertContainmentBalance(t, s.f.store, 100)
		})
	}

	// The control: the same handoff without a restart gives the same
	// decisions as the restarted runs above.
	for _, tc := range []struct {
		at    uint64
		admit bool
	}{{116, true}, {117, false}} {
		t.Run(fmt.Sprintf("control_without_restart/%d", tc.at), func(t *testing.T) {
			s := qualClaudeSP224SourceFor(t, 117)
			require.NoError(t, s.at(t, 111, func() error { return s.f.records.install(s.f.context, s.f.p, []byte("synthetic-canonical-proof")) }))
			if tc.admit {
				require.NoError(t, s.at(t, tc.at, s.f.consume))
				return
			}
			s.refused(t, tc.at, s.f.consume, errSourceGrant, func() {
				s.f.assertState(t, "OPEN", "", nil)
				qualAssertContainmentBalance(t, s.f.store, 100)
			})
		})
	}

	// The expiry carried to the source is the one of the committed arm
	// block: a projection with the lost block's expiry is another
	// projection, refused by the source owner's projection check.
	t.Run("source_refuses_the_lost_arm_expiry", func(t *testing.T) {
		// E = 119 is the expiry of the replacement arm at 112, which
		// metachain_arm_block_lost_before_commit commits; here it is the
		// synthetic projection's expiry of the source fixture.
		s := qualClaudeSP224SourceFor(t, 119)
		require.NoError(t, s.at(t, 111, func() error { return s.f.records.install(s.f.context, s.f.p, []byte("synthetic-canonical-proof")) }))
		lost := s.f.p
		lost.expiry = 117
		require.False(t, bytes.Equal(s.f.body, qualRecordFrame(lost.token, lost.source, lost.action, lost.digest,
			binary.BigEndian.AppendUint64(nil, 117), lost.body)))
		s.refused(t, 116, func() error { return s.f.records.consume(s.f.context, lost, []byte("synthetic-canonical-proof")) },
			errSourceGrant, func() {
				s.f.assertState(t, "OPEN", "", nil)
				qualAssertContainmentBalance(t, s.f.store, 100)
			})
		require.NoError(t, s.at(t, 118, s.f.consume), "the committed expiry 119 still admits 118")
	})
}
