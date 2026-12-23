package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// F09 23E: the native pre-OPEN value-history completeness owner, consumed by
// SP2-45 and SP2-46. Synthetic component inventories only (entry 296): these
// tests establish neither the authentic source 23S nor a native node OPEN.

// f09ValueUnchanged runs one read and requires the protected root and journal
// to be the same after it.
func f09ValueUnchanged(t *testing.T, o *sp238SOps, run func()) {
	t.Helper()
	root, journal := qualSP224State(t, o.accounts)
	root = bytes.Clone(root)
	run()
	after, afterJournal := qualSP224State(t, o.accounts)
	require.Equal(t, root, after, "protected root")
	require.Equal(t, journal, afterJournal, "protected journal")
}

// f09ValueRefused requires the exact existing refusal, no inventory, and an
// unchanged root and journal.
func f09ValueRefused(t *testing.T, o *sp238SOps, label string, read func() (*SetupOriginEffectInventory, error)) {
	t.Helper()
	f09ValueUnchanged(t, o, func() {
		inventory, err := read()
		require.ErrorIs(t, err, errSetupControlCompletion, label)
		require.True(t, err == errSetupControlCompletion, "exact native inventory refusal: %s", label)
		require.Nil(t, inventory, label)
	})
}

// f09ValuePhaseRecord rewrites one canonical setup phase record of the token
// in its exact codec, with the given progress change.
func f09ValuePhaseRecord(t *testing.T, o *sp238SOps, phase string, change func(*convergenceProgress)) {
	t.Helper()
	w := o.m
	tr, err := w.origin.transitionToCome(o.i.token, 1, w.ceb.hash, phase)
	require.NoError(t, err)
	r := &convergenceRecords{codec: w.origin.codec, boundary: w.origin.boundary, maxShards: len(tr.shards), host: w.origin.args.Host}
	key, binding, err := r.encode(tr)
	require.NoError(t, err)
	progress, err := r.load(key, binding, len(tr.shards))
	require.NoError(t, err)
	change(progress)
	raw, err := r.value(binding, progress)
	require.NoError(t, err)
	sp238Put(t, o.accounts, key, raw)
}

func f09ValueCases(t *testing.T, o *sp238SOps, value *nativePreOpenValueHistory) *SetupOriginEffectInventory {
	t.Helper()
	w := o.m
	token, hash := o.i.token, w.ceb.hash
	read := func() (*SetupOriginEffectInventory, error) { return value.ReadPreOpenEffectInventory(token, 1, hash) }

	// Complete (explicitly empty) history: bound, detached and repeatable.
	var complete *SetupOriginEffectInventory
	f09ValueUnchanged(t, o, func() {
		var err error
		complete, err = read()
		require.NoError(t, err)
	})
	require.NotNil(t, complete.Effects, "explicit empty history is distinct from unknown history")
	require.Empty(t, complete.Effects)
	require.Equal(t, token, complete.Token)
	require.Equal(t, hash, complete.CEBHash)
	require.Equal(t, uint64(1), complete.Epoch)
	require.Len(t, complete.CompleteProof, len(hash))
	require.True(t, validSetupOriginInventory(complete, token, 1, hash, 3))
	again, err := read()
	require.NoError(t, err)
	require.Equal(t, complete, again)
	again.Token[0] ^= 1
	again.CEBHash[0] ^= 1
	third, err := read()
	require.NoError(t, err)
	require.Equal(t, complete, third, "returned values are detached from the owner")

	// Absent owner, unknown token, other epoch or stale CEB.
	f09ValueRefused(t, o, "nil owner", func() (*SetupOriginEffectInventory, error) {
		return (*nativePreOpenValueHistory)(nil).ReadPreOpenEffectInventory(token, 1, hash)
	})
	f09ValueRefused(t, o, "no setup origin", func() (*SetupOriginEffectInventory, error) {
		return (&nativePreOpenValueHistory{effects: value.effects}).ReadPreOpenEffectInventory(token, 1, hash)
	})
	f09ValueRefused(t, o, "no accumulator owner", func() (*SetupOriginEffectInventory, error) {
		return (&nativePreOpenValueHistory{origin: value.origin}).ReadPreOpenEffectInventory(token, 1, hash)
	})
	for _, epoch := range []uint64{0, 2} {
		f09ValueRefused(t, o, "other epoch", func() (*SetupOriginEffectInventory, error) {
			return value.ReadPreOpenEffectInventory(token, epoch, hash)
		})
	}
	f09ValueRefused(t, o, "unknown token history", func() (*SetupOriginEffectInventory, error) {
		return value.ReadPreOpenEffectInventory([]byte("OTHER-abcdef"), 1, hash)
	})
	f09ValueRefused(t, o, "invalid token", func() (*SetupOriginEffectInventory, error) {
		return value.ReadPreOpenEffectInventory([]byte("x"), 1, hash)
	})
	stale := bytes.Clone(hash)
	stale[0] ^= 1
	for label, other := range map[string][]byte{"stale CEB": stale, "short CEB": hash[:31], "no CEB": nil} {
		f09ValueRefused(t, o, label, func() (*SetupOriginEffectInventory, error) {
			return value.ReadPreOpenEffectInventory(token, 1, other)
		})
	}

	// Each missing, unknown or incomplete canonical record, in turn.
	tamper := func(label string, change func()) {
		t.Helper()
		snapshot := o.accounts.JournalLen()
		change()
		f09ValueRefused(t, o, label, read)
		require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
		restored, e := read()
		require.NoError(t, e, label)
		require.Equal(t, complete, restored, label)
	}
	accumulator, err := value.effects.key(token)
	require.NoError(t, err)
	tamper("unknown metachain accumulator", func() { sp238Put(t, o.accounts, accumulator, nil) })
	tamper("one open metachain effect", func() {
		account, key, _, e := value.effects.load(token)
		require.NoError(t, e)
		require.NoError(t, value.effects.save(account, key, token, &openEffectSet{count: 1, value: bytes.Repeat([]byte{1}, 32)}))
	})
	lifecycle := sp238SLifecycleKey(string(token))
	tamper("no lifecycle record", func() { sp238Put(t, o.accounts, lifecycle, nil) })
	tamper("malformed lifecycle record", func() { sp238Put(t, o.accounts, lifecycle, []byte{1, 2, 3}) })
	tamper("lifecycle still SETUP", func() { sp238Put(t, o.accounts, lifecycle, sp238SLifecycle(string(token), 1, "SETUP")) })
	tamper("lifecycle of another epoch", func() { sp238Put(t, o.accounts, lifecycle, sp238SLifecycle(string(token), 2, "SETUP_SEALED")) })
	identity, err := w.origin.codec.frame(token)
	require.NoError(t, err)
	pointer := append([]byte(currentLocalPointerPrefix), identity...)
	tamper("no current CEB pointer", func() { sp238Put(t, o.accounts, pointer, nil) })
	tamper("current CEB pointer moved", func() {
		moved, e := w.origin.codec.frame(binary.BigEndian.AppendUint64(nil, 1), stale)
		require.NoError(t, e)
		sp238Put(t, o.accounts, pointer, moved)
	})
	bodyIdentity, err := w.origin.codec.frame(token, binary.BigEndian.AppendUint64(nil, 1))
	require.NoError(t, err)
	bodyKey := append([]byte(currentLocalBodyPrefix), bodyIdentity...)
	tamper("no retained CEB body", func() { sp238Put(t, o.accounts, bodyKey, nil) })
	tamper("retained CEB body changed", func() {
		body := qualRegistryValue(t, w.meta.store, string(bodyKey))
		require.NotEmpty(t, body)
		sp238Put(t, o.accounts, bodyKey, append(bytes.Clone(body), 0))
	})
	for _, phase := range []string{setupReadinessPhase, setupQuiescencePhase} {
		tr, e := w.origin.transitionToCome(token, 1, hash, phase)
		require.NoError(t, e)
		key, _, e := w.records.encode(tr)
		require.NoError(t, e)
		tamper("no canonical "+phase+" record", func() { sp238Put(t, o.accounts, key, nil) })
		for shard := 0; shard < 3; shard++ {
			tamper("one shard's "+phase+" credit missing", func() {
				f09ValuePhaseRecord(t, o, phase, func(p *convergenceProgress) {
					p.status = "PENDING"
					p.bitmap[shard/8] &^= 1 << uint(shard%8)
					p.acks[shard] = nil
				})
			})
		}
	}
	tamper("readiness credited but not consumed by the seal", func() {
		f09ValuePhaseRecord(t, o, setupReadinessPhase, func(p *convergenceProgress) { p.status = "PENDING" })
	})
	f1ReadFaults(t, w.meta.store, func() error {
		inventory, e := read()
		if e != nil && vm.ClassOfDRWAError(e) == vm.DRWANodeLocal {
			// The injected native account read failure and a missing trie
			// node both keep their cause and node-local class.
			require.True(t, errors.Is(e, errF1SelectedNativeReadFault) ||
				core.IsGetNodeFromDBError(vm.DRWAOriginalError(e)))
			require.Nil(t, inventory)
		} else if e != nil {
			require.ErrorIs(t, e, errSetupControlCompletion)
			require.True(t, e == errSetupControlCompletion, "exact native inventory refusal")
			require.Nil(t, inventory)
		} else {
			require.Equal(t, complete, inventory, "fault-free read control")
		}
		return e
	})
	return complete
}

// The native value owner proves the complete history and the exact OPEN
// consumes it: with the other two origins present, each incomplete value
// history refuses OPEN with no write, and the complete one admits it.
func TestQualClaudeF0923EValueHistoryAtOpen(t *testing.T) {
	f1SetupThroughOpenWithInventoryCheck(t, false, nil, nil, nil,
		func(o *sp238SOps, _ SetupPreOpenEffectInventoryReader, _ func(string)) {
			w := o.m
			token, hash := o.i.token, w.ceb.hash
			value := &nativePreOpenValueHistory{origin: w.origin, effects: o.effects}
			complete := f09ValueCases(t, o, value)
			profile := f1PendingProfile(t)
			issuer := o.i.ctx.issuer
			open := [][]byte{token, o.frame(o.signed("OPEN"))}
			fixture := func() *f1Q8bEffectReader { return &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)} }
			require.NoError(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: fixture(), Value: value, Emergency: fixture()}))
			require.Same(t, value, o.ops.preOpenOwners.Value)
			// An incomplete value history refuses the actual OPEN.
			for _, tc := range []struct {
				label          string
				controlRefuses bool
				change         func()
			}{
				{"missing value accumulator", false, func() {
					key, e := o.effects.key(token)
					require.NoError(t, e)
					sp238Put(t, o.accounts, key, nil)
				}},
				{"incomplete shared quiescence", true, func() {
					f09ValuePhaseRecord(t, o, setupQuiescencePhase, func(p *convergenceProgress) {
						p.status = "PENDING"
						p.bitmap[0] &^= 1 << 2
						p.acks[2] = nil
					})
				}},
			} {
				snapshot := o.accounts.JournalLen()
				tc.change()
				f09ValueRefused(t, o, tc.label, func() (*SetupOriginEffectInventory, error) {
					return value.ReadPreOpenEffectInventory(token, 1, hash)
				})
				// Quiescence is also checked by the control inventory, before
				// the value reader. A missing value accumulator is not.
				f09ValueUnchanged(t, o, func() {
					inventory, e := o.ops.control.PreOpenControlInventory(token, 1, hash)
					if tc.controlRefuses {
						require.True(t, e == errSetupControlCompletion, tc.label)
						require.Nil(t, inventory, tc.label)
					} else {
						require.NoError(t, e, tc.label)
						require.Len(t, inventory, 7, tc.label)
					}
				})
				w.refused(tc.label, func() error {
					output, e := o.run(o.ops.Open, issuer, open, profile.PhaseAcknowledgementGas)
					require.Nil(t, output, tc.label)
					require.ErrorIs(t, e, ErrSetupTransition, tc.label)
					require.ErrorIs(t, e, errSetupControlCompletion, tc.label)
					joined, ok := e.(interface{ Unwrap() []error })
					require.True(t, ok, tc.label)
					require.Equal(t, []error{ErrSetupTransition, errSetupControlCompletion}, joined.Unwrap(), tc.label)
					return e
				})
				require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
			}
			output, err := o.run(o.ops.Open, issuer, open, profile.PhaseAcknowledgementGas)
			require.NoError(t, err)
			require.Equal(t, sp238SLifecycle(string(token), 1, "OPEN"), o.lifecycle())
			require.NotNil(t, output)
			o.commit()
			// The same complete history remains readable after OPEN.
			after, err := value.ReadPreOpenEffectInventory(token, 1, hash)
			require.NoError(t, err)
			require.Equal(t, complete, after)
		})
}

// Assert each refused binding against its own immediate owner/state snapshot,
// including the identities and contents of already-installed bindings.
func f09ValueBindingRefused(t *testing.T, o *sp238SOps, s *SetupOperations, want error, label string, run func() error) {
	t.Helper()
	var before SetupOperations
	var value nativePreOpenValueHistory
	var owners SetupPreOpenEffectOwners
	var originBinding *SetupOperations
	if s != nil {
		before = *s
		if before.nativeValueHistory != nil {
			value = *before.nativeValueHistory
		}
		if before.preOpenOwners != nil {
			owners = *before.preOpenOwners
		}
		originBinding = before.args.Origin.openInventory
	}
	f09ValueUnchanged(t, o, func() {
		err := run()
		require.ErrorIs(t, err, want, label)
		require.True(t, err == want, "exact binding refusal: %s", label)
	})
	if s == nil {
		return
	}
	require.True(t, before.nativeValueHistory == s.nativeValueHistory, label)
	require.True(t, before.preOpenOwners == s.preOpenOwners, label)
	if s.nativeValueHistory != nil {
		require.True(t, value.origin == s.nativeValueHistory.origin, label)
		require.True(t, value.effects == s.nativeValueHistory.effects, label)
	}
	if s.preOpenOwners != nil {
		require.True(t, owners.Administrative == s.preOpenOwners.Administrative, label)
		require.True(t, owners.Value == s.preOpenOwners.Value, label)
		require.True(t, owners.Emergency == s.preOpenOwners.Emergency, label)
	}
	require.Equal(t, before.nativeOpenOwnersRequired, s.nativeOpenOwnersRequired, label)
	require.Equal(t, before.preOpenInventoryRequired, s.preOpenInventoryRequired, label)
	require.True(t, before.nativeEmergencyHistory == s.nativeEmergencyHistory, label)
	require.True(t, before.args.NativeAdminHistory == s.args.NativeAdminHistory, label)
	require.True(t, before.args.Origin == s.args.Origin, label)
	require.True(t, originBinding == s.args.Origin.openInventory, label)
}

// The installation point binds the native value owner to the classified
// setup owner, over its native administrative origin's accumulator. Without
// the original emergency class it is held and OPEN stays uninstalled; with
// it the complete inventory is installed atomically, once.
func TestQualClaudeF0923EValueHistoryBinding(t *testing.T) {
	f1SetupThroughOpenWithInventoryCheck(t, true, nil, nil, nil,
		func(o *sp238SOps, emergency SetupPreOpenEffectInventoryReader, _ func(string)) {
			w := o.m
			history, ok := emergency.(*emergencyReplication)
			require.True(t, ok)
			admin, err := NewAdminEffects(ArgsAdminEffects{
				Accounts: o.accounts, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher,
				Domain: o.ops.args.Registration.args.Domain, Funding: w.funding, Block: w.meta.block,
				Evidence: w.host, Limits: w.meta.limits, RecordBytes: w.origin.codec.maxBytes, Shards: 3,
			})
			require.NoError(t, err)
			require.NoError(t, admin.SetOpenEffects(o.effects))
			args := o.ops.args
			origin, err := NewSetupOrigin(args.Origin.args)
			require.NoError(t, err)
			args.Origin, args.NativeAdminHistory = origin, admin
			owner := func(native bool, emergency *emergencyReplication) *SetupOperations {
				s, e := NewSetupOperations(args)
				require.NoError(t, e)
				s.RequirePreOpenInventory()
				s.nativeOpenOwnersRequired, s.nativeEmergencyHistory = native, emergency
				return s
			}
			detached, err := NewOpenEffects(ArgsOpenEffects{Accounts: o.accounts, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher, RecordBytes: 4096})
			require.NoError(t, err)
			var held, bound *SetupOperations
			f09ValueUnchanged(t, o, func() {
				f09ValueBindingRefused(t, o, nil, ErrSetupTransition, "nil setup owner", func() error {
					return (*SetupOperations)(nil).BindNativeSetupValueHistory(o.effects)
				})
				f09ValueBindingRefused(t, o, nil, errSetupControlCompletion, "nil inventory owner", func() error {
					return (*SetupOperations)(nil).BindNativePreOpenValueInventory(nil)
				})
				s := owner(false, nil)
				f09ValueBindingRefused(t, o, s, ErrSetupTransition, "not the classified native owner set", func() error {
					return s.BindNativeSetupValueHistory(o.effects)
				})
				require.Nil(t, s.nativeValueHistory)
				noAdmin := args
				noAdmin.NativeAdminHistory = nil
				s, err = NewSetupOperations(noAdmin)
				require.NoError(t, err)
				s.RequirePreOpenInventory()
				s.nativeOpenOwnersRequired, s.nativeEmergencyHistory = true, history
				f09ValueBindingRefused(t, o, s, ErrSetupTransition, "no native administrative origin", func() error {
					return s.BindNativeSetupValueHistory(o.effects)
				})
				require.Nil(t, s.preOpenOwners)
				s = owner(true, history)
				f09ValueBindingRefused(t, o, s, ErrSetupTransition, "nil accumulator", func() error {
					return s.BindNativeSetupValueHistory(nil)
				})
				f09ValueBindingRefused(t, o, s, ErrSetupTransition, "detached accumulator", func() error {
					return s.BindNativeSetupValueHistory(detached)
				})
				require.Nil(t, s.nativeValueHistory)
				require.Nil(t, s.preOpenOwners)

				held = owner(true, nil)
				require.NoError(t, held.BindNativeSetupValueHistory(o.effects))
				require.NotNil(t, held.nativeValueHistory)
				require.Same(t, origin, held.nativeValueHistory.origin)
				require.Same(t, o.effects, held.nativeValueHistory.effects)
				require.Nil(t, held.preOpenOwners, "without the original emergency class OPEN stays uninstalled")
				f09ValueBindingRefused(t, o, held, ErrSetupTransition, "held duplicate", func() error {
					return held.BindNativeSetupValueHistory(o.effects)
				})
				f09ValueBindingRefused(t, o, held, errSetupControlCompletion, "held owner missing emergency inventory", func() error {
					return held.BindNativePreOpenValueInventory(nil)
				})

				bound = owner(true, history)
				require.NoError(t, bound.BindNativeSetupValueHistory(o.effects))
				require.NotNil(t, bound.preOpenOwners)
				require.Same(t, admin, bound.preOpenOwners.Administrative)
				require.Same(t, history, bound.preOpenOwners.Emergency)
				require.Same(t, bound.nativeValueHistory, bound.preOpenOwners.Value)
				require.Same(t, o.effects, bound.nativeValueHistory.effects)
				f09ValueBindingRefused(t, o, bound, ErrSetupTransition, "bound duplicate", func() error {
					return bound.BindNativeSetupValueHistory(o.effects)
				})

				// A refused complete-inventory binding holds no value owner.
				taken := owner(true, history)
				fixture := &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(o.i.token, w.ceb.hash)}
				require.NoError(t, taken.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: admin, Value: fixture, Emergency: history}))
				f09ValueBindingRefused(t, o, taken, errSetupControlCompletion, "inventory already occupied", func() error {
					return taken.BindNativeSetupValueHistory(o.effects)
				})
				require.Nil(t, taken.nativeValueHistory)
				require.Same(t, fixture, taken.preOpenOwners.Value)
			})
			// The installed native value owner reads the complete history from
			// the same canonical records as a directly constructed one.
			f09ValueCases(t, o, bound.nativeValueHistory)
			direct, err := (&nativePreOpenValueHistory{origin: w.origin, effects: o.effects}).ReadPreOpenEffectInventory(o.i.token, 1, w.ceb.hash)
			require.NoError(t, err)
			installed, err := bound.nativeValueHistory.ReadPreOpenEffectInventory(o.i.token, 1, w.ceb.hash)
			require.NoError(t, err)
			require.Equal(t, direct, installed)
		})
}
