package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source
// requirement (entry 296). The pending X38 admin target and X50 supply
// source are test-only inputs. This test never launches a network or submits
// a transaction. It exercises P5-05 and C3-04 with the labelled upstream inputs.
func TestC2JCurrentAdminSealOpen(t *testing.T) {
	observed := false
	registry := func(o *sp238SOps) {
		account, err := o.m.origin.codec.state.systemAccount()
		require.NoError(t, err)
		count, err := registrationCount(account)
		require.NoError(t, err)
		require.EqualValues(t, 1, count)
		member, _, err := account.RetrieveValue(registryEntryKey(count - 1))
		require.NoError(t, err)
		require.Equal(t, o.i.token, member)
		gas, err := carrierLegGas(sp238ERegistryDeltaMaximum)
		require.NoError(t, err)
		output := &vmcommon.VMOutput{}
		require.NoError(t, emitRegistryDelta(output, member, count-1, 3, gas, sp238ERegistryDeltaMaximum.Destination))
		o.m.registryDeltas = sp232Transfers(output)
		require.Len(t, o.m.registryDeltas, 3)
		o.m.nativeRoleHistory = true
	}
	f1SetupThroughOpenWithInventoryCheckTrieMode(t, true, nil, registry, nil,
		func(o *sp238SOps, emergency SetupPreOpenEffectInventoryReader, refuseOpen func(string)) {
			token, hash := o.i.token, o.m.ceb.hash
			require.NotNil(t, o.m.nativeAdmin)
			admin := o.m.nativeAdmin.owner // installed administrative history owner
			inventory, err := admin.ReadPreOpenEffectInventory(token, 1, hash)
			require.NoError(t, err)
			require.Len(t, inventory.Effects, 1)
			require.Equal(t, []uint32{o.m.ceb.body.supplyOriginShard}, inventory.Effects[0].Targets)
			value := &nativePreOpenValueHistory{origin: o.m.origin, effects: o.effects} // X36 empty first-OPEN reader
			_, err = value.ReadPreOpenEffectInventory(token, 1, hash)
			require.NoError(t, err)
			require.ErrorIs(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{
				Administrative: admin, Emergency: emergency,
			}), errSetupControlCompletion, "missing value origin refuses")
			require.ErrorIs(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{
				Administrative: admin, Value: value,
			}), errSetupControlCompletion, "missing emergency origin refuses")
			require.ErrorIs(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{
				Value: value, Emergency: emergency,
			}), errSetupControlCompletion, "missing admin origin refuses")
			require.NoError(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{
				Administrative: admin, Value: value, Emergency: emergency,
			}))
			refuseOpen("emergency successor is not yet a complete inactive history")
		},
		false,
		func(o *sp238SOps, d1Hash []byte) {
			// P5-05: D1 is a TEST-ONLY hash parameter while X38's native
			// registered-association/consent producer is unfinished. The
			// native manager and shard effect apply the selected role before
			// the native B ACKs; C7 activation remains a test-only input.
			w, token, hash := o.m, o.i.token, o.m.ceb.hash
			admin, ok := o.ops.admin.(*SetupAdminState)
			require.True(t, ok)
			require.Len(t, d1Hash, w.origin.codec.hasher.Size())
			require.Equal(t, d1Hash, w.ceb.body.expectedTokenAdminStateHash)
			native, err := readNativeTokenAdminData(admin.args.Reader, token)
			require.NoError(t, err)
			observedHash := sp238AdminHash(token, 1, native.record.Owner, string(native.record.TokenType),
				tokenAdminFlags(native.record), w.ceb.body.tokenAdminRoleBindings, 3)
			require.Equal(t, d1Hash, observedHash, "current native roles must match the D1 parameter")
			metaHash, err := admin.verifyMetaSetupAdminState(token, 1, hash)
			require.NoError(t, err)
			require.Equal(t, d1Hash, metaHash)
			phase, err := w.origin.transitionToCome(token, 1, hash, SetupPreSealAdminPhase)
			require.NoError(t, err)
			require.Equal(t, 3, w.credited(phase), "real presenter callbacks must credit every shard")
			_, progress, err := w.records.observe(phase)
			require.NoError(t, err)
			// The last ACK is credited before Seal consumes the phase;
			// its native record is full while still PENDING at this point.
			require.Equal(t, "PENDING", progress.status)
			require.True(t, progress.full(), "all configured shard ACKs are credited before seal")
			require.Len(t, progress.acks, 3)
			for _, ack := range progress.acks {
				require.Len(t, ack, w.origin.codec.hasher.Size())
			}
			require.NoError(t, admin.VerifySetupAdminState(token, 1, hash))
			wrong := bytes.Clone(d1Hash)
			wrong[0] ^= 1
			w.refused("wrong D1 hash cannot borrow native ACK credit", func() error {
				return w.origin.verifyAllShardAdminState(token, 1, hash, wrong, 3)
			})
			key, binding, err := w.records.encode(phase)
			require.NoError(t, err)
			for missing := range progress.acks {
				partial := &convergenceProgress{status: "PENDING", bitmap: bytes.Clone(progress.bitmap),
					acks: make([][]byte, len(progress.acks))}
				for id, ack := range progress.acks {
					partial.acks[id] = bytes.Clone(ack)
				}
				partial.bitmap[missing/8] &^= 1 << uint(missing%8)
				partial.acks[missing] = nil
				raw, e := w.records.value(binding, partial)
				require.NoError(t, e)
				snapshot := o.accounts.JournalLen()
				sp238Put(t, o.accounts, key, raw)
				root, journal := qualSP224State(t, o.accounts)
				require.Error(t, admin.VerifySetupAdminState(token, 1, hash), "missing actual shard ACK must refuse")
				after, afterJournal := qualSP224State(t, o.accounts)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
				require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
			}
			require.NoError(t, admin.VerifySetupAdminState(token, 1, hash))
		},
		func(o *sp238SOps, history *emergencyReplication, refuseOpen func(string)) {
			token, hash := o.i.token, o.m.ceb.hash
			require.IsType(t, &SetupAdminState{}, o.ops.admin)
			require.NoError(t, o.ops.admin.VerifySetupAdminState(token, 1, hash))
			require.NoError(t, o.m.origin.VerifyOpenSupplyState(token, 1, hash)) // TEST-ONLY U09/X50 input until its current source lands
			control, err := o.ops.control.PreOpenControlInventory(token, 1, hash)
			require.NoError(t, err)
			require.Len(t, control, 7, "readiness, pre-seal, seal and quiescence must have all-shard native credit")
			for _, item := range control {
				require.Equal(t, []uint32{0, 1, 2}, item.Targets)
			}
			value, ok := o.ops.preOpenOwners.Value.(*nativePreOpenValueHistory)
			require.True(t, ok)
			_, err = value.ReadPreOpenEffectInventory(token, 1, hash)
			require.NoError(t, err)
			_, err = history.ReadPreOpenEffectInventory(token, 1, hash)
			require.NoError(t, err)

			// Each refused OPEN must preserve the same native root, journal and
			// SETUP_SEALED lifecycle. Restore only the test's injected fault.
			adminPhase, err := o.m.origin.transitionToCome(token, 1, hash, SetupPreSealAdminPhase)
			require.NoError(t, err)
			adminKey, _, err := o.m.records.encode(adminPhase)
			require.NoError(t, err)
			snapshot := o.accounts.JournalLen()
			sp238Put(t, o.accounts, adminKey, nil)
			refuseOpen("missing current all-shard admin ACK")
			require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
			quiescence, err := o.m.origin.transitionToCome(token, 1, hash, setupQuiescencePhase)
			require.NoError(t, err)
			quiescenceKey, _, err := o.m.records.encode(quiescence)
			require.NoError(t, err)
			snapshot = o.accounts.JournalLen()
			sp238Put(t, o.accounts, quiescenceKey, nil)
			refuseOpen("missing all-shard quiescence ACK")
			require.NoError(t, o.accounts.RevertToSnapshot(snapshot))

			valueKey, err := o.effects.key(token)
			require.NoError(t, err)
			snapshot = o.accounts.JournalLen()
			sp238Put(t, o.accounts, valueKey, nil)
			refuseOpen("missing native empty value inventory")
			require.NoError(t, o.accounts.RevertToSnapshot(snapshot))

			subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
			emergencyKey, _, err := history.history(subject, 1)
			require.NoError(t, err)
			snapshot = o.accounts.JournalLen()
			sp238Put(t, o.accounts, emergencyKey, nil)
			refuseOpen("missing native emergency history")
			require.NoError(t, o.accounts.RevertToSnapshot(snapshot))

			supply := o.ops.supply
			o.ops.supply = nil
			refuseOpen("missing supply state source")
			o.ops.supply = supply
		},
		func(o *sp238SOps, shards []*sp238SSetupShard) {
			observed = true
			require.NoError(t, o.m.origin.VerifyOpenControlCompletion(o.i.token, 1, o.m.ceb.hash))
			require.Len(t, shards, 3)
			for _, shard := range shards {
				require.Equal(t, sp238SLifecycle(string(o.i.token), 1, "OPEN"),
					shard.node.value(sp238SLifecycleKey(string(o.i.token))))
			}
			require.IsType(t, &nativePreOpenValueHistory{}, o.ops.preOpenOwners.Value)
		})
	require.True(t, observed, "the native all-shard OPEN readback must be reached")
}
