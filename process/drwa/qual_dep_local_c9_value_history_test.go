package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// SP2-45.3/46.1: reconcile the installed local value-history reader with
// the C9 inventory contract, without installing the other origin owners or
// executing OPEN. The existing sealed component fixture is not authentic
// programme history or evidence of paid regulated value effects.
func TestQualDepSP24546LocalC9ValueHistory(t *testing.T) {
	f1SetupThroughOpenWithInventoryCheck(t, false, []byte("preserve-and-close"), nil, nil,
		func(o *sp238SOps, _ SetupPreOpenEffectInventoryReader, _ func(string)) {
			w := o.m
			token, hash := o.i.token, w.ceb.hash
			const epoch = uint64(1)
			admin, err := NewAdminEffects(ArgsAdminEffects{
				Accounts: o.accounts, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher,
				Domain: o.ops.args.Registration.args.Domain, Funding: w.funding, Block: w.meta.block,
				Evidence: w.host, Limits: w.meta.limits, RecordBytes: w.origin.codec.maxBytes, Shards: 3,
			})
			require.NoError(t, err)
			require.NoError(t, admin.SetOpenEffects(o.effects))
			args := o.ops.args
			args.NativeAdminHistory = admin
			held, err := NewSetupOperations(args)
			require.NoError(t, err)
			held.RequirePreOpenInventory()
			held.nativeOpenOwnersRequired = true
			dep2C9StateUnchanged(t, o.accounts, func() {
				require.NoError(t, held.SetControlCompletion(o.ops.control))
				require.NoError(t, held.BindNativeSetupValueHistory(o.effects))
			})
			require.Same(t, o.ops.control, held.control)
			require.NotNil(t, held.nativeValueHistory)
			require.Same(t, o.effects, held.nativeValueHistory.effects)
			require.Nil(t, held.preOpenOwners, "value alone cannot install the joined inventory")
			var reader SetupPreOpenEffectInventoryReader = held.nativeValueHistory

			var control []SetupControlEffectEvidence
			var expected *SetupOriginEffectInventory
			dep2C9StateUnchanged(t, o.accounts, func() {
				count, root, e := o.effects.Read(token)
				require.NoError(t, e)
				require.Zero(t, count)
				require.Equal(t, common.EmptyTrieHash, root)
				control, e = o.ops.control.PreOpenControlInventory(token, epoch, hash)
				require.NoError(t, e)
				require.Len(t, control, 7)
				// Obtain the exact readiness and quiescence commitments
				// from the independent existing C9 control inventory.
				proofs := make([][]byte, 0, 2)
				for _, phase := range []string{setupReadinessPhase, setupQuiescencePhase} {
					tr, e := w.origin.transitionToCome(token, epoch, hash, phase)
					require.NoError(t, e)
					identity, e := controlPhaseEffect(w.origin.codec, tr, 3, setupPhaseEffectTag)
					require.NoError(t, e)
					matches := 0
					for _, item := range control {
						if !bytes.Equal(identity, item.Effect) {
							continue
						}
						require.Equal(t, "SetupOrigin", item.Origin)
						require.Equal(t, SetupPhaseCarrierClass, item.Class)
						require.Equal(t, []uint32{0, 1, 2}, item.Targets)
						require.Len(t, item.ApplicationCommitment, len(hash))
						proofs = append(proofs, bytes.Clone(item.ApplicationCommitment))
						matches++
					}
					require.Equal(t, 1, matches, phase)
				}
				require.Len(t, proofs, 2)
				binding, e := w.origin.codec.frame([]byte(nativeValueHistoryTag), token,
					binary.BigEndian.AppendUint64(nil, epoch), hash,
					binary.BigEndian.AppendUint32(nil, 3), binary.BigEndian.AppendUint64(nil, count), proofs[0], proofs[1])
				require.NoError(t, e)
				expected = &SetupOriginEffectInventory{
					Token: bytes.Clone(token), Epoch: epoch, CEBHash: bytes.Clone(hash),
					CompleteProof: w.origin.codec.hasher.Compute(string(binding)), Effects: []SetupOriginTerminalEffect{},
				}
				actual, e := reader.ReadPreOpenEffectInventory(token, epoch, hash)
				require.NoError(t, e)
				require.Equal(t, expected, actual)
				require.True(t, validSetupOriginInventory(actual, token, epoch, hash, 3))
				dep2C9StateUnchanged(t, o.accounts, func() {
					e := held.verifyPreOpenInventory(token, epoch, hash)
					require.ErrorIs(t, e, errSetupControlCompletion)
					require.Equal(t, errSetupControlCompletion, e)
				})
			})

			// An unavailable local history is not an explicit empty list,
			// even when all seven fixed control effects are credited.
			snapshot := o.accounts.JournalLen()
			key, err := o.effects.key(token)
			require.NoError(t, err)
			sp238Put(t, o.accounts, key, nil)
			dep2C9StateUnchanged(t, o.accounts, func() {
				dep2C9StateUnchanged(t, o.accounts, func() {
					count, root, e := o.effects.Read(token)
					require.ErrorIs(t, e, ErrOpenEffects)
					require.Equal(t, ErrOpenEffects, e)
					require.Zero(t, count) // error result, not an observation
					require.Nil(t, root)
				})
				dep2C9StateUnchanged(t, o.accounts, func() {
					actual, e := reader.ReadPreOpenEffectInventory(token, epoch, hash)
					require.ErrorIs(t, e, errSetupControlCompletion)
					require.Equal(t, errSetupControlCompletion, e)
					require.Nil(t, actual)
					require.False(t, validSetupOriginInventory(actual, token, epoch, hash, 3))
				})
				fixed, e := o.ops.control.PreOpenControlInventory(token, epoch, hash)
				require.NoError(t, e)
				require.Equal(t, control, fixed)
				dep2C9StateUnchanged(t, o.accounts, func() {
					e := held.verifyPreOpenInventory(token, epoch, hash)
					require.ErrorIs(t, e, errSetupControlCompletion)
					require.Equal(t, errSetupControlCompletion, e)
				})
				require.Nil(t, held.preOpenOwners)
			})
			require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
			dep2C9StateUnchanged(t, o.accounts, func() {
				restored, e := reader.ReadPreOpenEffectInventory(token, epoch, hash)
				require.NoError(t, e)
				require.Equal(t, expected, restored)
				require.True(t, validSetupOriginInventory(restored, token, epoch, hash, 3))
				require.Nil(t, held.preOpenOwners)
				dep2C9StateUnchanged(t, o.accounts, func() {
					e := held.verifyPreOpenInventory(token, epoch, hash)
					require.ErrorIs(t, e, errSetupControlCompletion)
					require.Equal(t, errSetupControlCompletion, e)
				})
			})
		})
}
