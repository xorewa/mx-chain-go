package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// Read actual registration and authority-installation output, using the
// existing synthetic processor fixture and its existing bounded budget.
// This SP2-38 component readback checks both consumed closure plans on the
// original registration/installation fixture and reconstructed committed trie.
// No canonical network finality, activation, or current CEB is asserted.
func TestQualF5SP238RegistrationAuthorityPersistenceBothPlans(t *testing.T) {
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		t.Run(plan, func(t *testing.T) {
			w := sp238InstallationForPlan(t, []byte(plan))
			store := w.w.store
			args := w.args()
			beforeCount, beforeBytes := w.budget()
			_, _, _, err := w.installed()
			require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
			_, err = w.owner.Install(w.token, [][]byte{w.proof(0), w.proof(1)}, 1500)
			require.NoError(t, err)
			count, size := w.budget()
			require.Equal(t, beforeCount+3, count)
			require.Greater(t, size, beforeBytes)
			committed, err := store.Commit()
			require.NoError(t, err)
			check := func() {
				t.Helper()
				root, journal := qualSP224State(t, store)
				require.Equal(t, committed, root)
				require.Zero(t, journal)
				codec, err := newRegistrationRecords(store, args.Marshaller, args.Hasher, args.RecordBytes)
				require.NoError(t, err)
				intent, manager, err := codec.registeredToken(w.token)
				require.NoError(t, err)
				require.Equal(t, ReservedManagerAddress(), manager)
				require.Equal(t, "CONSUMED", intent.status)
				require.Equal(t, w.token, intent.tokenID)
				require.Equal(t, []byte(plan), intent.body.closurePlan)
				_, digest, id, err := codec.identity(intent.body)
				require.NoError(t, err)
				require.Equal(t, w.ctx.intentID, id)
				require.Equal(t, w.ctx.intentHash, digest)
				account, err := codec.state.systemAccount()
				require.NoError(t, err)
				member, _, err := account.RetrieveValue(append([]byte(registryMemberKeyPrefix), w.token...))
				require.NoError(t, err)
				require.Equal(t, []byte{1}, member)
				n, err := registrationCount(account)
				require.NoError(t, err)
				require.EqualValues(t, 1, n)
				entry, _, err := account.RetrieveValue(registryEntryKey(0))
				require.NoError(t, err)
				require.Equal(t, w.token, entry)
				raw, _, err := account.RetrieveValue(append([]byte(registrationActivationPrefix), w.token...))
				require.NoError(t, err)
				parent, err := codec.decodeActivationParent(raw, w.token)
				require.NoError(t, err)
				require.Equal(t, id, parent[1])
				require.Equal(t, "BootstrapDeny", string(parent[2]))
				bodies, hashes, bundle, err := InstalledProgrammeAuthoritySets(store, args.Marshaller, args.Hasher,
					args.RecordBytes, args.FieldBytes, args.RoleBytes, args.MaxMembers, w.token)
				require.NoError(t, err)
				require.Equal(t, intent.body.proposedProgramAuthoritySetBodies, bodies)
				require.Equal(t, intent.body.proposedProgramAuthoritySetHashes, hashes)
				decoder, err := newAuthorityBodyCodec(codec, authorityBodyBounds{args.RecordBytes, args.FieldBytes, args.RoleBytes, args.MaxMembers})
				require.NoError(t, err)
				refs, err := bootstrapAuthorityReferences(decoder, intent.body)
				require.NoError(t, err)
				expected, err := LocalDependencyCommitment(args.Hasher, refs)
				require.NoError(t, err)
				require.Equal(t, expected, bundle)
				// The exact initial two bootstrap sets remain distinct from later roles.
				require.Len(t, refs, 2)
				for i, ref := range refs {
					require.Equal(t, hashes[i], ref.Hash)
				}
				tokenKey, err := codec.frame(w.token)
				require.NoError(t, err)
				for _, prefix := range []string{currentLocalPointerPrefix, lifecycleRecordPrefix} {
					v, _, e := account.RetrieveValue(append([]byte(prefix), tokenKey...))
					require.NoError(t, e)
					require.Empty(t, v, "registered but not activated; no current CEB proof")
				}
				afterRoot, afterJournal := qualSP224State(t, store)
				require.True(t, bytes.Equal(root, afterRoot))
				require.Equal(t, journal, afterJournal)
				afterCount, afterBytes := w.budget()
				require.Equal(t, count, afterCount)
				require.Equal(t, size, afterBytes)
			}
			check()
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
			check()
			t.Logf("synthetic installed authority records=%d retained-byte delta=%d; local committed readback only", count-beforeCount, size-beforeBytes)
		})
	}
}
