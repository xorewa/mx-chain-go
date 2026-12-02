package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// P11: the real shard setup consumer must not reuse a historical readiness
// item as authority. The CEB dependency material is from the existing
// synthetic qualification profile; all state reads, writes, and reopen are
// through native AccountsDB and the production local gate.
func TestQualSP226F6SetupReadinessRequiresCurrentBundle(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	token := ceb.body.token
	for _, n := range shards {
		t.Run(string(rune('0'+n.shard)), func(t *testing.T) {
			owner := n.withSetup()
			require.NoError(t, owner.Produce(token, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
			newOwner := func(accounts state.AccountsAdapter) *SetupShard {
				t.Helper()
				args := owner.args
				args.Accounts = accounts
				var err error
				args.Dependencies, err = NewLocalDependencyGate(ArgsLocalDependencyGate{
					Accounts: accounts, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: args.RecordBytes,
				})
				require.NoError(t, err)
				require.NoError(t, args.Dependencies.InstallCEBDecoder())
				args.Effects, err = NewOpenEffects(ArgsOpenEffects{
					Accounts: accounts, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: args.RecordBytes,
				})
				require.NoError(t, err)
				s, err := NewSetupShard(args)
				require.NoError(t, err)
				return s
			}
			check := func(s *SetupShard, want error, epoch uint64) {
				t.Helper()
				root, journal := qualSP224State(t, s.args.Accounts)
				err := s.VerifySetupReadiness(token, epoch)
				if want == nil {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, want)
				}
				after, afterJournal := qualSP224State(t, s.args.Accounts)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
			}
			hash, commitment, err := n.gate.VerifyCurrentEpoch(token, 1)
			require.NoError(t, err)
			require.Equal(t, ceb.hash, hash)
			require.Equal(t, sp226Commitment(ceb.references), commitment)
			check(owner, nil, 1)
			check(owner, ErrSetupShard, 2) // local shard has not caught up

			// Each absent dependency (including each authority reference)
			// refuses even though the initialization item remains committed.
			for i, ref := range ceb.references {
				key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)
				require.Equal(t, ceb.materials[i], n.value(key))
				n.put(key, nil)
				check(owner, ErrSetupShard, 1)
				require.NoError(t, n.gate.installDependency(ref, ceb.materials[i]))
				check(owner, nil, 1)
			}
			// A failed native read is also a refusal, not a clear observation.
			ref := ceb.references[0]
			faultKey := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)
			fault := errors.New("native dependency read unavailable")
			check(newOwner(&qualCurrentLocalReadStore{n.store, faultKey, fault}), fault, 1)

			// Rebuild both the account database and consuming owner from the
			// selected committed root. No old process view grants admission.
			reopened := qualSP224Reopen(t, n.store)
			restarted := newOwner(reopened)
			check(restarted, nil, 1)

			// The exact historical initialization item may remain retained,
			// but is not the current CEB. Native next-epoch installation is
			// exercised as a writer-component fixture, not lawful rotation.
			before := qualRegistryValue(t, reopened, string(sp238SOuterKeyPlain(setupInitializedPrefix, string(token))))
			next := sp238NewCEB(t, string(token), 2, "preserve-and-close", nil)
			next.install(t, restarted.args.Dependencies, -1)
			check(restarted, ErrSetupShard, 1)
			check(restarted, ErrSetupShard, 2) // no initialization at epoch 2
			require.Equal(t, before, qualRegistryValue(t, reopened, string(sp238SOuterKeyPlain(setupInitializedPrefix, string(token)))))

			// Exercise the exact-current hash check independently of epoch
			// mismatch. The old marker is deliberately retained at the test's
			// current epoch but with a different source hash.
			itemKey := sp238SOuterKeyPlain(setupInitializedPrefix, string(token))
			qualRecordPut(t, reopened, itemKey, qualRecordFrame(binary.BigEndian.AppendUint64(nil, 2), ceb.hash, nil, nil))
			check(restarted, ErrSetupShard, 2)
			check(newOwner(qualSP224Reopen(t, reopened)), ErrSetupShard, 2)
		})
	}
}

// The recovery owner already has a local native fence reader. Exercise it
// together with its OPEN consumer and actual CEB dependency keys, including
// a missing successor authority after the recovery's structural completion.
// Recovery authorizations, root scope and phase finality remain fixture
// inputs; this test does not install or admit the recovery route.
func TestQualSP226F6RecoveryFenceRequiresCurrentBundle(t *testing.T) {
	f := newQualRecovery(t, "SETUP", scopedPA)
	token := f.genesis.body.token
	open, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.NoError(t, open.VerifyNoProhibitedOwnerOrFence(token, 1, f.genesis.hash))
	f.startRecovery()
	require.Error(t, f.p.VerifyHolderDecisionFence(token, 1))
	for _, next := range []string{"CLOSED", "DRAINED", "PREPARED", "READY", "CURRENT", "CONVERGED", "CLEARING", "EXECUTED"} {
		transition, receipt := f.phaseRecovery(next, false)
		f.advanceRecovery(next, transition, receipt)
	}
	hash, deps, err := f.node.gate.VerifyCurrentEpoch(token, 2)
	require.NoError(t, err)
	require.Equal(t, f.target.hash, hash)
	require.Equal(t, sp226Commitment(f.target.references), deps)
	check := func(admitted bool) {
		t.Helper()
		root, journal := qualSP224State(t, f.node.store)
		errFence := f.p.VerifyHolderDecisionFence(token, 2)
		errOpen := open.VerifyNoProhibitedOwnerOrFence(token, 2, f.target.hash)
		if admitted {
			require.NoError(t, errFence)
			require.NoError(t, errOpen)
		} else {
			require.Error(t, errFence)
			require.Error(t, errOpen)
		}
		after, afterJournal := qualSP224State(t, f.node.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	check(true)
	require.Error(t, f.p.VerifyHolderDecisionFence(token, 1))
	for i, ref := range f.target.references {
		key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)
		require.Equal(t, f.target.materials[i], f.node.value(key))
		f.node.put(key, nil)
		check(false)
		require.NoError(t, f.node.gate.installDependency(ref, f.target.materials[i]))
		check(true)
	}
}
