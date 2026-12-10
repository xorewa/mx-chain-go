package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// sp238Retention is the ready pre-activation world with the actual D1
// activation owner configurable before the original runs.
type sp238Retention struct {
	*sp238Replicated
}

func sp238RetentionNew(t *testing.T) *sp238Retention {
	return &sp238Retention{sp238ReplicatedNew(t, false)}
}

func (r *sp238Retention) activate() {
	r.installReplicationOwner()
	code, err := r.runActivation()
	require.NoError(r.t, err)
	require.Equal(r.t, vmcommon.Ok, code)
	require.Len(r.t, sp232Transfers(r.initial), 3)
	_, err = r.e.r.w.store.Commit()
	require.NoError(r.t, err)
}

func (r *sp238Retention) budget() (count, size uint64) {
	raw := r.e.value([]byte(scopedAdmissionPrefix + "budget"))
	require.Len(r.t, raw, 32)
	return binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:])
}

// record is the whole budget record: count, retained bytes, the epoch of the
// rate and the rate (new records in that epoch).
func (r *sp238Retention) record() []byte {
	raw := r.e.value([]byte(scopedAdmissionPrefix + "budget"))
	require.Len(r.t, raw, 32)
	return raw
}

func (r *sp238Retention) rate() uint64 { return binary.BigEndian.Uint64(r.record()[24:]) }

func (r *sp238Retention) key(reference LocalDependencyReference) []byte {
	return append([]byte(currentLocalDependencyPrefix), qualRecordFrame(reference.Kind, reference.ID, reference.Version)...)
}

// others are the references the activation's replication carries materials
// for: the manifest/profile and the other dependencies.
func (r *sp238Retention) others() []LocalDependencyReference {
	return r.e.ceb.references[len(r.e.ceb.body.authorities):]
}

func (r *sp238Retention) gate() *LocalDependencyGate {
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: r.e.r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: r.chain.meta.hasher, RecordBytes: 4096})
	require.NoError(r.t, err)
	require.NoError(r.t, gate.InstallCEBDecoder())
	return gate
}

var sp238AmpleRetention = RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}

// DEFECTS item 32. The metachain retains the dependency materials its two
// replications send, under the local dependency gate's own keys, so that the
// node's gate resolves the current CEB the product's activation left:
//   - without limits (an owner as before this change) a replication stores
//     nothing on the metachain and the gate refuses the token's current CEB;
//   - with the node's limits the activation's replication stores the three
//     supplied materials, each equal to the bytes supplied, and charges the
//     chain-global retained-record budget three records more than the same
//     replication without limits;
//   - the bootstrap-state owner, created again over the committed store (a
//     restart) and given the limits, stores the two authority materials when
//     it sends its call again: the bytes every shard already holds;
//   - then the gate resolves the current CEB with its complete dependency
//     set, by the commitment over the body's five references;
//   - the activation's producer created again over the committed store
//     stores nothing new and charges nothing when it sends a call again.
func TestQualSP238MetachainRetainsTheDependencyMaterialsItReplicates(t *testing.T) {
	// D1 rejects an original without retention limits, rather than leaving
	// an activated token whose materials have not been retained.
	control := sp238RetentionNew(t)
	count, _ := control.budget()
	rate := control.rate()
	control.installReplicationOwner()
	control.e.refused("no dependency retention limits")
	after, _ := control.budget()
	require.Equal(t, count, after)
	require.Equal(t, rate, control.rate())
	for _, reference := range control.e.ceb.references {
		require.Empty(t, control.e.value(control.key(reference)), "%s", reference.Kind)
	}
	_, _, err := control.gate().VerifyCurrentEpoch(control.e.token, 1)
	require.ErrorIs(t, err, errCurrentLocalDependency)

	r := sp238RetentionNew(t)
	store := r.e.r.w.store
	require.ErrorIs(t, r.origin.SetDependencyLimits(RegistrationResourceLimits{}), ErrActivationState)
	require.ErrorIs(t, r.origin.SetDependencyLimits(RegistrationResourceLimits{Records: 1, RetainedBytes: 1}), ErrActivationState)
	require.ErrorIs(t, (*ActivationStateOrigin)(nil).SetDependencyLimits(sp238AmpleRetention), ErrActivationState)
	require.NoError(t, r.origin.SetDependencyLimits(sp238AmpleRetention))
	require.ErrorIs(t, r.origin.SetDependencyLimits(sp238AmpleRetention), ErrActivationState, "once")
	count, size := r.budget()
	rate = r.rate()
	r.activate()
	// Three new activation records (body, pointer, lifecycle), one parent
	// receipt, one funding record and three dependency records. The Active
	// record replaces BootstrapDeny and does not increase the count.
	const ownRecords = uint64(5)
	require.Equal(t, ownRecords+3, r.rate()-rate, "the original's own retained records and every material")
	retained := uint64(0)
	for i, reference := range r.others() {
		require.Equal(t, r.materials[i], r.e.value(r.key(reference)), "%s", reference.Kind)
		retained += uint64(len(r.key(reference)) + len(r.materials[i]))
	}
	after, afterSize := r.budget()
	require.Equal(t, count+ownRecords+3, after, "three retained records more than the replication alone")
	require.GreaterOrEqual(t, afterSize-size, retained, "their keys and bytes are charged")
	// SYNTHETIC fixture only: the retained local materials are not an actual
	// competent appointment. Keep the same reader across material delivery.
	gate := r.gate()
	assertReadOnly := func(root []byte, journal int) {
		t.Helper()
		afterRoot, afterJournal := qualSP224State(t, store)
		require.Equal(t, root, afterRoot)
		require.Equal(t, journal, afterJournal)
	}
	root, journal := qualSP224State(t, store)
	unavailableHash, unavailableDependencies, err := gate.VerifyCurrentEpoch(r.e.token, 1)
	require.ErrorIs(t, err, errCurrentLocalDependency, "the authority materials are not on this node yet")
	require.Nil(t, unavailableHash)
	require.Nil(t, unavailableDependencies)
	assertReadOnly(root, journal)

	// A restart: the owners created again over the committed store.
	_, err = store.Commit()
	require.NoError(t, err)
	bootstrap, err := NewBootstrapStateOrigin(r.chain.origin.args)
	require.NoError(t, err)
	require.ErrorIs(t, bootstrap.SetDependencyLimits(RegistrationResourceLimits{}), ErrBootstrapState)
	require.ErrorIs(t, (*BootstrapStateOrigin)(nil).SetDependencyLimits(sp238AmpleRetention), ErrBootstrapState)
	require.NoError(t, bootstrap.SetDependencyLimits(sp238AmpleRetention))
	require.ErrorIs(t, bootstrap.SetDependencyLimits(sp238AmpleRetention), ErrBootstrapState, "once")
	count, _ = r.budget()
	rate = r.rate()
	_, err = bootstrap.Redrive(&vmcommon.VMOutput{}, r.e.token, 0, sp238ActivationTotal)
	require.NoError(t, err)
	after, _ = r.budget()
	require.Equal(t, count+2, after, "the two authority materials")
	require.Equal(t, uint64(2), r.rate()-rate, "and the epoch's rate by exactly two")
	authorities := r.e.ceb.references[:len(r.e.ceb.body.authorities)]
	require.Len(t, authorities, 2)
	for _, reference := range authorities {
		held := r.e.value(r.key(reference))
		require.NotEmpty(t, held, "%s", reference.Kind)
		require.Equal(t, r.chain.meta.hasher.Compute(string(held)), reference.Hash, "%s", reference.Kind)
		for shard := uint32(0); shard < 3; shard++ {
			require.Equal(t, r.shardValue(shard, r.key(reference)), held, "%s: the bytes shard %d holds", reference.Kind, shard)
		}
	}
	root, journal = qualSP224State(t, store)
	cebHash, dependencies, err := gate.VerifyCurrentEpoch(r.e.token, 1)
	require.NoError(t, err)
	require.Equal(t, r.e.ceb.hash, cebHash)
	commitment, err := LocalDependencyCommitment(r.chain.meta.hasher, r.e.ceb.references)
	require.NoError(t, err)
	require.Equal(t, commitment, dependencies)
	assertReadOnly(root, journal)
	require.NoError(t, gate.VerifyCurrent(r.e.token, 1, cebHash, dependencies))
	assertReadOnly(root, journal)

	// A new reader over the committed local store must observe precisely
	// the same native material, without relying on the previous reader.
	_, err = store.Commit()
	require.NoError(t, err)
	reopened := r.gate()
	root, journal = qualSP224State(t, store)
	reopenedHash, reopenedDependencies, err := reopened.VerifyCurrentEpoch(r.e.token, 1)
	require.NoError(t, err)
	require.Equal(t, cebHash, reopenedHash)
	require.Equal(t, dependencies, reopenedDependencies)
	assertReadOnly(root, journal)
	require.NoError(t, reopened.VerifyCurrent(r.e.token, 1, reopenedHash, reopenedDependencies))
	assertReadOnly(root, journal)

	// The repeat stores nothing new and charges nothing.
	_, err = store.Commit()
	require.NoError(t, err)
	activation, err := NewActivationStateOrigin(r.phase, r.funding)
	require.NoError(t, err)
	require.NoError(t, activation.SetDependencyLimits(sp238AmpleRetention))
	whole := r.record()
	for _, send := range []func() error{
		func() error {
			_, e := activation.Redrive(&vmcommon.VMOutput{}, r.e.token, 1, r.materials, sp238ActivationTotal)
			return e
		},
		func() error {
			_, e := bootstrap.Redrive(&vmcommon.VMOutput{}, r.e.token, 1, sp238ActivationTotal)
			return e
		},
	} {
		require.NoError(t, send())
		require.Equal(t, whole, r.record(), "count, bytes, epoch and rate: a repeat moves none")
	}
}

// A replication that cannot retain its materials is refused before its first
// write (DEFECTS item 24a: no failure inside a write): the store's journal is
// untouched, no leg is funded, and the same replication with room succeeds.
// The causes: a material that does not hash to the committed CEB's reference
// (the node stores nothing it has not verified); other bytes already held
// under a dependency's identity (Part A L5446); and the node's
// retained-record budget without room for the three records - by its record
// count (one short), by its bytes, by its new records per epoch.
func TestQualSP238ReplicationIsRefusedBeforeItsFirstWriteWhenItCannotRetain(t *testing.T) {
	refused := func(label string, limits func(count, size uint64) RegistrationResourceLimits, prepare func(r *sp238Retention) [][]byte) {
		r := sp238RetentionNew(t)
		store := r.e.r.w.store
		materials := r.materials
		if prepare != nil {
			materials = prepare(r)
		}
		count, size := r.budget()
		whole := r.record()
		require.NoError(t, r.origin.SetDependencyLimits(limits(count, size)), label)
		journal := store.JournalLen()
		plan, err := r.origin.initialPlan(r.e.token, r.e.ceb.raw, qualRecordFrame(materials...), sp238ActivationTotal)
		require.ErrorIs(t, err, ErrActivationState, label)
		require.Equal(t, journal, store.JournalLen(), "%s: nothing written", label)
		require.Nil(t, plan, label)
		require.Equal(t, whole, r.record(), "%s: the whole budget record, its epoch rate included", label)
	}
	ample := func(uint64, uint64) RegistrationResourceLimits { return sp238AmpleRetention }
	refused("a material that is not the reference's", ample, func(r *sp238Retention) [][]byte {
		return [][]byte{r.materials[0], []byte("another material"), r.materials[2]}
	})
	refused("other bytes held under a dependency's identity", ample, func(r *sp238Retention) [][]byte {
		sp238Put(t, r.e.r.w.store, r.key(r.others()[1]), []byte("other bytes"))
		return r.materials
	})
	refused("the record count one short", func(count, _ uint64) RegistrationResourceLimits {
		return RegistrationResourceLimits{Records: count + 2, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	}, nil)
	refused("the retained bytes short", func(_, size uint64) RegistrationResourceLimits {
		return RegistrationResourceLimits{Records: 1000, RetainedBytes: size + 100, NewRecordsPerEpoch: 100}
	}, nil)
	refused("the new records of the epoch short", func(uint64, uint64) RegistrationResourceLimits {
		return RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 2}
	}, nil)

	// The boundary: exactly room for the three records.
	r := sp238RetentionNew(t)
	count, _ := r.budget()
	require.NoError(t, r.origin.SetDependencyLimits(RegistrationResourceLimits{Records: count + 3, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}))
	r.activate()

	// The bootstrap-state owner likewise: without room for its two records
	// the call is refused before its first write.
	r = sp238RetentionNew(t)
	store := r.e.r.w.store
	count, _ = r.budget()
	bootstrap, err := NewBootstrapStateOrigin(r.chain.origin.args)
	require.NoError(t, err)
	require.NoError(t, bootstrap.SetDependencyLimits(RegistrationResourceLimits{Records: count + 1, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}))
	journal := store.JournalLen()
	output := &vmcommon.VMOutput{}
	_, err = bootstrap.Redrive(output, r.e.token, 0, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrBootstrapState)
	require.Equal(t, journal, store.JournalLen())
	require.Empty(t, output.OutputAccounts)
}

// Through the real processor: the retention's write comes before the funding
// owner's, so a replication the funding owner then refuses (too little gas
// for the fan-out) has written the materials inside the call - and the native
// processor reverts them with the call, as it reverts every refused driver
// operation. At every gas limit searched, a replication that is not Ok leaves
// none of the token's authority materials on the metachain and sends
// nothing; the first that is Ok leaves both. The boundary is searched, not
// assumed.
func TestQualSP238ARefusedReplicationLeavesNoRetainedMaterial(t *testing.T) {
	refusedInsideTheCall, succeeded := 0, false
	for gas := uint64(200); gas <= 64_000_000 && !succeeded; gas += gas / 8 {
		j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
		w, c := j.e.r.w, j.chain
		w.confirmEpoch()
		require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
		require.NoError(t, c.origin.SetDependencyLimits(sp238AmpleRetention))
		drivers, err := NewPhaseDrivers(c.origin, c.presenter)
		require.NoError(t, err)
		require.NoError(t, drivers.SetHeaderTimeSource(w.hook))
		extensions := &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
		for _, name := range PhaseDriverFunctionNames() {
			extensions.drivers[name] = drivers.Drive
		}
		w.candidate.extensions = extensions
		budgetKey := []byte(scopedAdmissionPrefix + "budget")
		budget := j.e.value(budgetKey)
		before, readErr := c.funding.Read(BootstrapStateCarrierClass, sp238BootstrapEffect(c.binding))
		require.NoError(t, readErr)
		require.Nil(t, before)
		code, results, runErr := j.drive(t, gas, BootstrapStateReplicateFunctionName, j.e.token)
		require.NoError(t, runErr, "gas %d", gas)
		held := 0
		for _, reference := range j.e.ceb.references[:len(j.e.ceb.body.authorities)] {
			key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(reference.Kind, reference.ID, reference.Version)...)
			if len(j.e.value(key)) != 0 {
				held++
			}
		}
		if code == vmcommon.Ok {
			require.Equal(t, 2, held, "gas %d", gas)
			succeeded = true
			continue
		}
		require.Zero(t, held, "gas %d: a refused replication leaves no retained material", gas)
		require.Equal(t, budget, j.e.value(budgetKey), "gas %d: the whole budget record is as before the call", gas)
		funded, fundedErr := c.funding.Read(BootstrapStateCarrierClass, sp238BootstrapEffect(c.binding))
		require.NoError(t, fundedErr)
		require.Nil(t, funded, "gas %d: and no funding record exists", gas)
		t.Logf("SP2-38_RETENTION gas %d: %v", gas, code)
		for _, result := range results {
			require.NotContains(t, string(result.GetData()), BootstrapStateFunctionName+"@", "gas %d", gas)
		}
		refusedInsideTheCall++
	}
	require.True(t, succeeded)
	require.NotZero(t, refusedInsideTheCall)
}

// The activation's producer with too little gas for the fan-out: since the
// funding owner's read-only decision is asked before the retention writes
// (DEFECTS item 37), the replication is refused before its first write - no
// material, the whole budget record as before, no funding record, the
// journal untouched - and the same replication with gas then succeeds.
func TestQualSP238ARefusedActivationReplicationWritesNothing(t *testing.T) {
	r := sp238RetentionNew(t)
	store := r.e.r.w.store
	require.NoError(t, r.origin.SetDependencyLimits(sp238AmpleRetention))
	effect := qualA38Hash(qualRecordFrame([]byte(activationStateEffectTag), r.e.token, r.e.ceb.hash))
	whole := r.record()
	journal := store.JournalLen()
	plan, err := r.origin.initialPlan(r.e.token, r.e.ceb.raw, qualRecordFrame(r.materials...), 1)
	require.ErrorIs(t, err, ErrCarrierUnderfunded, "the funding owner's decision: too little gas for three legs")
	require.Nil(t, plan)
	require.Equal(t, journal, store.JournalLen(), "nothing written")
	for _, reference := range r.others() {
		require.Empty(t, r.e.value(r.key(reference)), "%s", reference.Kind)
	}
	require.Equal(t, whole, r.record(), "count, bytes, epoch and rate as before the call")
	funded, err := r.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.Nil(t, funded)
	r.activate()
	funded, err = r.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.NotNil(t, funded)
}
