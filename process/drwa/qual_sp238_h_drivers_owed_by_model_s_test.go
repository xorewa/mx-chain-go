package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Tests owed by Lane S's independent model of the phase drivers
// (evidence/sp2_17_models_s_20261130/RESULT.md, item 10): the refusals its
// comparison found tested at the funding owner only, here THROUGH THE
// DRIVERS (PhaseDrivers.Drive) of the activation's replication (D9/D10).

type sp238UnpricedActivation struct{ zero bool }

func (*sp238UnpricedActivation) IsInterfaceNil() bool { return false }
func (p *sp238UnpricedActivation) CarrierPrice(string) (CarrierPrice, error) {
	if p.zero {
		return CarrierPrice{}, nil
	}
	return CarrierPrice{}, ErrCarrierFunding
}

func sp238DriversOver(t *testing.T, r *sp238Replicated, origin *ActivationStateOrigin) *PhaseDrivers {
	t.Helper()
	presenter, err := NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: r.e.r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: r.chain.meta.hasher, RecordBytes: 4096, Shards: 3, Host: r.chain.meta.host})
	require.NoError(t, err)
	d, err := NewPhaseDrivers(r.chain.origin, presenter)
	require.NoError(t, err)
	require.NoError(t, d.SetHeaderTimeSource(sp238HIssued{}))
	require.NoError(t, d.SetActivation(origin))
	return d
}

// refusedDrive asserts a driver call is refused whole: an error, no output,
// nothing left, and the store as it was.
func sp238RefusedDrive(t *testing.T, r *sp238Replicated, d *PhaseDrivers, label string, input *vmcommon.ContractCallInput, gas uint64) {
	t.Helper()
	root, journal := qualSP224State(t, r.e.r.w.store)
	output, remaining, err := d.Drive(input, gas)
	require.Error(t, err, label)
	require.Nil(t, output, label)
	require.Zero(t, remaining, label)
	require.NoError(t, r.e.r.w.store.RevertToSnapshot(journal), label)
	after, _ := qualSP224State(t, r.e.r.w.store)
	require.Equal(t, root, after, label)
}

// R-R5 (owner 59-A, 25.1: no value, no admission): a replication of the
// activation state whose carrier class has no price in the schedule, or a
// zero price, is refused through the driver; nothing emitted, nothing funded.
// The CONTROL, built the same way with the priced schedule, replicates.
func TestQualSP238AnUnpricedActivationCarrierIsRefusedThroughTheDriver(t *testing.T) {
	build := func(r *sp238Replicated, prices CarrierPriceSource) (*CarrierFunding, *PhaseDrivers) {
		funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: r.e.r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: r.chain.meta.hasher,
			Block:  &sp223Block{epoch: r.e.r.w.header.Epoch, hash: r.chain.meta.block.hash, header: r.chain.meta.block.header},
			Prices: prices, Limits: sp223Ample(), RecordBytes: 4096})
		require.NoError(t, err)
		origin, err := NewActivationStateOrigin(r.phase, funding)
		require.NoError(t, err)
		return funding, sp238DriversOver(t, r, origin)
	}
	control := sp238ReplicatedNew(t, true)
	_, d := build(control, &sp238ActivationPrices{})
	output, _, err := d.Drive(sp238Call(ActivationStateReplicateFunctionName, append([][]byte{control.e.token}, control.materials...)...), sp238ActivationTotal)
	require.NoError(t, err, "control: priced")
	require.Len(t, sp232Transfers(output), 3)
	for _, zero := range []bool{false, true} {
		r := sp238ReplicatedNew(t, true)
		funding, d := build(r, &sp238UnpricedActivation{zero: zero})
		label := map[bool]string{false: "no price in the schedule", true: "a zero price"}[zero]
		sp238RefusedDrive(t, r, d, label, sp238Call(ActivationStateReplicateFunctionName, append([][]byte{r.e.token}, r.materials...)...), sp238ActivationTotal)
		effect := qualA38Hash(qualRecordFrame([]byte(activationStateEffectTag), r.e.token, r.e.ceb.hash))
		record, err := funding.Read(ActivationStateCarrierClass, effect)
		require.NoError(t, err)
		require.Nil(t, record, label)
	}
}

// RD-R2, RD-R3, RD-R4 (owner 25.3; Part A L5461, L5504), through the driver
// DRWARedriveActivationState after the replication:
//   - RD-R4: the redrive of shard 1 with exactly the gas a successful redrive
//     uses is accepted; with one unit less it is refused, nothing written;
//   - RD-R3: a redrive whose materials are not the body's (one replaced,
//     one missing) is refused, nothing written;
//   - RD-R2: after shard 1's leg has its outcome (its callback), its
//     redrive is refused, nothing written, while shard 2's leg, without an
//     outcome, is still redriven.
func TestQualSP238ActivationRedriveRefusalsThroughTheDriver(t *testing.T) {
	r := sp238ReplicatedNew(t, true)
	d := sp238DriversOver(t, r, r.origin)
	store := r.e.r.w.store
	_, _, err := d.Drive(sp238Call(ActivationStateReplicateFunctionName, append([][]byte{r.e.token}, r.materials...)...), sp238ActivationTotal)
	require.NoError(t, err)
	_, err = store.Commit()
	require.NoError(t, err)
	redrive := func(shard uint32, materials [][]byte) *vmcommon.ContractCallInput {
		return sp238Call(ActivationStateRedriveFunctionName, append([][]byte{r.e.token, sp238Index(shard)}, materials...)...)
	}

	// RD-R4: the boundary, measured from a successful redrive.
	_, journal := qualSP224State(t, store)
	output, remaining, err := d.Drive(redrive(1, r.materials), sp238ActivationTotal)
	require.NoError(t, err)
	require.Len(t, sp232Transfers(output), 1)
	used := sp238ActivationTotal - remaining
	require.NotZero(t, used)
	require.NoError(t, store.RevertToSnapshot(journal))
	sp238RefusedDrive(t, r, d, "one unit less than the redrive uses", redrive(1, r.materials), used-1)
	output, remaining, err = d.Drive(redrive(1, r.materials), used)
	require.NoError(t, err, "exactly what the redrive uses")
	require.Zero(t, remaining)
	require.Len(t, sp232Transfers(output), 1)
	require.NoError(t, store.RevertToSnapshot(journal))

	// RD-R3: other materials.
	replaced := append([][]byte(nil), r.materials...)
	replaced[len(replaced)-1] = []byte("another material")
	sp238RefusedDrive(t, r, d, "a material replaced", redrive(1, replaced), sp238ActivationTotal)
	sp238RefusedDrive(t, r, d, "a material missing", redrive(1, r.materials[:len(r.materials)-1]), sp238ActivationTotal)

	// RD-R2: shard 1's leg gets its outcome.
	callback := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(1), CallValue: big.NewInt(0),
		GasProvided: sp232Price().Success + sp232Price().Completion, CallType: vmData.AsynchronousCallBack,
		Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(ActivationStateFunctionName), r.e.token}},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName}
	_, _, result, err := r.origin.Outcome(callback)
	require.NoError(t, err)
	require.True(t, result.Applied)
	_, err = store.Commit()
	require.NoError(t, err)
	sp238RefusedDrive(t, r, d, "the leg has its outcome", redrive(1, r.materials), sp238ActivationTotal)
	output, _, err = d.Drive(redrive(2, r.materials), sp238ActivationTotal)
	require.NoError(t, err, "a leg without an outcome is still redriven")
	require.Len(t, sp232Transfers(output), 1)
}

// The D6/D7 forms: the same four cases through PhaseDrivers.Drive for the
// bootstrap state's replication and redrive (the paths DEFECTS 56 changed),
// in the bootstrap chain world (registered, Activation record BootstrapDeny,
// phase created, shards' native state ready).

func sp238BootstrapDriversOver(t *testing.T, c *sp238Chain, origin *BootstrapStateOrigin) *PhaseDrivers {
	t.Helper()
	presenter, err := NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
	require.NoError(t, err)
	require.NoError(t, presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, origin))
	d, err := NewPhaseDrivers(origin, presenter)
	require.NoError(t, err)
	require.NoError(t, d.SetHeaderTimeSource(sp238HIssued{}))
	return d
}

func sp238BootstrapDriverWorld(t *testing.T) *sp238Chain {
	t.Helper()
	c := sp238ChainNew(t)
	require.NoError(t, c.records.create(c.tr))
	c.ready()
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	return c
}

func sp238ChainRefusedDrive(t *testing.T, c *sp238Chain, d *PhaseDrivers, label string, input *vmcommon.ContractCallInput, gas uint64) {
	t.Helper()
	root, journal := qualSP224State(t, c.meta.store)
	output, remaining, err := d.Drive(input, gas)
	require.Error(t, err, label)
	require.Nil(t, output, label)
	require.Zero(t, remaining, label)
	require.NoError(t, c.meta.store.RevertToSnapshot(journal), label)
	after, _ := qualSP224State(t, c.meta.store)
	require.Equal(t, root, after, label)
}

// R-R5 for D6: the bootstrap-state carrier class with no price, or a zero
// price, is refused through the driver, nothing funded; the control built the
// same way with the priced schedule replicates three legs.
func TestQualSP238AnUnpricedBootstrapCarrierIsRefusedThroughTheDriver(t *testing.T) {
	total := sp279Total(sp238BootstrapPrice, 3)
	build := func(c *sp238Chain, prices CarrierPriceSource) (*CarrierFunding, *PhaseDrivers) {
		funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: c.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: c.meta.hasher,
			Block: c.meta.block, Prices: prices, Limits: c.limits, RecordBytes: 4096})
		require.NoError(t, err)
		origin, err := NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: c.phase, Funding: funding, Members: c.members, Readiness: c.readiness})
		require.NoError(t, err)
		return funding, sp238BootstrapDriversOver(t, c, origin)
	}
	control := sp238BootstrapDriverWorld(t)
	_, d := build(control, &sp238ChainPrices{})
	output, _, err := d.Drive(sp238Call(BootstrapStateReplicateFunctionName, control.token), total)
	require.NoError(t, err, "control: priced")
	require.Len(t, sp232Transfers(output), 3)
	for _, zero := range []bool{false, true} {
		c := sp238BootstrapDriverWorld(t)
		funding, d := build(c, &sp238UnpricedActivation{zero: zero})
		label := map[bool]string{false: "no price in the schedule", true: "a zero price"}[zero]
		sp238ChainRefusedDrive(t, c, d, label, sp238Call(BootstrapStateReplicateFunctionName, c.token), total)
		record, err := funding.Read(BootstrapStateCarrierClass, sp238BootstrapEffect(c.binding))
		require.NoError(t, err)
		require.Nil(t, record, label)
	}
}

// RD-R4, RD-R3, RD-R2 for D7, through DRWARedriveBootstrapState after the
// replication, and the DEFECTS 56 states of the redrive through the driver:
//   - RD-R4: exactly the gas a successful redrive uses is accepted (measured
//     from that redrive), one unit less is refused;
//   - RD-R3: the redrive carries no caller material - the call is the
//     node's own: a redrive with any further argument is refused, and the
//     redriven call is the original leg's;
//   - RD-R2: after shard 1's leg has its outcome its redrive is refused,
//     while shard 2's leg is still redriven;
//   - DEFECTS 56: with the token Active under the same intent shard 2's
//     funded leg is still redriven; RetiredDeny refuses it.
func TestQualSP238BootstrapRedriveRefusalsThroughTheDriver(t *testing.T) {
	total := sp279Total(sp238BootstrapPrice, 3)
	c := sp238BootstrapDriverWorld(t)
	d := sp238BootstrapDriversOver(t, c, c.origin)
	store := c.meta.store
	output, _, err := d.Drive(sp238Call(BootstrapStateReplicateFunctionName, c.token), total)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	_, err = store.Commit()
	require.NoError(t, err)
	redrive := func(shard uint32, extra ...[]byte) *vmcommon.ContractCallInput {
		return sp238Call(BootstrapStateRedriveFunctionName, append([][]byte{c.token, sp238Index(shard)}, extra...)...)
	}

	// RD-R4.
	_, journal := qualSP224State(t, store)
	output, remaining, err := d.Drive(redrive(1), total)
	require.NoError(t, err)
	require.Len(t, sp232Transfers(output), 1)
	require.Equal(t, legs[1].Data, sp232Transfers(output)[0].Data, "RD-R3: the original leg's call")
	used := total - remaining
	require.NotZero(t, used)
	require.NoError(t, store.RevertToSnapshot(journal))
	sp238ChainRefusedDrive(t, c, d, "one unit less than the redrive uses", redrive(1), used-1)
	output, remaining, err = d.Drive(redrive(1), used)
	require.NoError(t, err, "exactly what the redrive uses")
	require.Zero(t, remaining)
	require.Len(t, sp232Transfers(output), 1)
	require.NoError(t, store.RevertToSnapshot(journal))

	// RD-R3.
	sp238ChainRefusedDrive(t, c, d, "a redrive carrying a material", redrive(1, []byte("another material")), total)

	// RD-R2.
	callback := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(1), CallValue: big.NewInt(0),
		GasProvided: sp238BootstrapPrice.Completion, CallType: vmData.AsynchronousCallBack,
		Arguments: [][]byte{{0}, []byte(BootstrapStateFunctionName), c.token}}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
	_, _, result, err := c.origin.Outcome(callback)
	require.NoError(t, err)
	require.True(t, result.Applied)
	_, err = store.Commit()
	require.NoError(t, err)
	sp238ChainRefusedDrive(t, c, d, "the leg has its outcome", redrive(1), total)
	_, journal = qualSP224State(t, store)
	output, _, err = d.Drive(redrive(2), total)
	require.NoError(t, err, "a leg without an outcome is still redriven")
	require.Len(t, sp232Transfers(output), 1)
	require.NoError(t, store.RevertToSnapshot(journal))

	// DEFECTS 56 through the driver.
	key := append([]byte(registrationActivationPrefix), c.token...)
	fields := qualA38Split(qualRegistryValue(t, store, string(key)))
	require.Equal(t, "BootstrapDeny", string(fields[2]))
	qualRecordPut(t, store, key, qualRecordFrame(c.token, fields[1], []byte("Active"), bytes.Repeat([]byte{7}, 32)))
	_, err = store.Commit()
	require.NoError(t, err)
	_, journal = qualSP224State(t, store)
	output, _, err = d.Drive(redrive(2), total)
	require.NoError(t, err, "Active under the same intent: the funded leg is redriven")
	require.Len(t, sp232Transfers(output), 1)
	require.NoError(t, store.RevertToSnapshot(journal))
	qualRecordPut(t, store, key, qualRecordFrame(c.token, fields[1], []byte("RetiredDeny")))
	_, err = store.Commit()
	require.NoError(t, err)
	sp238ChainRefusedDrive(t, c, d, "RetiredDeny", redrive(2), total)

	// A first replication of a token already Active under its intent - in a
	// world where nothing was replicated, so no other refusal applies - is
	// refused: a replication emits new legs only for BootstrapDeny (the
	// control replicates in TestQualSP238AnUnpricedBootstrapCarrierIsRefusedThroughTheDriver).
	fresh := sp238BootstrapDriverWorld(t)
	freshKey := append([]byte(registrationActivationPrefix), fresh.token...)
	freshFields := qualA38Split(qualRegistryValue(t, fresh.meta.store, string(freshKey)))
	qualRecordPut(t, fresh.meta.store, freshKey, qualRecordFrame(fresh.token, freshFields[1], []byte("Active"), bytes.Repeat([]byte{7}, 32)))
	_, err = fresh.meta.store.Commit()
	require.NoError(t, err)
	sp238ChainRefusedDrive(t, fresh, sp238BootstrapDriversOver(t, fresh, fresh.origin), "Active: a first replication",
		sp238Call(BootstrapStateReplicateFunctionName, fresh.token), total)
}
