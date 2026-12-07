package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
)

// The activation entry's construction, and an entry whose phase definition
// is over another store than the lease's.
func TestQualSP238ActivationEntryConstruction(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	otherGeometry, err := sharding.NewMultiShardCoordinator(4, core.MetachainShardId)
	require.NoError(t, err)
	otherPhaseArgs := e.args.Phase.args
	otherPhaseArgs.Shards = otherGeometry.NumberOfShards()
	otherPhase, err := NewBootstrapReadinessOrigin(otherPhaseArgs)
	require.NoError(t, err)
	otherReplication, err := NewActivationStateOrigin(otherPhase, e.args.Replication.funding)
	require.NoError(t, err)
	for label, change := range map[string]func(*ArgsActivationIngress){
		"no native coordinator":           func(a *ArgsActivationIngress) { a.Coordinator = nil },
		"wrong native locus":              func(a *ArgsActivationIngress) { a.Coordinator = sp238SCoordinator(t, 0) },
		"other native geometry":           func(a *ArgsActivationIngress) { a.Coordinator = otherGeometry },
		"other replication geometry":      func(a *ArgsActivationIngress) { a.Replication = otherReplication },
		"no registration ingress":         func(a *ArgsActivationIngress) { a.Registration = nil },
		"no phase":                        func(a *ArgsActivationIngress) { a.Phase = nil },
		"no host":                         func(a *ArgsActivationIngress) { a.Host = nil },
		"no price":                        func(a *ArgsActivationIngress) { a.Gas = 0 },
		"no replication owner":            func(a *ArgsActivationIngress) { a.Replication = nil },
		"no native transaction gas limit": func(a *ArgsActivationIngress) { a.MaxGasLimitPerTx = nil },
		"no total capacity":               func(a *ArgsActivationIngress) { a.Total = 0 },
		"no ordinary capacity":            func(a *ArgsActivationIngress) { a.Ordinary = 0 },
		"no protected capacity":           func(a *ArgsActivationIngress) { a.Protected = 0 },
	} {
		args := e.args
		change(&args)
		_, err := NewActivationIngress(args)
		require.ErrorIs(t, err, ErrActivationIngress, label)
	}
	entry, err := NewActivationIngress(e.args)
	require.NoError(t, err)
	require.False(t, entry.IsInterfaceNil())
	var none *ActivationIngress
	require.True(t, none.IsInterfaceNil())

	// A phase definition over another store: the entry refuses, as a denial.
	other := sp238EntryNew(t, &sp238Entry{entryArgs: func(_ *sp238Entry, args *ArgsActivationIngress) {
		phase, phaseErr := NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: qualRegistrationStore(t, 0),
			Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: args.Phase.codec.hasher, RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64,
			MaxMembers: 8, Shards: 3})
		require.NoError(t, phaseErr)
		args.Phase = phase
	}})
	code, runErr := other.r.run()
	sp238Denied(t, "a phase definition over another store", code, runErr)

	// A genesis body of the token is already stored, with nothing else of an
	// activation: a denial.
	stored := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		e.put(accounts, append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, qualA38U64(1))...), []byte("a body"))
	}})
	code, runErr = stored.r.run()
	sp238Denied(t, "a genesis body already stored", code, runErr)
}

// The presenter's construction and the phase host's nil check.
func TestQualSP238PresenterConstructionBounds(t *testing.T) {
	p := sp238PresentedNew(t)
	_, err := NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: p.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: p.meta.hasher, RecordBytes: 0, Shards: 3, Host: p.meta.host})
	require.Error(t, err, "no record bound")
	// The node's host says which families have an owner.
	require.False(t, p.meta.host.HasFamilyOwner("NO_SUCH_FAMILY"))
	require.True(t, p.records.host.(*ConvergenceHost).HasFamilyOwner(ConvergenceFamilyBootstrap))
	var noHost *ConvergenceHost
	require.False(t, noHost.HasFamilyOwner(ConvergenceFamilyBootstrap))
	var host *phaseAcknowledgementHost
	require.True(t, host.IsInterfaceNil())
	require.False(t, (&phaseAcknowledgementHost{}).IsInterfaceNil())
	// At the credit, a failed read of the members refuses.
	a := p.shard(1, 41, nil)
	p.members.err = ErrBootstrapState
	p.refused("the member read fails at the credit", a, p.extra(a))
}

// The shard owner: a family the readiness table does not have, and an
// applied-leg reader that answers with an empty item.
func TestQualSP238BootstrapStateUnsupportedFamilyAndEmptyAppliedItem(t *testing.T) {
	b := sp238BootstrapNew(t)
	c := b.w.x.codec.codec
	// A binding whose target names a family outside the table, framed here.
	fields := qualA38Split(b.binding)
	family := []byte("AnotherFamily")
	fields[6] = qualA38Hash(qualRecordFrame(qualRecordFrame(b.call.token, b.call.intentID, []byte("BootstrapDeny")), family, b.call.profile,
		b.call.manager, []byte{1}))
	b.binding = qualRecordFrame(fields...)
	b.call.binding, b.call.family = b.binding, family
	_, err := b.owner().Apply(b.call)
	require.ErrorIs(t, err, ErrBootstrapState)
	require.Empty(t, b.value(b.stateKey()))
	require.NotNil(t, c)

	empty := sp238BootstrapNew(t)
	empty.applied.items["unset effect"] = nil
	_, err = empty.owner().Apply(empty.call)
	require.ErrorIs(t, err, ErrBootstrapState, "an applied item without a value is none")
	require.Empty(t, empty.value(empty.stateKey()))
}

// The metachain's own knowledge of an applied leg needs the network domain.
func TestQualSP238AppliedLegNeedsTheNetworkDomain(t *testing.T) {
	c := sp238ChainNew(t)
	c.ready()
	ids, err := c.readiness.Effects(c.token)
	require.NoError(t, err)
	_, value, err := c.shards[1].function.AppliedLeg(ids[1])
	require.NoError(t, err)
	domain := c.domain
	c.domain = nil
	_, err = c.readiness.AppliedLeg(c.token, ids[1], 1, value)
	require.ErrorIs(t, err, ErrBurnForAllNotReady)
	c.domain = domain
	_, err = c.readiness.AppliedLeg(c.token, ids[1], 1, value)
	require.NoError(t, err)
}

// The activation's producer over a metachain state that is not an
// activation's: a pointer of another epoch, no body, a body that is not the
// pointer's, a body that is no CEB; a class priced without gas for a leg; and
// an output that cannot take a call.
func TestQualSP238ActivationStateOriginOverInconsistentState(t *testing.T) {
	plant := func(change func(r *sp238Replicated, put func(key, value []byte))) *sp238Replicated {
		r := sp238ReplicatedNew(t, true)
		change(r, func(key, value []byte) {
			qualRecordPut(t, r.e.r.w.store.qualNativeStore, key, value)
			_, err := r.e.r.w.store.Commit()
			require.NoError(t, err)
		})
		return r
	}
	epoch := qualA38U64(1)
	for label, change := range map[string]func(r *sp238Replicated, put func(key, value []byte)){
		"the current pointer is of another epoch": func(r *sp238Replicated, put func(key, value []byte)) {
			put(append([]byte(currentLocalPointerPrefix), qualRecordFrame(r.e.token)...), qualRecordFrame(qualA38U64(2), r.e.ceb.hash))
		},
		"a pointer that is none": func(r *sp238Replicated, put func(key, value []byte)) {
			put(append([]byte(currentLocalPointerPrefix), qualRecordFrame(r.e.token)...), []byte("pointer"))
		},
		"no genesis body": func(r *sp238Replicated, put func(key, value []byte)) {
			put(append([]byte(currentLocalBodyPrefix), qualRecordFrame(r.e.token, epoch)...), nil)
		},
		"a body that is not the pointer's": func(r *sp238Replicated, put func(key, value []byte)) {
			put(append([]byte(currentLocalBodyPrefix), qualRecordFrame(r.e.token, epoch)...), []byte("another body"))
		},
		"a body that is no CEB": func(r *sp238Replicated, put func(key, value []byte)) {
			put(append([]byte(currentLocalBodyPrefix), qualRecordFrame(r.e.token, epoch)...), []byte("no CEB"))
			put(append([]byte(currentLocalPointerPrefix), qualRecordFrame(r.e.token)...), qualRecordFrame(epoch, qualA38Hash([]byte("no CEB"))))
		},
		"an Activation record of another intent": func(r *sp238Replicated, put func(key, value []byte)) {
			put(append([]byte(registrationActivationPrefix), r.e.token...),
				qualRecordFrame(r.e.token, qualA38Hash([]byte("intent")), []byte("Active"), qualA38Hash([]byte("c"))))
		},
	} {
		r := plant(change)
		output := &vmcommon.VMOutput{}
		_, err := r.origin.Replicate(output, r.e.token, r.materials, sp238ActivationTotal)
		require.ErrorIs(t, err, ErrActivationState, label)
		require.Empty(t, output.OutputAccounts, label)
	}
	// An output that holds an account that is none cannot take a call.
	r := sp238ReplicatedNew(t, true)
	broken := &vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{"x": nil}}
	effect, err := r.origin.activationEffect(r.e.token, r.e.ceb.hash)
	require.NoError(t, err)
	price := sp232Price()
	legGas, err := carrierLegGas(price)
	require.NoError(t, err)
	plan := &initialActivationPlan{effect: effect, materials: r.materials}
	reservation := &CarrierReservation{Price: price, LegGas: legGas}
	err = r.origin.emitInitial(broken, r.e.token, plan, reservation)
	require.Error(t, err)
	require.NoError(t, r.e.r.w.store.RevertToSnapshot(0))
	good := &vmcommon.VMOutput{}
	err = r.origin.emitInitial(good, r.e.token, plan, reservation)
	require.NoError(t, err)
	require.Len(t, sp232Transfers(good), 3)
	_, err = r.e.r.w.store.Commit()
	require.NoError(t, err)
	_, err = r.origin.Redrive(broken, r.e.token, 1, r.materials, sp238ActivationTotal)
	require.Error(t, err)
	// The callback of a token whose genesis body this node does not hold.
	_, _, _, err = r.origin.Outcome(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(0),
		CallValue: big.NewInt(0), GasProvided: 100, CallType: 2, Arguments: [][]byte{{0}, []byte(ActivationStateFunctionName), []byte("OTHER-abcdef")}},
		RecipientAddr: core.ESDTSCAddress, Function: RegistryAcknowledgmentFunctionName})
	require.ErrorIs(t, err, ErrActivationState)
}
