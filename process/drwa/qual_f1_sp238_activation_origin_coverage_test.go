package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// A material frame must contain exactly the referenced entries. A decoder
// fault or failure to encode the effect identity must stop planning before
// any material or funding is retained, even with otherwise valid input.
func TestQualF1SP238InitialPlanFrameAndEffectRefusals(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	o := e.args.Replication
	store := e.r.w.store
	materials := e.ceb.activationMaterials()
	root, journal := qualSP224State(t, store)
	refused := func(frame []byte, cause error) {
		t.Helper()
		p, err := o.initialPlan(e.token, e.ceb.raw, frame, sp238ActivationTotal)
		require.ErrorIs(t, err, cause)
		require.Nil(t, p)
		after, at := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
	fields := qualA38Split(materials)
	refused(qualRecordFrame(fields[:len(fields)-1]...), ErrActivationState)
	refused(append(bytes.Clone(materials), 0xff), ErrActivationState)

	codec := o.phase.codec
	native := &marshal.GogoProtoMarshalizer{}
	original := codec.marshaller
	t.Cleanup(func() { codec.marshaller = original })
	fault := errors.New("test material decoder unavailable")
	codec.marshaller = &testscommon.MarshallerStub{
		MarshalCalled: native.Marshal,
		UnmarshalCalled: func(v interface{}, raw []byte) error {
			if bytes.Equal(raw, materials) {
				return fault
			}
			return native.Unmarshal(v, raw)
		},
	}
	refused(materials, ErrActivationState)

	fault = errors.New("test effect encoder unavailable")
	codec.marshaller = &testscommon.MarshallerStub{
		MarshalCalled: func(v interface{}) ([]byte, error) {
			if b, ok := v.(*batch.Batch); ok && len(b.Data) == 3 && string(b.Data[0]) == activationStateEffectTag {
				return nil, fault
			}
			return native.Marshal(v)
		},
		UnmarshalCalled: native.Unmarshal,
	}
	effect, err := o.activationEffect(e.token, e.ceb.hash)
	require.ErrorIs(t, err, fault)
	require.Nil(t, effect)
	refused(materials, fault)

	codec.marshaller = original
	plan, err := o.initialPlan(e.token, e.ceb.raw, materials, sp238ActivationTotal)
	require.NoError(t, err)
	require.Equal(t, qualA38Hash(qualRecordFrame([]byte(activationStateEffectTag), e.token, e.ceb.hash)), plan.effect)
	require.Equal(t, fields, plan.materials)
	after, at := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// A source-only price is not a funded fan-out. The public activation's
// capacity guard already refuses that schedule before writing; the owner
// primitive must also refuse it if invoked directly, and its journal must
// restore all records after the error.
func TestQualF1SP238FundInitialRefusesLeglessReservation(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	o := e.args.Replication
	o.funding.args.Prices = sp238HLegless{}
	store := e.r.w.store
	root, journal := qualSP224State(t, store)
	p, err := o.initialPlan(e.token, e.ceb.raw, e.ceb.activationMaterials(), sp238ActivationTotal)
	require.NoError(t, err)
	reservation, err := o.fundInitial(p, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrActivationState)
	require.Nil(t, reservation)
	require.NoError(t, store.RevertToSnapshot(journal))
	after, at := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	funded, err := o.funding.Read(ActivationStateCarrierClass, p.effect)
	require.NoError(t, err)
	require.Nil(t, funded)
	for _, entry := range p.retained {
		require.Empty(t, e.value(entry.key))
	}
}

// The emitter must not send a different effect than the one reserved.
// Both the plan and the authoritative activation here use the normal owner;
// a distinct effect identity in the supplied plan is refused before output.
func TestQualF1SP238EmitInitialChecksFundedEffect(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	o := e.args.Replication
	p, err := o.initialPlan(e.token, e.ceb.raw, e.ceb.activationMaterials(), sp238ActivationTotal)
	require.NoError(t, err)
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	reserved, err := o.funding.Read(ActivationStateCarrierClass, p.effect)
	require.NoError(t, err)
	require.NotNil(t, reserved)
	gas, err := carrierLegGas(carrierLegPrice(ActivationStateCarrierClass, reserved.Price))
	require.NoError(t, err)
	reservation := &CarrierReservation{Price: reserved.Price, LegGas: gas}
	wrong := *p
	wrong.effect = qualA38Hash([]byte("different effect"))
	out := &vmcommon.VMOutput{}
	require.ErrorIs(t, o.emitInitial(out, e.token, &wrong, reservation), ErrActivationState)
	require.Empty(t, out.OutputAccounts)
	require.NoError(t, o.emitInitial(out, e.token, p, reservation))
	require.Len(t, sp232Transfers(out), 3)
}

// Owner-level fixture for Replicate, which is no longer an installed initial
// payer (owner entry 133 item 6). Seed its declared input, the canonical
// activation and genesis records, without any reservation yet. This tests
// the standalone internal owner's contract, not a reachable native entry.
func f1SP238StandaloneReplication(t *testing.T) *sp238Entry {
	t.Helper()
	return sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		entries := qualRecordFrame(qualA38Hash([]byte{0, 'e'}), qualA38Hash([]byte{1, 'e'}), qualA38Hash([]byte{2, 'e'}))
		commitment := qualA38Hash(qualRecordFrame(e.binding, []byte{7}, entries))
		epoch := qualA38U64(1)
		e.put(accounts, append([]byte(registrationActivationPrefix), e.token...), qualRecordFrame(e.token, e.r.ctx.intentID, []byte("Active"), commitment))
		e.put(accounts, append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...), qualRecordFrame(epoch, e.ceb.hash))
		e.put(accounts, append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, epoch)...), e.ceb.raw)
		e.put(accounts, append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...), qualRecordFrame(e.token, epoch, []byte("SETUP")))
		e.put(accounts, e.phaseKey, qualRecordFrame(e.binding, []byte("COMPLETE"), []byte{7}, entries, commitment))
	}})
}

// Replica materials, funding, and all shard transfers are one effect. The
// owner returns an exact prepaid remaining budget and refuses a repeat.
func TestQualF1SP238StandaloneReplicationFundsAllLegs(t *testing.T) {
	e := f1SP238StandaloneReplication(t)
	o := e.args.Replication
	materials := qualA38Split(e.ceb.activationMaterials())
	effect, err := o.activationEffect(e.token, e.ceb.hash)
	require.NoError(t, err)
	prior, err := o.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.Nil(t, prior)
	out := &vmcommon.VMOutput{}
	price := sp232Price()
	gas, err := carrierLegGas(carrierLegPrice(ActivationStateCarrierClass, price))
	require.NoError(t, err)
	remaining, err := o.Replicate(out, e.token, materials, sp238ActivationTotal)
	require.NoError(t, err)
	require.Equal(t, sp238ActivationTotal-price.Source-3*gas, remaining)
	require.Len(t, out.OutputAccounts, 3)
	for shard := uint32(0); shard < 3; shard++ {
		a := out.OutputAccounts[string(registryDeltaSystemAddress(shard))]
		require.NotNil(t, a)
		require.Len(t, a.OutputTransfers, 1)
		transfer := a.OutputTransfers[0]
		require.Equal(t, gas, transfer.GasLimit)
		require.Zero(t, transfer.Value.Sign())
		name, args := sp238Arguments(t, transfer)
		require.Equal(t, ActivationStateFunctionName, name)
		want := append([][]byte{e.token, e.binding, e.value(append([]byte(registrationActivationPrefix), e.token...)), e.ceb.raw}, materials...)
		want = append(want, sp280Limit(price.Destination))
		require.Equal(t, want, args)
	}
	funded, err := o.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.NotNil(t, funded)
	require.Equal(t, price, funded.Price)
	require.Equal(t, uint32(3), funded.Legs)
	require.Equal(t, CarrierOpen, funded.Phase)
	refs := e.ceb.references[len(e.ceb.body.authorities):]
	for i, ref := range refs {
		require.Equal(t, materials[i], e.value(append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)))
	}
	root, journal := qualSP224State(t, e.r.w.store)
	duplicate := &vmcommon.VMOutput{}
	remaining, err = o.Replicate(duplicate, e.token, materials, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.Zero(t, remaining)
	require.Empty(t, duplicate.OutputAccounts)
	after, at := qualSP224State(t, e.r.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// The standalone owner's preflight refuses conflicting retained content.
// A later retention write failure or failure to emit into an invalid native
// VM output must return an error; native journal rollback restores the
// operation's full state, and no carrier is emitted on any of these paths.
func TestQualF1SP238StandaloneReplicationRefusesAndReverts(t *testing.T) {
	for _, tc := range []string{"conflicting retention", "retention write failure", "invalid output"} {
		t.Run(tc, func(t *testing.T) {
			e := f1SP238StandaloneReplication(t)
			o := e.args.Replication
			store := e.r.w.store
			materials := qualA38Split(e.ceb.activationMaterials())
			out := &vmcommon.VMOutput{}
			if tc == "conflicting retention" {
				ref := e.ceb.references[len(e.ceb.body.authorities)]
				qualRecordPut(t, store.qualNativeStore, append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...), []byte("conflicting fixture material"))
			}
			if tc == "invalid output" {
				out.OutputAccounts = map[string]*vmcommon.OutputAccount{"invalid": nil}
			}
			root, journal := qualSP224State(t, store)
			failure := errors.New("test retention write failure")
			restore := func() {}
			if tc == "retention write failure" {
				var fault *sp238FaultStore
				fault, restore = sp238Faulted(store.qualNativeStore, failure)
				fault.failWrite = 1
			}
			remaining, err := o.Replicate(out, e.token, materials, sp238ActivationTotal)
			restore()
			require.Zero(t, remaining)
			switch tc {
			case "conflicting retention":
				require.ErrorIs(t, err, ErrActivationState)
				require.ErrorIs(t, err, errCurrentLocalDependency)
				require.Equal(t, journal, store.JournalLen(), "preflight is read-only")
				require.Empty(t, out.OutputAccounts)
			case "retention write failure":
				require.ErrorIs(t, err, ErrActivationState)
				require.ErrorIs(t, err, failure)
				require.Empty(t, out.OutputAccounts)
			case "invalid output":
				require.ErrorIs(t, err, ErrBootstrapState)
				require.Equal(t, map[string]*vmcommon.OutputAccount{"invalid": nil}, out.OutputAccounts)
			}
			require.NoError(t, store.RevertToSnapshot(journal))
			after, at := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
			effect, err := o.activationEffect(e.token, e.ceb.hash)
			require.NoError(t, err)
			funded, err := o.funding.Read(ActivationStateCarrierClass, effect)
			require.NoError(t, err)
			require.Nil(t, funded)
		})
	}
}
