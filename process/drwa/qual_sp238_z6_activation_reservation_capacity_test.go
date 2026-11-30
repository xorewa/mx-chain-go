package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// D1 A: prove the original successful lease funds its initial fan-out, keeps
// the material in the existing dependency store, and returns only unused gas.
func TestQualSP238Z6OriginalActivationFundsEveryInitialLeg(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	operations := e.r.w.candidate.operations.run
	original := operations[vm.DRWAActivationFunction]
	var provided, remaining uint64
	var legGas []uint64
	var accountCount int
	var returned bool
	operations[vm.DRWAActivationFunction] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		provided = call.Input.GasProvided
		output, err := original(call)
		if output != nil {
			returned = true
			remaining = output.GasRemaining
			accountCount = len(output.OutputAccounts)
			for _, account := range output.OutputAccounts {
				require.Len(t, account.OutputTransfers, 1)
				legGas = append(legGas, account.OutputTransfers[0].GasLimit)
				require.Zero(t, account.OutputTransfers[0].Value.Sign())
			}
		}
		return output, err
	}
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.True(t, returned)
	price := sp232Price()
	leg := price.Destination + price.Refund + price.Completion
	require.Equal(t, provided-e.gas-price.Source-3*leg, remaining)
	require.Equal(t, 3, accountCount)
	require.Len(t, legGas, 3)
	for _, gas := range legGas {
		require.Equal(t, leg, gas)
	}
	origin := e.args.Replication
	effect, err := origin.activationEffect(e.token, e.ceb.hash)
	require.NoError(t, err)
	state, err := origin.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.NotNil(t, state)
	require.Equal(t, uint32(3), state.Legs)
	require.Equal(t, price, state.Price)
	require.Equal(t, CarrierOpen, state.Phase)
	refs := e.ceb.references[len(e.ceb.body.authorities):]
	for i, ref := range refs {
		key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)
		require.Equal(t, e.ceb.materials[len(e.ceb.body.authorities)+i], e.value(key))
	}
}

// The real leased activation consults the epoch-specific native ceiling and
// the complete initial replication partition. No state is created if the
// configured capacity cannot carry it; an exactly fitting configuration is
// admitted by the capacity check. This is not a payment test.
func TestQualSP238Z6ActivationReservationCapacity(t *testing.T) {
	// The world's class entries: source 100, per leg 40 + max(7, 9) + 30.
	const total = uint64(4000000 + 100 + 3*(40+9+30))
	for _, tc := range []struct {
		name  string
		limit uint64
		fits  bool
	}{
		{"fits exactly", total, true},
		{"exceeds native ceiling", total - 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var epochs []uint32
			e := sp238EntryNew(t, &sp238Entry{entryArgs: func(_ *sp238Entry, args *ArgsActivationIngress) {
				args.MaxGasLimitPerTx = func(epoch uint32) uint64 { epochs = append(epochs, epoch); return tc.limit }
			}})
			seen := sp238EntryCapture(t, e)
			if tc.fits {
				code, err := e.r.run()
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, code)
				require.Len(t, *seen, 1)
				require.NoError(t, (*seen)[0])
			} else {
				e.refused(tc.name)
				sp238EntryRefusedBy(t, *seen, ErrActivationReplicationGasLimit, tc.name)
				require.ErrorContains(t, (*seen)[0], "MaxGasLimitPerTx")
			}
			require.Equal(t, []uint32{e.r.w.header.Epoch}, epochs)
		})
	}
	t.Run("execution budget", func(t *testing.T) {
		e := sp238EntryNew(t, &sp238Entry{})
		entry, err := NewActivationIngress(e.args)
		require.NoError(t, err)
		require.NoError(t, entry.checkReplicationCapacity(e.r.w.header.Epoch, total))
		require.ErrorIs(t, entry.checkReplicationCapacity(e.r.w.header.Epoch, total-1), ErrCarrierUnderfunded)
	})
}

// A schedule is an input to the bound, not a fallback constant: each active
// schedule is read from the funding owner. This checks the same arithmetic
// on three ordinary configuration variants, without executing any transaction.
func TestQualSP238Z6ActivationConfigurationPrice(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	entry, err := NewActivationIngress(e.args)
	require.NoError(t, err)
	pricing := &GasScheduleCarrierPricing{}
	entry.args.Replication.funding.args.Prices = pricing
	check := func() error { return entry.checkReplicationCapacity(e.r.w.header.Epoch, 600000000) }
	require.ErrorIs(t, check(), ErrCarrierFunding)
	use := func(price CarrierPrice) {
		schedule := map[string]uint64{}
		for i, cost := range []uint64{price.Source, price.Destination, price.Success, price.Refund, price.Completion} {
			schedule[ActivationStateCarrierClass+carrierPriceFields[i]] = cost
		}
		pricing.GasScheduleChange(map[string]map[string]uint64{CarrierCostSection: schedule})
	}
	use(sp232Price())
	require.NoError(t, check())
	use(CarrierPrice{})
	require.ErrorIs(t, check(), ErrActivationReplicationGasLimit)
	use(CarrierPrice{Source: ^uint64(0), Destination: 1})
	require.ErrorIs(t, check(), ErrActivationReplicationGasLimit)
	use(CarrierPrice{Source: 1, Destination: 200000000})
	require.ErrorIs(t, check(), ErrActivationReplicationGasLimit)
	use(sp232Price())
	require.NoError(t, check())
	// The two installed phase owners must agree on the configured fan-out.
	phase := *entry.args.Phase
	phase.args.Shards++
	entry.args.Phase = &phase
	require.ErrorIs(t, check(), ErrActivationIngress)
	// The carrier owner itself accepts no count outside its addressable legs.
	originPhase := *entry.args.Replication.phase
	originPhase.args.Shards = maxCarrierLegs + 1
	origin := *entry.args.Replication
	origin.phase = &originPhase
	require.ErrorIs(t, origin.admitsInitialCapacity(600000000, entry.args.Gas, 600000000), ErrCarrierFunding)
}
