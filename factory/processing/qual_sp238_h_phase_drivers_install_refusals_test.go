package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// installDRWAPhaseDrivers, on a metachain node built by the product's
// factory (the lease world, on which the installation has already run once):
// what the installation does when a precondition does not hold.
//
//   - a node without the funding owner, the registration's metachain half or
//     the readiness owner gets no drivers: the installation returns without
//     an error and installs nothing (the presenter stays unset);
//   - limits without a record bound, no convergence host, limits that are not
//     the ones the genesis committed, and persisted limits that are no
//     limits: each is the installation's error;
//   - the installation a second time on the same classification owner is
//     refused: a driver operation is installed once.
func TestQualSP238PhaseDriversInstallationRefusals(t *testing.T) {
	build := func() (*qualSP238HLease, *drwaMetaFinalityImport) {
		genesis, _ := qualSP238HGenesis(t)
		w := qualSP238HLeaseNew(t, genesis)
		require.NotNil(t, w.owners.phaseAcknowledgements, "the node's own installation ran")
		return w, w.owners
	}

	// Without one of the three owners: nothing installed, no error.
	for label, drop := range map[string]func(o *drwaMetaFinalityImport){
		"no funding owner":          func(o *drwaMetaFinalityImport) { o.funding = nil },
		"no registration effects":   func(o *drwaMetaFinalityImport) { o.registrationEffects = nil },
		"no burn-for-all readiness": func(o *drwaMetaFinalityImport) { o.burnReadiness = nil },
	} {
		w, owners := build()
		variant := *owners
		variant.phaseAcknowledgements, variant.bootstrapState, variant.activationState = nil, nil, nil
		drop(&variant)
		require.NoError(t, w.node.pcf.installDRWAPhaseDrivers(w.node.owner, &variant, owners.convergence), label)
		require.Nil(t, variant.phaseAcknowledgements, label)
		require.Nil(t, variant.bootstrapState, label)
		require.Nil(t, variant.activationState, label)
	}

	// A second installation on the same classification owner.
	w, owners := build()
	again := *owners
	again.phaseAcknowledgements = nil
	err := w.node.pcf.installDRWAPhaseDrivers(w.node.owner, &again, owners.convergence)
	require.Error(t, err, "a driver operation is installed once")
	require.Nil(t, again.phaseAcknowledgements, "the refused installation gives no presenter")

	// Each precondition of the constructions.
	for label, c := range map[string]struct {
		change func(w *qualSP238HLease) *drwa.ConvergenceHost
		want   error
	}{
		"limits without a record bound": {func(w *qualSP238HLease) *drwa.ConvergenceHost {
			startup := *w.node.pcf.drwaInitialProgrammeStartup
			startup.Limits.RecordBytes = 0
			w.node.pcf.drwaInitialProgrammeStartup = &startup
			return w.owners.convergence
		}, nil},
		"no convergence host": {func(*qualSP238HLease) *drwa.ConvergenceHost { return nil }, nil},
		"limits that are not the ones the genesis committed": {func(w *qualSP238HLease) *drwa.ConvergenceHost {
			startup := *w.node.pcf.drwaInitialProgrammeStartup
			startup.Limits.Records++
			startup.Persisted = false
			w.node.pcf.drwaInitialProgrammeStartup = &startup
			return w.owners.convergence
		}, drwa.ErrBudgetLimits},
		"persisted limits that are no limits": {func(w *qualSP238HLease) *drwa.ConvergenceHost {
			startup := *w.node.pcf.drwaInitialProgrammeStartup
			startup.Limits.Records, startup.Limits.RetainedBytes, startup.Limits.NewRecordsPerEpoch = 0, 0, 0
			startup.Persisted = true
			w.node.pcf.drwaInitialProgrammeStartup = &startup
			return w.owners.convergence
		}, nil},
	} {
		w, owners := build()
		variant := *owners
		variant.phaseAcknowledgements = nil
		host := c.change(w)
		err := w.node.pcf.installDRWAPhaseDrivers(w.node.owner, &variant, host)
		require.Error(t, err, label)
		if c.want != nil {
			require.ErrorIs(t, err, c.want, label)
		}
		require.Nil(t, variant.phaseAcknowledgements, "%s: no presenter", label)
		t.Logf("SP2-38_INSTALL_REFUSAL %s: %v", label, err)
	}
}

// The outcome of a bootstrap-state leg, as the shard's callback brings it to
// the metachain: through the system VM, the callback is read by the reader
// the installation registered for the bootstrap-state call. On the world in
// which every node is factory-built, after the path (the legs sent, every
// shard credited): a callback with less gas than the completion is not taken
// (the contract answers it as any unknown function); with the completion's
// gas it is taken and the completion is paid from it; the same callback again
// changes nothing and is not charged.
func TestQualSP238BootstrapStateCallbackThroughTheFactoryBuiltMetachain(t *testing.T) {
	reached := qualSP238HPathTo(t, nil)
	callback := func(shard uint8, gas uint64) *vmcommon.ContractCallInput {
		caller := bytes.Clone(core.SystemAccountAddress)
		caller[len(caller)-1] = shard
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller, CallValue: big.NewInt(0), GasProvided: gas,
			CallType: vmData.AsynchronousCallBack, Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(drwa.BootstrapStateFunctionName), []byte(reached.token)},
			CurrentTxHash: reached.hash([]byte("bootstrap state callback"))}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
	}
	for shard := uint8(0); shard < 3; shard++ {
		short := reached.run(callback(shard, 1))
		require.Equal(t, vmcommon.FunctionNotFound, short.ReturnCode, "shard %d: less gas than the completion: %s", shard, short.ReturnMessage)
		first := reached.run(callback(shard, 1<<20))
		require.Equal(t, vmcommon.Ok, first.ReturnCode, "shard %d: %s", shard, first.ReturnMessage)
		require.Less(t, first.GasRemaining, uint64(1<<20), "shard %d: the completion is paid from the callback's gas", shard)
		repeat := reached.run(callback(shard, 1<<20))
		require.Equal(t, vmcommon.Ok, repeat.ReturnCode, "shard %d", shard)
		require.Equal(t, uint64(1<<20), repeat.GasRemaining, "shard %d: a leg has one outcome; the repeat is not charged", shard)
		t.Logf("SP2-38_BOOTSTRAP_CALLBACK shard %d: completion paid %d", shard, uint64(1<<20)-first.GasRemaining)
	}
}

// MEASUREMENT for DEFECTS entry 53 lead f: a bootstrap-state callback that
// carries a NON-Ok return code (the shard's call failed) on the factory-built
// metachain, after the path. Logged: the callback's return code, whether the
// leg is then still redrivable (a redrive of that shard emits its call), and
// whether an Ok callback afterwards still gives the leg its one outcome. It
// pins nothing.
func TestQualSP238MEASUREMENTANonOkBootstrapStateCallbackOnTheFactoryBuiltMetachain(t *testing.T) {
	reached := qualSP238HPathTo(t, nil)
	callback := func(code vmcommon.ReturnCode, gas uint64, tag string) *vmcommon.VMOutput {
		caller := bytes.Clone(core.SystemAccountAddress)
		caller[len(caller)-1] = 0
		return reached.run(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller, CallValue: big.NewInt(0), GasProvided: gas,
			CallType: vmData.AsynchronousCallBack, Arguments: [][]byte{{byte(code)}, []byte(drwa.BootstrapStateFunctionName), []byte(reached.token)},
			CurrentTxHash: reached.hash([]byte(tag))}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"})
	}
	failed := callback(vmcommon.UserError, 1<<20, "a failed shard call")
	t.Logf("LEAD53F non-Ok callback: code %v message %q gas remaining %d of %d", failed.ReturnCode, failed.ReturnMessage, failed.GasRemaining, uint64(1<<20))
	redrive := qualSP225ESDTCall(drwa.BootstrapStateRedriveFunctionName, []byte(reached.token), []byte{0, 0, 0, 0})
	redrive.CurrentTxHash, redrive.GasProvided = reached.hash([]byte("redrive after the failure")), 1<<30
	again := reached.run(redrive)
	t.Logf("LEAD53F redrive of shard 0 after it: code %v message %q legs to shard 0: %d", again.ReturnCode, again.ReturnMessage, len(qualSP222Released(t, again, 0)))
	ok := callback(vmcommon.Ok, 1<<20, "the shard call succeeded")
	t.Logf("LEAD53F Ok callback afterwards: code %v completion paid %d", ok.ReturnCode, uint64(1<<20)-ok.GasRemaining)
}
