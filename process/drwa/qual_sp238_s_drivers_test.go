package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

func sp238SDrive(function string, arguments ...[]byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Repeat([]byte{5}, 32), CallValue: big.NewInt(0),
		CallType: vmData.DirectCall, GasProvided: 1000, Arguments: arguments, CurrentTxHash: []byte("driver transaction")},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: function}
}

// The driver operations of the setup half on the metachain: any account
// opens a setup phase the shards produce (the node's state decides whether
// one may be opened), asks one shard again, and sends the metachain's current
// lifecycle state again; the callbacks of the setup phase call and of the
// seal call are applied to their legs and told from every other callback.
// sp238SDriversOver creates the setup drivers over origin with the node's
// time source: a hook over the same store with a block in evaluation.
func sp238SDriversOver(t *testing.T, origin *SetupOrigin, store state.AccountsAdapter) *SetupDrivers {
	t.Helper()
	drivers, err := NewSetupDrivers(origin)
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, store, core.MetachainShardId, true)
	qualT42Install(t, hook, core.MetachainShardId, 1)
	require.NoError(t, drivers.SetHeaderTimeSource(hook))
	return drivers
}

// A driver operation runs only in a block the node's time source has
// evaluated (K.13 P07: "Only under the joint predicate can protected consumer
// become eligible; ordinary path remains upstream"). Without a source, and
// with a source that has no block in evaluation, every one of the three
// operations in its exact valid form is refused before anything is read or
// written; the refusal carries the source's own reason. The source is set
// once and only over the origin's store.
func TestQualSP238SSetupDriversRefuseWithoutAHeaderTimeContext(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	token, store := w.token(), w.meta.store
	calls := []*vmcommon.ContractCallInput{
		sp238SDrive("DRWAOpenSetupPhase", token, []byte("SETUP_READY_ACK")),
		sp238SDrive("DRWARedriveSetupPhase", token, []byte("SETUP_READY_ACK"), []byte{0, 0, 0, 1}),
		sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 1}),
	}
	drivers, err := NewSetupDrivers(w.origin)
	require.NoError(t, err)
	refusedAll := func(label string, reason error) {
		for _, call := range calls {
			root, journal := w.state()
			output, left, driveErr := drivers.Drive(call, 1000)
			require.ErrorIs(t, driveErr, ErrSetupDriver, "%s: %s", label, call.Function)
			if reason != nil {
				require.ErrorIs(t, driveErr, reason, "%s: %s", label, call.Function)
			}
			require.Nil(t, output)
			require.Zero(t, left)
			after, afterJournal := w.state()
			require.Equal(t, root, after, "%s: %s wrote nothing", label, call.Function)
			require.Equal(t, journal, afterJournal, "%s: %s", label, call.Function)
		}
	}
	refusedAll("no time source", nil)

	other := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = other.Close() })
	foreign, _ := qualT42Hook(t, other, core.MetachainShardId, true)
	require.ErrorIs(t, drivers.SetHeaderTimeSource(nil), ErrSetupDriver)
	require.ErrorIs(t, drivers.SetHeaderTimeSource(foreign), ErrSetupDriver, "a source over another store")
	var none *SetupDrivers
	require.ErrorIs(t, none.SetHeaderTimeSource(foreign), ErrSetupDriver)

	hook, _ := qualT42Hook(t, store, core.MetachainShardId, true)
	require.NoError(t, drivers.SetHeaderTimeSource(hook))
	require.ErrorIs(t, drivers.SetHeaderTimeSource(hook), ErrSetupDriver, "once")
	refusedAll("a source with no block in evaluation", ErrInactiveHeaderTime)

	// The control: with a block in evaluation the same opening call is admitted.
	qualT42Install(t, hook, core.MetachainShardId, 1)
	output, _, err := drivers.Drive(calls[0], 1000)
	require.NoError(t, err)
	require.Len(t, sp232Transfers(output), 3)
}

func TestQualSP238SSetupDriverOperations(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	token := []byte(sp238SToken)
	drivers := sp238SDriversOver(t, w.origin, w.meta.store)
	var err error
	require.False(t, drivers.IsInterfaceNil())
	_, err = NewSetupDrivers(nil)
	require.ErrorIs(t, err, ErrSetupDriver)
	var none *SetupDrivers
	require.True(t, none.IsInterfaceNil())
	for _, name := range []string{"DRWAOpenSetupPhase", "DRWARedriveSetupPhase", "DRWARedriveLifecycleSeal"} {
		require.True(t, IsSetupDriver(name), name)
		require.False(t, IsPhaseDriver(name), "not one of the phase presenter's operations")
		require.False(t, IsRegistrationDriver(name), "not one of the registration's operations")
	}
	require.False(t, IsSetupDriver("DRWAAcknowledgePhase"))
	require.False(t, IsSetupDriver("DRWASetupPhase"), "the shard call is no driver operation")

	refused := func(label string, input *vmcommon.ContractCallInput) {
		t.Helper()
		w.refused(label, func() error {
			output, left, e := drivers.Drive(input, 1000)
			require.Nil(t, output, label)
			require.Zero(t, left, label)
			return e
		})
	}
	// A token this node holds nothing of: every driver refuses it.
	for _, input := range []*vmcommon.ContractCallInput{
		sp238SDrive("DRWAOpenSetupPhase", []byte("OTHER-abcdef"), []byte("SETUP_READY_ACK")),
		sp238SDrive("DRWARedriveSetupPhase", []byte("OTHER-abcdef"), []byte("SETUP_READY_ACK"), []byte{0, 0, 0, 1}),
		sp238SDrive("DRWARedriveLifecycleSeal", []byte("OTHER-abcdef"), []byte{0, 0, 0, 1}),
	} {
		refused(input.Function+" for a token the node does not hold", input)
	}
	ready, shard2 := []byte("SETUP_READY_ACK"), []byte{0, 0, 0, 2}
	open := func() *vmcommon.ContractCallInput { return sp238SDrive("DRWAOpenSetupPhase", token, ready) }
	for label, alter := range map[string]func(*vmcommon.ContractCallInput){
		"no input":                   nil,
		"a callback":                 func(i *vmcommon.ContractCallInput) { i.CallType = vmData.AsynchronousCallBack },
		"a value":                    func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"no value":                   func(i *vmcommon.ContractCallInput) { i.CallValue = nil },
		"a token transfer":           func(i *vmcommon.ContractCallInput) { i.ESDTTransfers = []*vmcommon.ESDTTransfer{{}} },
		"another contract":           func(i *vmcommon.ContractCallInput) { i.RecipientAddr = bytes.Repeat([]byte{1}, 32) },
		"another function":           func(i *vmcommon.ContractCallInput) { i.Function = "DRWAAcknowledgePhase" },
		"one argument":               func(i *vmcommon.ContractCallInput) { i.Arguments = i.Arguments[:1] },
		"three arguments":            func(i *vmcommon.ContractCallInput) { i.Arguments = append(i.Arguments, []byte{1}) },
		"the seal's phase":           func(i *vmcommon.ContractCallInput) { i.Arguments[1] = []byte("SETUP_SEALED") },
		"quiescence before the seal": func(i *vmcommon.ContractCallInput) { i.Arguments[1] = []byte("DRWAQuiescenceAck") },
		"another token":              func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte("OTHER-abcdef") },
		"what is no token":           func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte("token") },
	} {
		var input *vmcommon.ContractCallInput
		if alter != nil {
			input = open()
			alter(input)
		}
		refused(label, input)
	}
	refused("a redrive before the phase is opened", sp238SDrive("DRWARedriveSetupPhase", token, ready, shard2))
	refused("a seal redrive while the token is in SETUP", sp238SDrive("DRWARedriveLifecycleSeal", token, shard2))
	w.refused("too little gas", func() error { _, _, e := drivers.Drive(open(), 100); return e })

	// Open: three calls, the fan-out paid from the call's gas.
	output, left, err := drivers.Drive(open(), 1000)
	require.NoError(t, err)
	calls := sp232Transfers(output)
	require.Len(t, calls, 3)
	require.Equal(t, uint64(1000)-100-3*calls[0].GasLimit, left)
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	refused("the phase opened twice", open())

	// Redrive of one shard, and its forms.
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"a shard of three bytes":         sp238SDrive("DRWARedriveSetupPhase", token, ready, []byte{0, 0, 2}),
		"no shard":                       sp238SDrive("DRWARedriveSetupPhase", token, ready),
		"a shard that is not configured": sp238SDrive("DRWARedriveSetupPhase", token, ready, []byte{0, 0, 0, 3}),
		"another phase":                  sp238SDrive("DRWARedriveSetupPhase", token, []byte("DRWAQuiescenceAck"), shard2),
	} {
		refused(label, input)
	}
	again, left, err := drivers.Drive(sp238SDrive("DRWARedriveSetupPhase", token, ready, shard2), 1000)
	require.NoError(t, err)
	redriven := sp232Transfers(again)
	require.Len(t, redriven, 1)
	require.Equal(t, calls[2].Data, redriven[0].Data)
	require.Equal(t, uint64(1000)-100-redriven[0].GasLimit, left)

	// The callbacks.
	callback := func(shard uint32, data ...[]byte) *vmcommon.ContractCallInput {
		return sp237Callback(shard, &vmcommon.VMOutput{GasRemaining: 500, ReturnData: data})
	}
	epoch := []byte{0, 0, 0, 0, 0, 0, 0, 1}
	completion, err := drivers.Outcome(callback(2, []byte("DRWASetupPhase"), token, epoch, ready))
	require.NoError(t, err)
	require.Equal(t, uint64(30), completion, "the retained completion entry")
	refused("a shard that answered is not redriven", sp238SDrive("DRWARedriveSetupPhase", token, ready, shard2))
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"no input":                                nil,
		"the registry delta's callback":           callback(1, token, epoch),
		"the bootstrap state's callback":          callback(1, []byte("DRWABootstrapState"), token),
		"an unknown name":                         callback(1, []byte("DRWAOther"), token, epoch, ready),
		"a seal callback while in SETUP":          callback(1, []byte("DRWALifecycleSeal"), token, epoch, []byte("SETUP_SEALED")),
		"a setup phase callback of another phase": callback(1, []byte("DRWASetupPhase"), token, epoch, []byte("DRWAQuiescenceAck")),
		"one argument":                            {VMInput: vmcommon.VMInput{Arguments: [][]byte{{0}}}},
	} {
		w.refused(label, func() error { _, e := drivers.Outcome(input); return e })
	}

	// Behind the seal (the transition itself is the lease operation's; the
	// record is planted and the seal replicated as that operation does): the
	// seal is sent again to one shard under its phase's binding, its callback
	// is applied, and after OPEN the open is sent again.
	qualRecordPut(t, w.meta.store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	sealed := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t))
	_, err = w.gate.Replicate(&vmcommon.VMOutput{}, token, 1, "SETUP_SEALED", sealed, 1000)
	require.NoError(t, err)
	again, _, err = drivers.Drive(sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 1}), 1000)
	require.NoError(t, err)
	redriven = sp232Transfers(again)
	require.Len(t, redriven, 1)
	// DEFECTS item 80 (Lane H, format only): the retained Destination entry
	// (40, this world's price) is the leg's last argument.
	require.Equal(t, "DRWALifecycleSeal@"+hexEncode(token)+"@0000000000000001@"+hexEncode([]byte("SETUP_SEALED"))+"@"+hexEncode(sealed)+"@"+hexEncode(sp280Limit(40)), string(redriven[0].Data))
	require.Contains(t, again.OutputAccounts, string(registryDeltaSystemAddress(1)))
	completion, err = drivers.Outcome(callback(1, []byte("DRWALifecycleSeal"), token, epoch, []byte("SETUP_SEALED")))
	require.NoError(t, err)
	require.Equal(t, uint64(30), completion)
	refused("a sealed shard that answered is not redriven", sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 1}))
	refused("a shard of three bytes", sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 1}))
	refused("three arguments", sp238SDrive("DRWARedriveLifecycleSeal", token, shard2, []byte{1}))
	refused("readiness is not opened behind the seal", open())

	qualRecordPut(t, w.meta.store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "OPEN"))
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	_, err = w.gate.Replicate(&vmcommon.VMOutput{}, token, 1, "OPEN", nil, 1000)
	require.NoError(t, err)
	again, _, err = drivers.Drive(sp238SDrive("DRWARedriveLifecycleSeal", token, shard2), 1000)
	require.NoError(t, err)
	// DEFECTS item 80 (Lane H, format only): the retained Destination entry
	// (40, this world's price) is the leg's last argument.
	require.Equal(t, "DRWALifecycleSeal@"+hexEncode(token)+"@0000000000000001@"+hexEncode([]byte("OPEN"))+"@"+hexEncode(sp280Limit(40)), string(sp232Transfers(again)[0].Data))
	refused("no setup phase is opened once the token is open", open())
	refused("nor quiescence", sp238SDrive("DRWAOpenSetupPhase", token, []byte("DRWAQuiescenceAck")))
}
