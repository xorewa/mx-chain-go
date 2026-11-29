package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The driver operations, as any account's direct call: the bootstrap state
// is replicated to the three shards by DRWAReplicateBootstrapState, each
// shard applies its call, a shard is credited by DRWAAcknowledgePhase from
// the evidence of both of its items, and the phase can complete. The
// replication cannot be driven twice; a shard whose outcome has not arrived
// is served again by DRWARedriveBootstrapState with the same call; and every
// call that is not the exact operation is refused with nothing produced.
func TestQualSP238PhaseDriverOperations(t *testing.T) {
	c := sp238ChainNew(t)
	total := sp279Total(sp238BootstrapPrice, 3)
	require.NoError(t, c.records.create(c.tr))
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
	require.NoError(t, err)
	require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
	_, err = NewPhaseDrivers(nil, c.presenter)
	require.ErrorIs(t, err, ErrPhaseDriver)
	_, err = NewPhaseDrivers(c.origin, nil)
	require.ErrorIs(t, err, ErrPhaseDriver)
	d, err := NewPhaseDrivers(c.origin, c.presenter)
	require.NoError(t, err)
	require.NoError(t, d.SetHeaderTimeSource(sp238HIssued{}))
	require.False(t, d.IsInterfaceNil())
	// The phase acknowledgement has no price yet: the operation is refused,
	// whatever it carries. A price is set once and is never zero.
	require.False(t, d.AcknowledgesPhases())
	_, _, err = d.Drive(sp238Call(PhaseAcknowledgeFunctionName, []byte(ConvergenceFamilyBootstrap), []byte(bootstrapReadinessPhase), c.token,
		sp238Index(0), []byte("h"), []byte("e")), 1<<20)
	require.ErrorIs(t, err, ErrPhaseDriver)
	require.ErrorIs(t, d.SetAcknowledgePrice(0), ErrPhaseDriver)
	require.NoError(t, d.SetAcknowledgePrice(sp238AcknowledgePrice))
	require.ErrorIs(t, d.SetAcknowledgePrice(sp238AcknowledgePrice), ErrPhaseDriver, "once")
	require.True(t, d.AcknowledgesPhases())
	var none *PhaseDrivers
	require.ErrorIs(t, none.SetAcknowledgePrice(1), ErrPhaseDriver)
	require.False(t, none.AcknowledgesPhases())
	c.phaseDrivers = d
	for _, name := range []string{BootstrapStateReplicateFunctionName, BootstrapStateRedriveFunctionName, PhaseAcknowledgeFunctionName} {
		require.True(t, IsPhaseDriver(name))
		require.False(t, IsRegistrationDriver(name), "no name is also a registration driver's")
	}
	require.False(t, IsPhaseDriver(BootstrapStateFunctionName), "the shard's function is not a driver operation")

	// Before the shards' native state is ready the replication is refused.
	_, _, err = d.Drive(sp238Call(BootstrapStateReplicateFunctionName, c.token), total)
	require.ErrorIs(t, err, ErrPhaseDriver)
	require.NoError(t, c.meta.store.RevertToSnapshot(0))
	c.ready()
	_, err = c.meta.store.Commit()
	require.NoError(t, err)

	// Not the exact operation.
	refusals := map[string]*vmcommon.ContractCallInput{
		"no call":                               nil,
		"an unknown function":                   sp238Call("DRWASomethingElse", c.token),
		"replicate, no token":                   sp238Call(BootstrapStateReplicateFunctionName),
		"replicate, two fields":                 sp238Call(BootstrapStateReplicateFunctionName, c.token, []byte{1}),
		"replicate, other token":                sp238Call(BootstrapStateReplicateFunctionName, []byte("OTHER-abcdef")),
		"redrive, no shard":                     sp238Call(BootstrapStateRedriveFunctionName, c.token),
		"redrive, short shard":                  sp238Call(BootstrapStateRedriveFunctionName, c.token, []byte{0}),
		"redrive before any replication":        sp238Call(BootstrapStateRedriveFunctionName, c.token, sp238Index(0)),
		"acknowledge, five fields":              sp238Call(PhaseAcknowledgeFunctionName, []byte(ConvergenceFamilyBootstrap), []byte(bootstrapReadinessPhase), c.token, sp238Index(0), []byte("h")),
		"acknowledge, short shard":              sp238Call(PhaseAcknowledgeFunctionName, []byte(ConvergenceFamilyBootstrap), []byte(bootstrapReadinessPhase), c.token, []byte{0}, []byte("h"), []byte("e")),
		"acknowledge, a phase without a source": sp238Call(PhaseAcknowledgeFunctionName, []byte(ConvergenceFamilyBootstrap), []byte("OTHER_PHASE"), c.token, sp238Index(0), []byte("h"), []byte("e")),
		"acknowledge, no evidence":              sp238Call(PhaseAcknowledgeFunctionName, []byte(ConvergenceFamilyBootstrap), []byte(bootstrapReadinessPhase), c.token, sp238Index(0), []byte("h"), []byte("e")),
	}
	value := sp238Call(BootstrapStateReplicateFunctionName, c.token)
	value.CallValue = big.NewInt(1)
	refusals["a call with value"] = value
	callback := sp238Call(BootstrapStateReplicateFunctionName, c.token)
	callback.CallType = vmData.AsynchronousCallBack
	refusals["not a direct call"] = callback
	elsewhere := sp238Call(BootstrapStateReplicateFunctionName, c.token)
	elsewhere.RecipientAddr = core.SystemAccountAddress
	refusals["another recipient"] = elsewhere
	transfer := sp238Call(BootstrapStateReplicateFunctionName, c.token)
	transfer.ESDTTransfers = []*vmcommon.ESDTTransfer{{}}
	refusals["a call with a token transfer"] = transfer
	root := c.meta.root()
	for label, input := range refusals {
		output, remaining, driveErr := d.Drive(input, total)
		require.ErrorIs(t, driveErr, ErrPhaseDriver, label)
		require.Nil(t, output, label)
		require.Zero(t, remaining, label)
	}
	// A refused call's writes are the native processor's to revert: here the
	// journal is reverted by hand and the root is the one before.
	require.NoError(t, c.meta.store.RevertToSnapshot(0))
	require.Equal(t, root, c.meta.root())

	// Without the whole fan-out's gas nothing is sent.
	_, _, err = d.Drive(sp238Call(BootstrapStateReplicateFunctionName, c.token), total-1)
	require.ErrorIs(t, err, ErrPhaseDriver)
	require.NoError(t, c.meta.store.RevertToSnapshot(0))

	// The replication.
	output, remaining, err := d.Drive(sp238Call(BootstrapStateReplicateFunctionName, c.token), total+7)
	require.NoError(t, err)
	require.Equal(t, uint64(7), remaining)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	_, _, err = d.Drive(sp238Call(BootstrapStateReplicateFunctionName, c.token), total)
	require.ErrorIs(t, err, ErrPhaseDriver, "a token's state is replicated once")
	require.NoError(t, c.meta.store.RevertToSnapshot(0))

	// Shards 0 and 1 apply; shard 2's call is lost and driven again: the
	// same call, to that shard only.
	again, _, err := d.Drive(sp238Call(BootstrapStateRedriveFunctionName, c.token, sp238Index(2)), total)
	require.NoError(t, err)
	redriven := sp232Transfers(again)
	require.Len(t, redriven, 1)
	require.Equal(t, legs[2].Data, redriven[0].Data)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	_, _, err = d.Drive(sp238Call(BootstrapStateRedriveFunctionName, c.token, sp238Index(3)), total)
	require.ErrorIs(t, err, ErrPhaseDriver, "a shard the network does not have")
	require.NoError(t, c.meta.store.RevertToSnapshot(0))
	for shard := uint32(0); shard < 3; shard++ {
		s := c.shards[shard]
		if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
			qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
		}
		leg := legs[shard]
		if shard == 2 {
			leg = redriven[0]
		}
		require.NoError(t, c.deliver(shard, leg))
		s.settle()
	}
	// The presentations, as driver calls.
	for shard := uint32(0); shard < 3; shard++ {
		require.NoError(t, c.present(shard), "shard %d", shard)
		_, err = c.meta.store.Commit()
		require.NoError(t, err)
	}
	status, credited := c.status()
	require.Equal(t, "PENDING", status)
	require.Equal(t, 3, credited)
	require.NoError(t, c.records.complete(c.tr))
}

// sp238AcknowledgePrice is the price of one phase acknowledgement in the
// drivers of these tests. A test value: no document or decision fixes one.
const sp238AcknowledgePrice = uint64(700)

// The phase acknowledgement charges its price and needs it: a call with less
// gas than the price verifies nothing and credits no shard; with the price it
// credits the shard and keeps the price; the same acknowledgement again is
// charged again and changes nothing.
func TestQualSP238PhaseAcknowledgementChargesItsPrice(t *testing.T) {
	c := sp238ChainNew(t)
	require.NoError(t, c.records.create(c.tr))
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	c.ready()
	output := &vmcommon.VMOutput{}
	_, err = c.origin.Replicate(output, c.token, sp279Total(sp238BootstrapPrice, 3))
	require.NoError(t, err)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
	require.NoError(t, err)
	require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
	d, err := NewPhaseDrivers(c.origin, c.presenter)
	require.NoError(t, err)
	require.NoError(t, d.SetHeaderTimeSource(sp238HIssued{}))
	require.NoError(t, d.SetAcknowledgePrice(sp238AcknowledgePrice))
	s := c.shards[1]
	if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
		qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
	}
	require.NoError(t, c.deliver(1, output.OutputAccounts[string(registryDeltaSystemAddress(1))].OutputTransfers[0]))
	s.settle()
	arguments := (&sp238Joined{chain: c}).presentation(t, 1)
	_, credited := c.status()
	require.Zero(t, credited)
	for _, gas := range []uint64{0, 1, sp238AcknowledgePrice - 1} {
		produced, remaining, driveErr := d.Drive(sp238Call(PhaseAcknowledgeFunctionName, arguments...), gas)
		require.ErrorIs(t, driveErr, ErrPhaseDriver, "gas %d", gas)
		require.Nil(t, produced)
		require.Zero(t, remaining)
		_, credited = c.status()
		require.Zero(t, credited, "gas %d", gas)
	}
	_, remaining, err := d.Drive(sp238Call(PhaseAcknowledgeFunctionName, arguments...), sp238AcknowledgePrice)
	require.NoError(t, err)
	require.Zero(t, remaining, "exactly the price")
	_, credited = c.status()
	require.Equal(t, 1, credited)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	root := c.meta.root()
	_, remaining, err = d.Drive(sp238Call(PhaseAcknowledgeFunctionName, arguments...), sp238AcknowledgePrice+11)
	require.NoError(t, err)
	require.Equal(t, uint64(11), remaining, "the same acknowledgement again is charged again")
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, c.meta.root(), "and changes nothing")
}
