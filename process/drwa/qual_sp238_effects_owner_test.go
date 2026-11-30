package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38, deliverable 3: the metachain half of the acknowledged registration.
// Real store, the real registry registration and the real funding owner of
// SP2-79; the native creator is the fixture of the SP2-79 tests, here with the
// three results a regulated creation produces. The prices are test inputs.

const sp238Token = "TOKEN-abcdef"

type sp238Effects struct {
	*sp279Registry
	owner  *RegistrationEffectsOwner
	shards uint32
}

func (w *sp238Effects) build238() {
	var err error
	w.owner, err = NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: w.hasher, Block: w.block, Funding: w.funding, Gas: func() uint64 { return 77 }, Shards: w.shards,
		Limits: w.limits, RecordBytes: 4096})
	require.NoError(w.t, err)
}

func sp238New(t *testing.T, shards uint32) *sp238Effects {
	t.Helper()
	w := &sp238Effects{sp279Registry: sp279NewRegistry(t, shards), shards: shards}
	w.build238()
	require.NoError(t, w.registration.SetCarrierFunding(w.funding))
	require.NoError(t, w.registration.SetRegistrationEffects(w.owner))
	return w
}

// sp238Creator is a native creator whose results are the ones a regulated
// creation produces for every shard: set burn-for-all, set the type, unset
// burn-for-all, each sent as the native creator sends it, with no value and
// no gas.
func sp238Creator(token string, gasRemaining uint64, shards uint32, results bool) func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
	inner := sp279Creator(token, gasRemaining)
	return func(accounts state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		id, output, err := inner(accounts)
		if err != nil {
			return nil, nil, err
		}
		output.OutputAccounts = map[string]*vmcommon.OutputAccount{}
		if !results {
			return id, output, nil
		}
		index := uint32(0)
		for _, function := range []string{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll, core.ESDTSetTokenType, vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll} {
			for shard := uint32(0); shard < shards; shard++ {
				address := registryDeltaSystemAddress(shard)
				account := output.OutputAccounts[string(address)]
				if account == nil {
					account = &vmcommon.OutputAccount{Address: address, BalanceDelta: big.NewInt(0)}
					output.OutputAccounts[string(address)] = account
				}
				index++
				account.OutputTransfers = append(account.OutputTransfers, vmcommon.OutputTransfer{Index: index, Value: big.NewInt(0),
					Data: []byte(function + "@" + hexEncode([]byte(token))), SenderAddress: bytes.Clone(core.ESDTSCAddress)})
			}
		}
		return id, output, nil
	}
}

func (w *sp238Effects) register(token string, results bool) *vmcommon.VMOutput {
	w.t.Helper()
	require.NoError(w.t, w.registration.RegisterToken(sp238Creator(token, sp279Total(sp279Delta, w.shards), w.shards, results)))
	_, outputs, err := w.boundary.Commit()
	require.NoError(w.t, err)
	require.Len(w.t, outputs, 1)
	return outputs[0]
}

func (w *sp238Effects) transfers(output *vmcommon.VMOutput) int {
	total := 0
	for _, account := range output.OutputAccounts {
		total += len(account.OutputTransfers)
	}
	return total
}

func TestQualSP238RegistrationReleasesOnlyTheDeltaAndRecordsWhatItWithheld(t *testing.T) {
	const shards = uint32(3)
	w := sp238New(t, shards)
	output := w.register(sp238Token, true)
	deltas := sp279Deltas(t, output)
	require.Len(t, deltas, int(shards))
	require.Equal(t, int(shards), w.transfers(output), "the registration's only results are the deltas")
	for _, delta := range deltas {
		require.Equal(t, sp279Leg(sp279Delta), delta.GasLimit, "the funding owner names the gas, not the schedule entry")
	}

	ordinal, effects, err := w.owner.Withheld([]byte(sp238Token))
	require.NoError(t, err)
	require.Zero(t, ordinal)
	require.Len(t, effects, 9)
	// In the order the creator produced them, byte for byte.
	index := uint32(0)
	for _, function := range []string{vmcommon.BuiltInFunctionESDTSetBurnRoleForAll, core.ESDTSetTokenType, vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll} {
		for shard := uint32(0); shard < shards; shard++ {
			index++
			require.Equal(t, WithheldEffect{Destination: registryDeltaSystemAddress(shard), Transfer: vmcommon.OutputTransfer{Index: index,
				Data: []byte(function + "@" + hexEncode([]byte(sp238Token))), AsyncData: []byte{}, SenderAddress: bytes.Clone(core.ESDTSCAddress)}},
				effects[index-1])
		}
	}

	// Acknowledgements: the member is acknowledged only when every shard
	// answered; a repeated callback changes nothing.
	returned := sp279Delta.Success + sp279Delta.Completion
	acknowledged, err := w.owner.MemberAcknowledged([]byte(sp238Token))
	require.NoError(t, err)
	require.False(t, acknowledged)
	for i, shard := range []uint32{2, 0, 2, 1} {
		acknowledgment, result, ackErr := w.owner.Acknowledge(sp279Callback(sp238Token, 0, shard, returned))
		require.NoError(t, ackErr)
		require.Equal(t, shard, acknowledgment.Shard)
		require.Equal(t, i != 2, result.Applied, "the second callback of shard 2 applies nothing")
		acknowledged, err = w.owner.MemberAcknowledged([]byte(sp238Token))
		require.NoError(t, err)
		require.Equal(t, i == 3, acknowledged, "after callback %d", i)
	}
	// Nothing was ever sent on: the record is as it was withheld.
	_, after, err := w.owner.Withheld([]byte(sp238Token))
	require.NoError(t, err)
	require.Equal(t, effects, after)

	// Restart: a new owner over the reopened store gives the same answers.
	w.restart()
	w.build238()
	acknowledged, err = w.owner.MemberAcknowledged([]byte(sp238Token))
	require.NoError(t, err)
	require.True(t, acknowledged)
	_, after, err = w.owner.Withheld([]byte(sp238Token))
	require.NoError(t, err)
	require.Equal(t, effects, after)
}

// A member whose creator produced nothing else is recorded too: its ordinal is
// what the acknowledgement is checked against.
func TestQualSP238MemberWithoutCreatorResultsIsRecorded(t *testing.T) {
	const shards = uint32(3)
	w := sp238New(t, shards)
	// Two registrations in one block.
	for _, token := range []string{sp238Token, "OTHER-abcdef"} {
		require.NoError(t, w.registration.RegisterToken(sp238Creator(token, sp279Total(sp279Delta, shards), shards, false)))
	}
	_, outputs, err := w.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 2)
	for i, token := range []string{sp238Token, "OTHER-abcdef"} {
		require.Len(t, sp279Deltas(t, outputs[i]), int(shards))
		ordinal, effects, readErr := w.owner.Withheld([]byte(token))
		require.NoError(t, readErr)
		require.EqualValues(t, i, ordinal)
		require.Empty(t, effects)
	}
	// Each member is acknowledged under its own ordinal only.
	returned := sp279Delta.Success + sp279Delta.Completion
	w.unchanged("the first member's callback with the second's ordinal", nil, func() error {
		_, _, e := w.owner.Acknowledge(sp279Callback(sp238Token, 1, 0, returned))
		return e
	})
	_, _, err = w.owner.Acknowledge(sp279Callback("OTHER-abcdef", 1, 0, returned))
	require.NoError(t, err)
}

func TestQualSP238EffectsOwnerRefusals(t *testing.T) {
	const shards = uint32(3)
	w := sp238New(t, shards)
	w.register(sp238Token, true)
	returned := sp279Delta.Success + sp279Delta.Completion
	token := []byte(sp238Token)

	// Acknowledgements.
	other := sp279Callback(sp238Token, 0, 1, returned)
	other.CallerAddr = bytes.Repeat([]byte{9}, 32)
	refused := sp279Callback(sp238Token, 0, 1, returned)
	refused.Arguments[0] = []byte{byte(vmcommon.UserError)}
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"another ordinal than the member's":      sp279Callback(sp238Token, 1, 1, returned),
		"a token that was never registered":      sp279Callback("OTHER-abcdef", 0, 1, returned),
		"a shard the network does not have":      sp279Callback(sp238Token, 0, shards, returned),
		"a caller that is not a shard's address": other,
		"the callback of a refused delta":        refused,
		"less gas than the retained completion":  sp279Callback(sp238Token, 0, 1, sp279Delta.Completion-1),
	} {
		w.unchanged(label, nil, func() error { _, _, err := w.owner.Acknowledge(input); return err })
	}
	acknowledged, err := w.owner.MemberAcknowledged(token)
	require.NoError(t, err)
	require.False(t, acknowledged)

	// Reads of what the owner does not hold are errors, never "not yet".
	_, err = w.owner.MemberAcknowledged([]byte("OTHER-abcdef"))
	require.ErrorIs(t, err, ErrRegistrationEffects)
	_, err = w.owner.MemberAcknowledged([]byte("not a token"))
	require.ErrorIs(t, err, ErrRegistrationEffects)
	_, _, err = w.owner.Withheld(append(bytes.Clone(token), 1))
	require.ErrorIs(t, err, ErrRegistrationEffects)

	// Withholding.
	plain := WithheldEffect{Destination: registryDeltaSystemAddress(0), Transfer: vmcommon.OutputTransfer{Index: 1, Value: big.NewInt(0),
		Data: []byte("x"), SenderAddress: bytes.Clone(core.ESDTSCAddress)}}
	alter := func(change func(*WithheldEffect)) []WithheldEffect {
		e := plain
		change(&e)
		return []WithheldEffect{e}
	}
	fresh := []byte("FRESH-abcdef")
	for label, run := range map[string]func() error{
		"a second record for the same token": func() error { return w.owner.Withhold(w.store, token, 0, nil) },
		"another store than the owner's":     func() error { return w.owner.Withhold(qualRegistrationStore(t, 0), fresh, 1, nil) },
		"not a token identifier":             func() error { return w.owner.Withhold(w.store, []byte("x"), 1, nil) },
		"a result that carries gas": func() error {
			return w.owner.Withhold(w.store, fresh, 1, alter(func(e *WithheldEffect) { e.Transfer.GasLimit = 1 }))
		},
		"a result that carries locked gas": func() error {
			return w.owner.Withhold(w.store, fresh, 1, alter(func(e *WithheldEffect) { e.Transfer.GasLocked = 1 }))
		},
		"a result that carries value": func() error {
			return w.owner.Withhold(w.store, fresh, 1, alter(func(e *WithheldEffect) { e.Transfer.Value = big.NewInt(1) }))
		},
		"a result without a value field": func() error {
			return w.owner.Withhold(w.store, fresh, 1, alter(func(e *WithheldEffect) { e.Transfer.Value = nil }))
		},
		"a result without data": func() error {
			return w.owner.Withhold(w.store, fresh, 1, alter(func(e *WithheldEffect) { e.Transfer.Data = nil }))
		},
		"a result to something that is not an address": func() error {
			return w.owner.Withhold(w.store, fresh, 1, alter(func(e *WithheldEffect) { e.Destination = []byte("short") }))
		},
		"a record beyond the admitted size": func() error {
			return w.owner.Withhold(w.store, fresh, 1, alter(func(e *WithheldEffect) { e.Transfer.Data = bytes.Repeat([]byte{1}, 5000) }))
		},
	} {
		w.unchanged(label, nil, run)
	}

	// Redrive: only a shard that has not acknowledged.
	_, _, err = w.owner.Acknowledge(sp279Callback(sp238Token, 0, 1, returned))
	require.NoError(t, err)
	_, err = w.store.Commit()
	require.NoError(t, err)
	w.unchanged("redrive of a shard that acknowledged", nil, func() error {
		_, e := w.owner.Redrive(&vmcommon.VMOutput{}, token, 1, 1<<30)
		return e
	})
	w.unchanged("redrive of a token the owner does not hold", nil, func() error {
		_, e := w.owner.Redrive(&vmcommon.VMOutput{}, []byte("OTHER-abcdef"), 0, 1<<30)
		return e
	})
	output := &vmcommon.VMOutput{}
	_, err = w.owner.Redrive(output, token, 0, 1<<30)
	require.NoError(t, err)
	require.Len(t, sp279Deltas(t, output), 1)

	// Construction.
	good := w.owner.args
	for label, change := range map[string]func(*ArgsRegistrationEffects){
		"no block source":                  func(a *ArgsRegistrationEffects) { a.Block = nil },
		"no funding owner":                 func(a *ArgsRegistrationEffects) { a.Funding = nil },
		"no gas source":                    func(a *ArgsRegistrationEffects) { a.Gas = nil },
		"more shards than legs":            func(a *ArgsRegistrationEffects) { a.Shards = maxCarrierLegs + 1 },
		"no record limit":                  func(a *ArgsRegistrationEffects) { a.Limits.Records = 0 },
		"no retained-bytes limit":          func(a *ArgsRegistrationEffects) { a.Limits.RetainedBytes = 0 },
		"no per-epoch limit":               func(a *ArgsRegistrationEffects) { a.Limits.NewRecordsPerEpoch = 0 },
		"no record size":                   func(a *ArgsRegistrationEffects) { a.RecordBytes = 0 },
		"a funding owner of another store": func(a *ArgsRegistrationEffects) { a.Accounts = qualRegistrationStore(t, 0) },
	} {
		args := good
		change(&args)
		owner, constructErr := NewRegistrationEffectsOwner(args)
		require.Error(t, constructErr, label)
		require.Nil(t, owner, label)
	}
	// An owner of a node without execution shards is constructed and refuses.
	none := good
	none.Shards = 0
	shardless, err := NewRegistrationEffectsOwner(none)
	require.NoError(t, err)
	w.unchanged("a callback on a node without shards", nil, func() error {
		_, _, e := shardless.Acknowledge(sp279Callback(sp238Token, 0, 0, returned))
		return e
	})
	_, err = shardless.MemberAcknowledged(token)
	require.ErrorIs(t, err, ErrRegistrationEffects)
	w.unchanged("a redrive on a node without shards", nil, func() error {
		_, e := shardless.Redrive(&vmcommon.VMOutput{}, token, 0, 1<<30)
		return e
	})
	require.False(t, w.owner.IsInterfaceNil())
	require.True(t, (*RegistrationEffectsOwner)(nil).IsInterfaceNil())
	require.EqualValues(t, 77, w.owner.AcknowledgmentGas())
}

// The metachain classification owner hands the effects owner to the open
// candidate and to every later one, and the candidate reads a shard's
// acknowledgement through it (vm.DRWARegistryAcknowledger).
func TestQualSP238CandidateReadsAcknowledgementsThroughTheInstalledOwner(t *testing.T) {
	const shards = uint32(3)
	f := qualSP225NewMeta(t, true)
	f.owner.coordinator = &testscommon.ShardsCoordinatorMock{NoShards: shards, CurrentShard: core.MetachainShardId}
	w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{RegistryDeltaCarrierClass: sp279Delta})
	account, err := f.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(sp223BudgetKey), qualRegistryValue(t, w.store, sp223BudgetKey)))
	// Fixture completion (owner decisions 105, 115) and 117: the withdrawals' count, written by
	// genesis beside the budget record.
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(scopedAdmissionPrefix+"exempt"), qualRegistryValue(t, w.store, scopedAdmissionPrefix+"exempt")))
	require.NoError(t, f.user.SaveAccount(account))
	f.commit(t)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: f.user, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher,
		Block: w.block, Prices: w.prices, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: f.user, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: w.hasher, Block: w.block, Funding: funding, Gas: func() uint64 { return 0 }, Shards: shards, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	returned := sp279Delta.Success + sp279Delta.Completion

	require.NoError(t, f.owner.BeginExecution())
	// A candidate without the metachain half reads no acknowledgement.
	_, err = f.owner.current.AcknowledgeDRWARegistryDelta(f.user, sp279Callback(sp238Token, 0, 0, returned))
	require.ErrorIs(t, err, ErrInvalidRegistryAcknowledgment)

	require.ErrorIs(t, f.owner.SetRegistrationEffects(nil), ErrInvalidRegistryRegistration)
	require.NoError(t, f.owner.SetRegistrationCarrierFunding(funding))
	require.NoError(t, f.owner.SetRegistrationEffects(effects))
	require.ErrorIs(t, f.owner.SetRegistrationEffects(effects), ErrInvalidRegistryRegistration, "installed once")
	require.Same(t, effects, f.owner.current.writer.effects, "the open candidate")

	require.NoError(t, f.owner.current.RegisterToken(sp238Creator(sp238Token, sp279Total(sp279Delta, shards), shards, true)))
	f.commit(t)
	require.NoError(t, f.owner.BeginExecution())
	require.Same(t, effects, f.owner.current.writer.effects, "every later candidate")
	ordinal, withheld, err := effects.Withheld([]byte(sp238Token))
	require.NoError(t, err)
	require.Len(t, withheld, 9)

	candidate := f.owner.current
	_, err = candidate.AcknowledgeDRWARegistryDelta(w.store, sp279Callback(sp238Token, ordinal, 0, returned))
	require.ErrorIs(t, err, errInvalidMetaContext, "another store than the candidate's")
	_, err = (*registrationCandidate)(nil).AcknowledgeDRWARegistryDelta(f.user, sp279Callback(sp238Token, ordinal, 0, returned))
	require.ErrorIs(t, err, errInvalidMetaContext)
	_, err = candidate.AcknowledgeDRWARegistryDelta(f.user, sp279Callback(sp238Token, ordinal+1, 0, returned))
	require.ErrorIs(t, err, ErrRegistrationEffects, "another ordinal")
	for shard := uint32(0); shard < shards; shard++ {
		completion, ackErr := candidate.AcknowledgeDRWARegistryDelta(f.user, sp279Callback(sp238Token, ordinal, shard, returned))
		require.NoError(t, ackErr)
		require.Equal(t, sp279Delta.Completion, completion)
	}
	completion, err := candidate.AcknowledgeDRWARegistryDelta(f.user, sp279Callback(sp238Token, ordinal, 1, returned))
	require.NoError(t, err)
	require.Zero(t, completion, "a repeated acknowledgement costs nothing")
	acknowledged, err := effects.MemberAcknowledged([]byte(sp238Token))
	require.NoError(t, err)
	require.True(t, acknowledged)

	// The driver operations: offered by a candidate only when installed, and
	// run on the candidate's own store.
	require.False(t, candidate.IsDRWARegistrationDriver(RegistryDeltaRedriveFunctionName))
	_, _, err = candidate.DriveDRWARegistration(f.user, sp238Call(RegistryDeltaRedriveFunctionName, []byte(sp238Token), sp238Index(0)), 1<<20)
	require.ErrorIs(t, err, errInvalidMetaContext, "no drivers installed")
	other := sp238DriversNew(t)
	drivers, err := NewRegistrationDrivers(ArgsRegistrationDrivers{Members: effects, Readiness: other.readiness, Effects: other.effects,
		Families: other.families})
	require.NoError(t, err)
	require.ErrorIs(t, f.owner.SetRegistrationDrivers(nil), ErrInvalidRegistryRegistration)
	require.NoError(t, f.owner.SetRegistrationDrivers(drivers))
	require.ErrorIs(t, f.owner.SetRegistrationDrivers(drivers), ErrInvalidRegistryRegistration, "installed once")
	require.True(t, candidate.IsDRWARegistrationDriver(RegistryDeltaRedriveFunctionName), "the open candidate")
	require.False(t, candidate.IsDRWARegistrationDriver("issue"))
	require.False(t, (*registrationCandidate)(nil).IsDRWARegistrationDriver(RegistryDeltaRedriveFunctionName))
	_, _, err = candidate.DriveDRWARegistration(w.store, sp238Call(RegistryDeltaRedriveFunctionName, []byte(sp238Token), sp238Index(0)), 1<<20)
	require.ErrorIs(t, err, errInvalidMetaContext, "another store than the candidate's")
	_, _, err = candidate.DriveDRWARegistration(f.user, sp238Call(RegistryDeltaRedriveFunctionName, []byte(sp238Token), sp238Index(0)), 1<<20)
	require.ErrorIs(t, err, ErrRegistrationDriver, "every shard acknowledged: nothing to send again")
	f.commit(t)
	require.NoError(t, f.owner.BeginExecution())
	require.True(t, f.owner.current.IsDRWARegistrationDriver(RegistrationReadinessFunctionName), "every later candidate")
}
