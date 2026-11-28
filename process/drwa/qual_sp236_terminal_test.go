package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// F02 on the creator's shard: the leg of the protected terminal stop is the
// native ESDTUnSetRole of the create role, which SP2-32 already admits. After
// it the creator creates nothing. What the stop does not do is shown too: the
// latest-nonce item stays, and the other supply roles are untouched, so added
// quantity is still possible until those roles are revoked by their own legs
// (E.13.3: "Stopping new collection-item creation must not be presented as
// proof that every other supply-increase permission is disabled").
func TestQualSP236TerminalStopLegOnTheCreatorsShard(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp236New(t, family)
			unique := uniqueNonceFamily(family)
			quantity := byte(2)
			if unique {
				quantity = 1
			}
			for i := 0; i < 3; i++ {
				w.applied(w.create([]byte{quantity}))
			}
			creator := bytes.Clone(w.origin)
			others := []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}
			hash := func(roles ...string) []byte {
				return w.meta.stateHash(creator, w.rolesKey(), sp236RolesItem(roles...), w.nonceKey(), []byte{3})
			}
			record := w.supplyRecord()
			id, legs := w.meta.open(AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: w.meta.hash("terminal stop"),
				TokenID: bytes.Clone(w.token), TokenType: []byte(sp236TypeNames[family]), Binding: "CURRENT_CEB", Epoch: 2,
				Payload: sp232Payload(core.BuiltInFunctionUnSetESDTRole, w.token, []byte(core.ESDTRoleNFTCreate)),
				Legs: []AdminEffectLeg{{Shard: w.shard, Target: creator,
					Predecessor: hash(append([]string{core.ESDTRoleNFTCreate}, others...)...), Result: hash(others...)}}})
			_, err := w.deliver(legs[0])
			require.NoError(t, err)
			require.NotEmpty(t, w.read(t, w.meta.appliedKey(id, 0)))
			require.Equal(t, others, w.rolesOf(creator))
			require.Equal(t, []byte{3}, w.item(creator, w.nonceKey()), "the stop leaves the creator counter where it was")
			require.Equal(t, record, w.supplyRecord(), "and the supply record")
			w.refresh(t)

			err = w.unchanged("creation after the stop", func() error { return w.supplyAt(w.create([]byte{1})) })
			require.ErrorContains(t, err, "action is not allowed")
			require.Nil(t, w.leaf(4))
			if !unique {
				// Not a creation privilege: still held, still usable.
				w.applied(w.add([]byte{1}, []byte{1}))
				w.totals(7, 7)
			}
			w.applied(w.burn([]byte{2}, []byte{1}))

			// The stop is no replacement: a creator transfer opened afterwards
			// finds no creator on the shard and is refused.
			// The leg asserts the true states (the recorded origin without the
			// create role), so only the leg's own check of the role refuses it:
			// a transfer from a holder of nothing would conjure the role.
			after := w.handover(creator, w.successor, "transfer after the stop")
			counter, current := w.item(creator, w.nonceKey()), w.supplyRecord()
			after.Legs[0].Predecessor = w.state(creator, w.rolesOf(creator), counter, w.successor, nil, nil, current)
			after.Legs[0].Result = w.state(creator, w.rolesOf(creator), nil, w.successor, []string{core.ESDTRoleNFTCreate}, counter,
				bytes.Replace(current, creator, w.successor, 1))
			_, transfer := w.meta.open(after)
			_ = w.refusedLeg("a creator transfer after the stop", transfer[0])
			require.Empty(t, w.rolesOf(w.successor))
		})
	}
}

// The supply-origin owner alone: what it reads, what it refuses, and that a
// replacement writes back every other byte of the record.
func TestQualSP236SupplyOriginOwner(t *testing.T) {
	w := sp236New(t, core.MetaFungible)
	for i := 0; i < 2; i++ {
		w.applied(w.create([]byte{4}))
	}
	creator := bytes.Clone(w.origin)
	key, record, err := w.supply.SupplyOriginRecord(w.token)
	require.NoError(t, err)
	supplyKey, _ := qualSetupKeys()
	require.Equal(t, supplyKey, key)
	require.Equal(t, w.supplyRecord(), record)
	require.False(t, w.supply.IsInterfaceNil())
	require.True(t, (*SupplyOriginOwner)(nil).IsInterfaceNil())

	elsewhere := bytes.Clone(w.successor)
	for elsewhere[len(elsewhere)-1]++; w.args.ShardCoordinator.ComputeId(elsewhere) == w.shard; elsewhere[len(elsewhere)-1]++ {
	}
	replace := func(owner *SupplyOriginOwner, token, current, successor []byte) func() error {
		return func() error {
			return w.owner.Execute(func() (*vmcommon.VMOutput, error) { return nil, owner.ReplaceSupplyOrigin(token, current, successor) })
		}
	}
	for name, run := range map[string]func() error{
		"the named current origin is not the recorded one": replace(w.supply, w.token, w.successor, w.localAddress(0x55)),
		"the successor is the current origin":              replace(w.supply, w.token, creator, creator),
		"the successor is on another shard":                replace(w.supply, w.token, creator, elsewhere),
		"the successor is not an address":                  replace(w.supply, w.token, creator, []byte("short")),
		"a token without a supply record on this shard":    replace(w.supply, []byte("OTHER-abcdef"), creator, w.successor),
		"not a token identifier":                           replace(w.supply, append(bytes.Clone(w.token), 1), creator, w.successor),
	} {
		_ = w.unchanged(name, run)
	}
	_, _, err = w.supply.SupplyOriginRecord([]byte("OTHER-abcdef"))
	require.ErrorIs(t, err, ErrSupplyOrigin)

	// An owner of another shard does not accept this shard's record.
	foreign, err := NewSupplyOriginOwner(ArgsSupplyOriginOwner{Accounts: w.db, Marshaller: w.args.Marshalizer, Hasher: w.meta.meta.hasher,
		Shard: (w.shard + 1) % 3, ShardOf: w.args.ShardCoordinator.ComputeId, RecordBytes: 4096, AmountBytes: 32})
	require.NoError(t, err)
	_, _, err = foreign.SupplyOriginRecord(w.token)
	require.ErrorIs(t, err, ErrSupplyOrigin)

	// Construction.
	good := ArgsSupplyOriginOwner{Accounts: w.db, Marshaller: w.args.Marshalizer, Hasher: w.meta.meta.hasher, Shard: w.shard,
		ShardOf: w.args.ShardCoordinator.ComputeId, RecordBytes: 4096, AmountBytes: 32}
	for name, change := range map[string]func(*ArgsSupplyOriginOwner){
		"no store":            func(a *ArgsSupplyOriginOwner) { a.Accounts = nil },
		"no shard rule":       func(a *ArgsSupplyOriginOwner) { a.ShardOf = nil },
		"the metachain":       func(a *ArgsSupplyOriginOwner) { a.Shard = core.MetachainShardId },
		"no marshaller":       func(a *ArgsSupplyOriginOwner) { a.Marshaller = nil },
		"no record bound":     func(a *ArgsSupplyOriginOwner) { a.RecordBytes = 0 },
		"no amount width":     func(a *ArgsSupplyOriginOwner) { a.AmountBytes = 0 },
		"amount above record": func(a *ArgsSupplyOriginOwner) { a.AmountBytes = 8192 },
	} {
		args := good
		change(&args)
		owner, constructErr := NewSupplyOriginOwner(args)
		require.Error(t, constructErr, name)
		require.Nil(t, owner, name)
	}

	// The replacement: exactly the origin changes, leaves included.
	before := w.recordsSupply(t)
	leaves := []*nonceSupply{w.leaf(1), w.leaf(2)}
	require.NoError(t, replace(w.supply, w.token, creator, w.successor)())
	require.Equal(t, bytes.Replace(record, creator, w.successor, 1), w.supplyRecord())
	w.refresh(t)
	after := w.recordsSupply(t)
	require.Equal(t, w.successor, after.origin)
	require.Equal(t, before.accounting, after.accounting)
	require.Equal(t, before.nonceRoot, after.nonceRoot)
	require.Equal(t, leaves, []*nonceSupply{w.leaf(1), w.leaf(2)})
	_ = w.unchanged("the same replacement again", replace(w.supply, w.token, creator, w.successor))

	// A fungible token has no creator: its record's origin is not replaced here.
	fungible := sp235New(t, core.Fungible)
	fungible.begin(t)
	var db *state.AccountsDB = fungible.db
	owner, err := NewSupplyOriginOwner(ArgsSupplyOriginOwner{Accounts: db, Marshaller: fungible.args.Marshalizer, Hasher: w.meta.meta.hasher,
		Shard: fungible.args.ShardCoordinator.SelfId(), ShardOf: fungible.args.ShardCoordinator.ComputeId, RecordBytes: 4096, AmountBytes: 32})
	require.NoError(t, err)
	_, _, err = owner.SupplyOriginRecord(fungible.token)
	require.NoError(t, err)
	require.ErrorIs(t, owner.ReplaceSupplyOrigin(fungible.token, fungible.origin, fungible.holder()), ErrSupplyOrigin)
}

// Restart: the handover is committed, the store reopened and every owner
// built again over it. The applied leg is still applied, a duplicate changes
// nothing, and the successor continues the sequence.
func TestQualSP236HandoverSurvivesRestart(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, old := sp236Ready(t, family)
			id, legs := w.meta.open(w.handover(old, w.successor, "handover"))
			_, err := w.deliver(legs[0])
			require.NoError(t, err)
			applied := w.read(t, w.meta.appliedKey(id, 0))
			record := w.supplyRecord()
			roots, _, err := w.owner.Commit()
			require.NoError(t, err)

			w.db = qualReopenSupplyAccounts(t, w.setup, roots[0], nil)
			w.args.Accounts = w.db
			w.become(w.successor)
			w.begin(t)
			w.install()
			require.Equal(t, applied, w.read(t, w.meta.appliedKey(id, 0)))
			require.Equal(t, record, w.supplyRecord())
			require.Equal(t, []string{core.ESDTRoleNFTCreate}, w.rolesOf(w.successor))
			require.Equal(t, []byte{3}, w.item(w.successor, w.nonceKey()))
			root, err := w.db.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			_, err = w.deliver(legs[0])
			require.NoError(t, err)
			again, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, again)
			require.Equal(t, [][]byte{{4}}, w.applied(w.create([]byte{1})).ReturnData)
			w.totals(4, 4)
		})
	}
}
