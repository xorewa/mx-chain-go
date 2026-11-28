package drwa

import (
	"bytes"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// E.13.5, second and third bullets, on the creator's shard: what is refused
// and what a failure at each boundary leaves. Every refusal leaves the store,
// the journal and both DRWA records as they were, and the creator can still be
// replaced by the proper leg afterwards.

func sp236Ready(t *testing.T, family core.ESDTType) (*sp236World, []byte) {
	t.Helper()
	w := sp236New(t, family)
	for i := 0; i < 3; i++ {
		w.applied(w.create([]byte{1}))
	}
	return w, bytes.Clone(w.origin)
}

// localAddress returns an address of the world's shard with the given fill.
func (w *sp236World) localAddress(fill byte) []byte {
	address := bytes.Repeat([]byte{fill}, len(w.origin))
	address[len(address)-1] = w.origin[len(w.origin)-1]
	require.Equal(w.t, w.shard, w.args.ShardCoordinator.ComputeId(address))
	return address
}

func TestQualSP236HandoverRefusals(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, old := sp236Ready(t, family)
			open := func(name string, change func(*AdminEffectRequest)) vmcommon.OutputTransfer {
				request := w.handover(old, w.successor, name)
				if change != nil {
					change(&request)
				}
				_, legs := w.meta.open(request)
				require.Len(t, legs, 1, name)
				return legs[0]
			}
			to := func(successor []byte) func(*AdminEffectRequest) {
				return func(r *AdminEffectRequest) {
					r.Payload = sp232Payload(core.BuiltInFunctionESDTNFTCreateRoleTransfer, w.token, successor)
				}
			}
			contract := make([]byte, len(old))
			contract[len(contract)-1] = old[len(old)-1]
			elsewhere := bytes.Clone(w.successor)
			for elsewhere[len(elsewhere)-1]++; w.args.ShardCoordinator.ComputeId(elsewhere) == w.shard; elsewhere[len(elsewhere)-1]++ {
			}
			other := w.localAddress(0x33)
			account, err := w.db.LoadAccount(other)
			require.NoError(t, err)
			require.NoError(t, w.db.SaveAccount(account))
			_, err = w.db.Commit()
			require.NoError(t, err)

			// The successor.
			for name, successor := range map[string][]byte{
				"successor on another shard":      elsewhere,
				"successor is a contract address": contract,
				"successor is the system account": core.SystemAccountAddress,
				"successor is the creator":        old,
				"successor is not an address":     []byte("short"),
			} {
				_ = w.refusedLeg(name, open(name, to(successor)))
			}
			// The creator named by the leg.
			_ = w.refusedLeg("the target does not hold the create role", open("not the creator", func(r *AdminEffectRequest) {
				r.Legs[0].Target = other
			}))
			// The token and its family.
			_ = w.refusedLeg("a fungible envelope", open("fungible", func(r *AdminEffectRequest) { r.TokenType = []byte(core.FungibleESDT) }))
			another := core.SemiFungibleESDT
			if family == core.SemiFungible {
				another = core.MetaESDT
			}
			_ = w.refusedLeg("the envelope names another family", open("family", func(r *AdminEffectRequest) { r.TokenType = []byte(another) }))
			_ = w.refusedLeg("a third argument", open("arguments", func(r *AdminEffectRequest) {
				r.Payload = sp232Payload(core.BuiltInFunctionESDTNFTCreateRoleTransfer, w.token, w.successor, []byte{1})
			}))
			// The states the leg asserts.
			_ = w.refusedLeg("another predecessor state", open("predecessor", func(r *AdminEffectRequest) { r.Legs[0].Predecessor = w.meta.hash("x") }))
			_ = w.refusedLeg("another result state", open("result", func(r *AdminEffectRequest) { r.Legs[0].Result = w.meta.hash("y") }))

			// The shard's own dependencies.
			proper := open("proper", nil)
			w.binding.err = errSP232
			_ = w.refusedLeg("the binding in force does not admit it", proper)
			w.binding.err = nil
			w.classifier.err = errSP232
			_ = w.refusedLeg("classification unavailable", proper)
			w.classifier.err = nil
			w.through(w.destination(w.db, nil), func() {
				_ = w.refusedLeg("no supply-origin owner installed", proper)
			})

			// The caller: only the protected metachain result.
			input := sp232Input(t, registryDeltaSystemAddress(w.shard), proper, "leg result hash")
			for name, change := range map[string]func(*vmcommon.ContractCallInput){
				"called by the creator":         func(i *vmcommon.ContractCallInput) { i.CallerAddr = old },
				"called by the successor":       func(i *vmcommon.ContractCallInput) { i.CallerAddr = w.successor },
				"a direct call":                 func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
				"addressed to a user account":   func(i *vmcommon.ContractCallInput) { i.RecipientAddr = old },
				"addressed to another shard":    func(i *vmcommon.ContractCallInput) { i.RecipientAddr = registryDeltaSystemAddress(w.shard + 1) },
				"the native arguments directly": func(i *vmcommon.ContractCallInput) { i.Arguments = [][]byte{w.token, w.successor} },
			} {
				altered := *input
				altered.Arguments = append([][]byte(nil), input.Arguments...)
				change(&altered)
				_ = w.unchanged(name, func() error { _, callErr := w.call(&altered); return callErr })
			}

			// The proper leg still applies.
			_, err = w.deliver(proper)
			require.NoError(t, err)
			require.Equal(t, []string{core.ESDTRoleNFTCreate}, w.rolesOf(w.successor))
			require.Equal(t, []byte{3}, w.item(w.successor, w.nonceKey()))
		})
	}
}

// A successor that holds a latest-nonce item or the create role of the token
// is refused, whatever states the leg names: the native same-shard transfer
// would overwrite that item.
func TestQualSP236SuccessorWithOwnCounterOrRoleIsRefused(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, old := sp236Ready(t, family)
			others := []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}
			record := w.supplyRecord()
			after := bytes.Replace(record, old, w.successor, 1)
			// A creator counter wider than the native eight bytes: the native read
			// would keep its low 64 bits. The leg refuses it as it stands.
			wide, wideCreator := sp236Ready(t, family)
			_, err := wide.db.Commit()
			require.NoError(t, err)
			item := []byte{1, 0, 0, 0, 0, 0, 0, 0, 3}
			wide.plant(wideCreator, wide.nonceKey(), item)
			request := wide.handover(wideCreator, wide.successor, "wide counter")
			// The leg asserts what the native call would write: the low 64 bits.
			request.Legs[0].Result = wide.state(wideCreator, others, nil, wide.successor, []string{core.ESDTRoleNFTCreate}, []byte{3},
				bytes.Replace(wide.supplyRecord(), wideCreator, wide.successor, 1))
			_, wideLegs := wide.meta.open(request)
			_ = wide.refusedLeg("a creator counter of nine bytes", wideLegs[0])
			require.Equal(t, item, wide.item(wideCreator, wide.nonceKey()))

			for name, planted := range map[string]struct {
				roles []string
				nonce []byte
			}{
				"the successor has a latest-nonce item": {nil, []byte{9}},
				"the successor holds the create role":   {[]string{core.ESDTRoleNFTCreate}, nil},
			} {
				world, creator := sp236Ready(t, family)
				_, err := world.db.Commit()
				require.NoError(t, err)
				if planted.nonce != nil {
					world.plant(world.successor, world.nonceKey(), planted.nonce)
				} else {
					world.plant(world.successor, world.rolesKey(), sp236RolesItem(planted.roles...))
				}
				request := world.handover(creator, world.successor, name)
				// The leg asserts exactly the planted state as its predecessor.
				request.Legs[0].Predecessor = world.state(creator, append([]string{core.ESDTRoleNFTCreate}, others...), []byte{3},
					world.successor, planted.roles, planted.nonce, world.supplyRecord())
				_, legs := world.meta.open(request)
				_ = world.refusedLeg(name, legs[0])
				require.Equal(t, []byte{3}, world.item(creator, world.nonceKey()), name)
			}
			require.NotEqual(t, record, after)
			require.Equal(t, []byte{3}, w.item(old, w.nonceKey()))
		})
	}
}

// Creation concurrent with the handover: the creator creates after the leg
// was opened. The leg's predecessor no longer holds; it is refused and the
// effect stays open at its origin. Two governed replacements opened against
// the same predecessor: the first applies, the second is refused.
func TestQualSP236ConcurrentCreationAndCompetingActions(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, old := sp236Ready(t, family)
			id, legs := w.meta.open(w.handover(old, w.successor, "opened before the creation"))
			w.applied(w.create([]byte{1}))
			_ = w.refusedLeg("the creator created in between", legs[0])
			require.Equal(t, []byte{4}, w.item(old, w.nonceKey()))
			effect, err := w.meta.effects.Read(id)
			require.NoError(t, err)
			require.NotNil(t, effect, "the effect is still open: nothing completed it")

			third := w.localAddress(0x44)
			account, err := w.db.LoadAccount(third)
			require.NoError(t, err)
			require.NoError(t, w.db.SaveAccount(account))
			_, first := w.meta.open(w.handover(old, w.successor, "first action"))
			_, second := w.meta.open(w.handover(old, third, "second action"))
			_, err = w.deliver(first[0])
			require.NoError(t, err)
			_ = w.refusedLeg("the competing action on the old predecessor", second[0])
			require.Equal(t, []string{core.ESDTRoleNFTCreate}, w.rolesOf(w.successor))
			require.Empty(t, w.rolesOf(third))
			require.Empty(t, w.item(third, w.nonceKey()))
		})
	}
}

// A duplicate of an applied leg changes nothing; it can never reset the
// successor's counter (the bare native transfer, repeated, does). A fault at
// each boundary leaves nothing behind.
func TestQualSP236DuplicatesAndFailureBoundaries(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, old := sp236Ready(t, family)
			_, legs := w.meta.open(w.handover(old, w.successor, "handover"))

			// G19.H-latest-read: the creator's latest-nonce item cannot be read.
			// The native read would take this for zero and the successor would
			// start again at one; the leg is refused before the native call.
			for name, address := range map[string][]byte{"creator": old, "successor": w.successor} {
				view := &sp236ReadFault{AccountsAdapter: w.db, address: address, key: w.nonceKey()}
				w.through(w.destination(view, w.supply), func() {
					_ = w.refusedLeg("the latest-nonce item of the "+name+" cannot be read", legs[0])
				})
				require.Positive(t, view.hits, name)
			}
			// The supply record cannot be rewritten after the native transfer ran.
			failing := &sp236Supply{AdminEffectSupplyOrigin: w.supply, replaceErr: errSP232}
			w.through(w.destination(w.db, failing), func() {
				_ = w.refusedLeg("the supply record cannot be written", legs[0])
			})
			require.Equal(t, 1, failing.replaced, "the fault was after the native transfer")
			// Every load and save of the destination, one at a time.
			for at := 1; ; at++ {
				faults := &sp232Faults{AccountsAdapter: w.db, at: at}
				applied := false
				w.through(w.destination(faults, w.supply), func() {
					if at > 40 {
						t.Fatalf("the sweep does not end")
					}
					root, rootErr := w.db.RootHash()
					require.NoError(t, rootErr)
					root = bytes.Clone(root)
					_, err := w.deliver(legs[0])
					if faults.hit {
						require.Error(t, err, "store call %d", at)
						after, afterErr := w.db.RootHash()
						require.NoError(t, afterErr)
						require.Equal(t, root, after, "store call %d left state", at)
						require.Equal(t, []byte{3}, w.item(old, w.nonceKey()))
						return
					}
					require.NoError(t, err)
					applied = true
				})
				if applied {
					require.Greater(t, at, 6, "the sweep crossed the leg's loads and saves")
					break
				}
			}
			require.Equal(t, []byte{3}, w.item(w.successor, w.nonceKey()))
			require.Empty(t, w.item(old, w.nonceKey()))

			// Duplicates.
			root, err := w.db.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			output, err := w.deliver(legs[0])
			require.NoError(t, err, "a duplicate of an applied leg is acknowledged again")
			require.Empty(t, output.OutputAccounts)
			again, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, again, "and changes nothing")

			w.become(w.successor)
			w.refresh(t)
			created := w.applied(w.create([]byte{1}))
			require.Equal(t, [][]byte{{4}}, created.ReturnData)
			_ = w.refusedLeg("a duplicate after the successor created", legs[0])
			require.Equal(t, []byte{4}, w.item(w.successor, w.nonceKey()), "the counter is never set back")
			require.Empty(t, w.item(old, w.nonceKey()))
		})
	}
}

// A previously used successor: the first creator receives the role back and
// continues the same sequence. Another collection's counter on either account
// is not touched. A counter at the maximum is carried exactly, and the
// creation after it is denied (G19.H-latest-overflow).
func TestQualSP236PreviouslyUsedSuccessorSeparationAndMaximum(t *testing.T) {
	otherToken := append([]byte(adminNonceKeyPrefix), "OTHER-abcdef"...)
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w, first := sp236Ready(t, family)
			_, err := w.db.Commit()
			require.NoError(t, err)
			w.plant(first, otherToken, []byte{21})
			w.plant(w.successor, otherToken, []byte{19})
			second := bytes.Clone(w.successor)

			_, legs := w.meta.open(w.handover(first, second, "to the second"))
			_, err = w.deliver(legs[0])
			require.NoError(t, err)
			w.become(second)
			w.refresh(t)
			require.Equal(t, [][]byte{{4}}, w.applied(w.create([]byte{1})).ReturnData)

			// Back to the first creator, which holds the other roles still.
			back := w.handover(second, first, "back to the first")
			record := w.supplyRecord()
			others := []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}
			back.Legs[0].Predecessor = w.state(second, []string{core.ESDTRoleNFTCreate}, []byte{4}, first, others, nil, record)
			back.Legs[0].Result = w.state(second, nil, nil, first, append(append([]string{}, others...), core.ESDTRoleNFTCreate), []byte{4},
				bytes.Replace(record, second, first, 1))
			_, legs = w.meta.open(back)
			_, err = w.deliver(legs[0])
			require.NoError(t, err)
			w.become(first)
			w.refresh(t)
			require.Equal(t, [][]byte{{5}}, w.applied(w.create([]byte{1})).ReturnData, "the sequence continues on the first creator")
			require.Equal(t, []byte{21}, w.item(first, otherToken), "another collection's counter is untouched")
			require.Equal(t, []byte{19}, w.item(second, otherToken))
			w.totals(5, 5)

			// The maximum.
			limit, creator := sp236Ready(t, family)
			_, err = limit.db.Commit()
			require.NoError(t, err)
			limit.setLatest(math.MaxUint64)
			_, legs = limit.meta.open(limit.handover(creator, limit.successor, "at the maximum"))
			_, err = limit.deliver(legs[0])
			require.NoError(t, err)
			require.Equal(t, bytes.Repeat([]byte{0xff}, 8), limit.item(limit.successor, limit.nonceKey()))
			limit.become(limit.successor)
			limit.refresh(t)
			err = limit.unchanged("creation after the maximum", func() error { return limit.supplyAt(limit.create([]byte{1})) })
			require.ErrorContains(t, err, "action is not allowed")
		})
	}
}

// The leg checks the native call's own result: the one message it must
// return and the state it must leave. A built-in that behaves otherwise is
// substituted for the native one here; each variant is refused with nothing
// left. (The native built-in itself cannot be made to do these.)
type sp236Transfer struct {
	vmcommon.BuiltinFunction
	alter func(output *vmcommon.VMOutput, world *sp236World, creator []byte)
	world *sp236World
}

func (b *sp236Transfer) ProcessBuiltinFunction(sender, destination vmcommon.UserAccountHandler,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	output, err := b.BuiltinFunction.ProcessBuiltinFunction(sender, destination, input)
	if err != nil {
		return nil, err
	}
	b.alter(output, b.world, destination.AddressBytes())
	return output, nil
}

func TestQualSP236TheNativeResultIsCheckedExactly(t *testing.T) {
	for name, alter := range map[string]func(output *vmcommon.VMOutput, w *sp236World, creator []byte){
		"no message to the successor": func(output *vmcommon.VMOutput, _ *sp236World, _ []byte) { output.OutputAccounts = nil },
		"a message with another counter": func(output *vmcommon.VMOutput, w *sp236World, _ []byte) {
			output.OutputAccounts[string(w.successor)].OutputTransfers[0].Data = []byte("ESDTNFTCreateRoleTransfer@00@09")
		},
		"a second transfer in the message": func(output *vmcommon.VMOutput, w *sp236World, _ []byte) {
			account := output.OutputAccounts[string(w.successor)]
			account.OutputTransfers = append(account.OutputTransfers, account.OutputTransfers[0])
		},
		"a message to another account": func(output *vmcommon.VMOutput, w *sp236World, creator []byte) {
			output.OutputAccounts[string(creator)] = output.OutputAccounts[string(w.successor)]
			delete(output.OutputAccounts, string(w.successor))
		},
		"a deleted account": func(output *vmcommon.VMOutput, _ *sp236World, creator []byte) {
			output.DeletedAccounts = [][]byte{creator}
		},
		"the successor's counter is not the creator's": func(_ *vmcommon.VMOutput, w *sp236World, _ []byte) {
			w.plant(w.successor, w.nonceKey(), []byte{9})
		},
		"the successor did not receive the role": func(_ *vmcommon.VMOutput, w *sp236World, _ []byte) {
			w.plant(w.successor, w.rolesKey(), nil)
		},
	} {
		w, old := sp236Ready(t, core.SemiFungible)
		request := w.handover(old, w.successor, name)
		if name == "the successor's counter is not the creator's" {
			// The leg asserts the altered result, so only the leg's own check
			// of the carried counter refuses it.
			request.Legs[0].Result = w.state(old, []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}, nil, w.successor,
				[]string{core.ESDTRoleNFTCreate}, []byte{9}, bytes.Replace(w.supplyRecord(), old, w.successor, 1))
		}
		_, legs := w.meta.open(request)
		native, err := w.function.args.BuiltIns.Get(core.BuiltInFunctionESDTNFTCreateRoleTransfer)
		require.NoError(t, err)
		altered := w.destination(w.db, w.supply)
		require.NoError(t, altered.args.BuiltIns.Replace(core.BuiltInFunctionESDTNFTCreateRoleTransfer,
			&sp236Transfer{BuiltinFunction: native, alter: alter, world: w}))
		w.through(altered, func() { _ = w.refusedLeg(name, legs[0]) })
		// The unaltered native call applies the same leg, except where the test
		// asserted the altered result.
		if name != "the successor's counter is not the creator's" {
			_, err = w.deliver(legs[0])
			require.NoError(t, err, name)
		}
	}
}

// The remaining refusals of the leg and of the supply-origin owner: items
// that cannot be read or decoded, an owner that answers with nothing, a native
// call that fails, and a store that cannot stage the record.
func TestQualSP236UnreadableItemsAndOwnerFaults(t *testing.T) {
	garbage := []byte{0xff, 0xff, 0xff}
	others := []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}
	supplyKey, _ := qualSetupKeys()

	// Installation.
	w, old := sp236Ready(t, core.SemiFungible)
	require.ErrorIs(t, w.function.SetSupplyOrigin(nil), ErrInvalidAdminEffect)
	require.ErrorIs(t, w.function.SetSupplyOrigin((*SupplyOriginOwner)(nil)), ErrInvalidAdminEffect)
	require.ErrorIs(t, w.function.SetSupplyOrigin(w.supply), ErrInvalidAdminEffect, "installed once")
	_, legs := w.meta.open(w.handover(old, w.successor, "handover"))
	// Where no owner is installed the leg's owner refuses every read and write.
	absent := (&verifiedAdminEffectContext{function: w.destination(w.db, nil)}).supplyOrigin()
	require.False(t, absent.IsInterfaceNil())
	_, _, err := absent.SupplyOriginRecord(w.token)
	require.ErrorIs(t, err, errAdminCarrier)
	require.ErrorIs(t, absent.ReplaceSupplyOrigin(w.token, old, w.successor), errAdminCarrier)

	// The role item of the creator cannot be read.
	view := &sp236ReadFault{AccountsAdapter: w.db, address: old, key: w.rolesKey()}
	w.through(w.destination(view, w.supply), func() { _ = w.refusedLeg("the role item cannot be read", legs[0]) })
	require.Positive(t, view.hits)
	// The owner answers with no record, or with an error.
	empty := &sp236Records{AdminEffectSupplyOrigin: w.supply}
	w.through(w.destination(w.db, empty), func() { _ = w.refusedLeg("the owner returns no record", legs[0]) })
	// The native call fails; the native call leaves a role item that is not one.
	native, err := w.function.args.BuiltIns.Get(core.BuiltInFunctionESDTNFTCreateRoleTransfer)
	require.NoError(t, err)
	for name, substitute := range map[string]vmcommon.BuiltinFunction{
		"the native call fails": &sp236Failing{BuiltinFunction: native},
		"the native call leaves an undecodable role item": &sp236Transfer{BuiltinFunction: native, world: w,
			alter: func(_ *vmcommon.VMOutput, world *sp236World, _ []byte) {
				world.plant(world.successor, world.rolesKey(), garbage)
			}},
	} {
		altered := w.destination(w.db, w.supply)
		require.NoError(t, altered.args.BuiltIns.Replace(core.BuiltInFunctionESDTNFTCreateRoleTransfer, substitute))
		w.through(altered, func() { _ = w.refusedLeg(name, legs[0]) })
	}
	_, err = w.deliver(legs[0])
	require.NoError(t, err, "the proper leg still applies")

	// A role item that does not decode, with the leg asserting exactly those
	// bytes as its predecessor: only the decode refuses it.
	for name, onCreator := range map[string]bool{"the creator's role item does not decode": true, "the successor's role item does not decode": false} {
		world, creator := sp236Ready(t, core.MetaFungible)
		_, err = world.db.Commit()
		require.NoError(t, err)
		creatorRoles, successorRoles := sp236RolesItem(append([]string{core.ESDTRoleNFTCreate}, others...)...), []byte(nil)
		if onCreator {
			creatorRoles = garbage
			world.plant(creator, world.rolesKey(), garbage)
		} else {
			successorRoles = garbage
			world.plant(world.successor, world.rolesKey(), garbage)
		}
		request := world.handover(creator, world.successor, name)
		request.Legs[0].Predecessor = world.meta.stateHash(creator, world.rolesKey(), creatorRoles, world.nonceKey(), []byte{3},
			world.successor, world.rolesKey(), successorRoles, world.nonceKey(), nil, supplyKey, world.supplyRecord())
		_, bad := world.meta.open(request)
		_ = world.refusedLeg(name, bad[0])
	}

	// The supply-origin owner over stores that cannot serve it.
	args := ArgsSupplyOriginOwner{Marshaller: w.args.Marshalizer, Hasher: w.meta.meta.hasher, Shard: w.shard,
		ShardOf: w.args.ShardCoordinator.ComputeId, RecordBytes: 4096, AmountBytes: 32}
	// A store without the system account.
	cfg, _ := qualContainmentArgs(t, w.setup.x.f.store.backing)
	cfg.ProtectedChildRoot, err = NewSupplyPositionRootDecoder(cfg.Marshaller, cfg.Hasher, 4096, 32)
	require.NoError(t, err)
	blank, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	args.Accounts = blank
	owner, err := NewSupplyOriginOwner(args)
	require.NoError(t, err)
	_, _, err = owner.SupplyOriginRecord(w.token)
	require.Error(t, err, "no system account")
	// A record that does not decode.
	broken, creator := sp236Ready(t, core.SemiFungible)
	_, err = broken.db.Commit()
	require.NoError(t, err)
	qualRecordPut(t, &qualNativeStore{AccountsAdapter: broken.db}, supplyKey, garbage)
	_, _, err = broken.supply.SupplyOriginRecord(broken.token)
	require.Error(t, err, "an undecodable record")
	require.Error(t, broken.supply.ReplaceSupplyOrigin(broken.token, creator, broken.successor))
	// A store whose protected-child decoder is not the supply decoder: the
	// record is read, the staging is refused by the store.
	plain, plainCreator := sp236Ready(t, core.SemiFungible)
	roots, _, err := plain.owner.Commit()
	require.NoError(t, err)
	cfg, _ = qualContainmentArgs(t, plain.setup.x.f.store.backing)
	undecoded, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	require.NoError(t, undecoded.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
	args.Accounts = undecoded
	args.Shard = plain.shard
	owner, err = NewSupplyOriginOwner(args)
	require.NoError(t, err)
	_, record, err := owner.SupplyOriginRecord(plain.token)
	require.NoError(t, err)
	require.NotEmpty(t, record)
	require.Error(t, owner.ReplaceSupplyOrigin(plain.token, plainCreator, plain.successor), "the store cannot stage the record")
	after, _, err := owner.SupplyOriginRecord(plain.token)
	require.NoError(t, err)
	require.NotEmpty(t, after)
}

// sp236Records is a supply-origin owner that answers with an empty record.
type sp236Records struct{ AdminEffectSupplyOrigin }

func (s *sp236Records) SupplyOriginRecord([]byte) ([]byte, []byte, error) {
	return []byte("key"), nil, nil
}

// sp236Failing is a built-in whose call fails.
type sp236Failing struct{ vmcommon.BuiltinFunction }

func (*sp236Failing) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	return nil, errSP232
}
