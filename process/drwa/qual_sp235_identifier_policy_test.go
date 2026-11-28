package drwa

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-35, prototype item 19: every nonce under one regulated identifier
// resolves the same current CEB, lifecycle and authority policy. The supply and
// transfer routes are driven for each nonce of each family against the real
// store; the policy inputs (CEB hash, epoch, lifecycle, activation) are changed
// for the identifier and every nonce follows in the same way.

type sp235Leg struct {
	nonce    uint64
	quantity int64
}

// holder is a second account on the origin's shard.
func (w *sp235World) holder() []byte {
	other := bytes.Repeat([]byte{0x22}, len(w.origin))
	other[len(other)-1] = w.origin[len(w.origin)-1]
	return other
}

// sp235Open is a world whose identifier is OPEN, with a second holder.
func sp235Open(t *testing.T, family core.ESDTType) *sp235World {
	t.Helper()
	w := sp235New(t, family)
	account, err := w.db.LoadAccount(w.holder())
	require.NoError(t, err)
	require.NoError(t, w.db.SaveAccount(account))
	w.lifecyclePhase("OPEN")
	w.begin(t)
	return w
}

func (w *sp235World) lifecyclePhase(phase string) {
	w.t.Helper()
	key := append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...)
	qualRecordPut(w.t, &qualNativeStore{AccountsAdapter: w.db}, key,
		qualRecordFrame(w.token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte(phase)))
}

func (w *sp235World) transferInput(to []byte, legs ...sp235Leg) *vmcommon.ContractCallInput {
	args := [][]byte{to, {byte(len(legs))}}
	for _, leg := range legs {
		args = append(args, w.token, sp235Nonce(leg.nonce), big.NewInt(leg.quantity).Bytes())
	}
	return w.input(core.BuiltInFunctionMultiESDTNFTTransfer, w.origin, w.origin, args...)
}

// move runs one transfer through the row's position route.
func (w *sp235World) move(input *vmcommon.ContractCallInput) error {
	w.t.Helper()
	op, err := newRouteNativeOperation(w.args, input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
		return &routeOperationTestPayable{}, nil
	})
	require.NoError(w.t, err)
	resolver := &routeOperationTestFixture{args: w.args}
	return w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		output, parsed, runErr := op.executeOwnedPositions(owner, w.reader, w.setup.context, input, &routeOperationTestGate{}, resolver.resolve,
			positionTransferBinding{token: w.token, cebHash: w.setup.hash, epoch: w.epoch(), maxLegs: 4, maxKeys: 8, leafVersion: &w.leafVersion})
		if runErr != nil {
			require.Nil(w.t, output)
			require.Nil(w.t, parsed)
			return nil, runErr
		}
		return []*vmcommon.VMOutput{output}, nil
	})
}

func (w *sp235World) epoch() uint64 {
	if w.bindingEpoch != 0 {
		return w.bindingEpoch
	}
	return 1
}

// position reads one holder's position leaf of one nonce.
func (w *sp235World) position(nonce uint64, holder []byte) uint64 {
	w.t.Helper()
	_, positionKey := qualSetupKeys()
	key, err := w.reader.records.positionKey(w.token, w.family, nonce, holder)
	require.NoError(w.t, err)
	leaves, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, positionKey, w.read(w.t, positionKey), [][]byte{key})
	require.NoError(w.t, err)
	return new(big.Int).SetBytes(leaves[0].Value).Uint64()
}

// unchanged proves that invoke fails and leaves nothing, and returns its error.
func (w *sp235World) unchanged(name string, invoke func() error) error {
	w.t.Helper()
	supplyKey, positionKey := qualSetupKeys()
	root, err := w.db.RootHash()
	require.NoError(w.t, err, name)
	root = bytes.Clone(root)
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
	supply, positions := w.read(w.t, supplyKey), w.read(w.t, positionKey)
	failure := invoke()
	require.Error(w.t, failure, name)
	require.Equal(w.t, journal, w.db.JournalLen(), name)
	require.Len(w.t, w.owner.outputs, outputs, name)
	require.Equal(w.t, supply, w.read(w.t, supplyKey), name)
	require.Equal(w.t, positions, w.read(w.t, positionKey), name)
	after, err := w.db.RootHash()
	require.NoError(w.t, err, name)
	require.Equal(w.t, root, after, name)
	return failure
}

func TestQualSP235EveryNonceFollowsTheIdentifiersPolicy(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			unique := uniqueNonceFamily(family)
			quantity := byte(4)
			if unique {
				quantity = 1
			}
			nonces := []uint64{1, 2, 3}
			for range nonces {
				w.applied(w.create([]byte{quantity}))
			}
			store := &qualNativeStore{AccountsAdapter: w.db}
			activationKey := append([]byte(registrationActivationPrefix), w.token...)
			activation := w.read(t, activationKey)
			require.NotEmpty(t, activation)

			// Each state is one change of the identifier's policy inputs. No
			// input of either route names a nonce: the binding is (token, CEB
			// hash, epoch) and the records are keyed by the identifier.
			states := []struct {
				name      string
				set, undo func()
				supply    error
				transfer  error
			}{
				{name: "another CEB hash", supply: errCurrentLocalDependency, transfer: errCurrentLocalDependency,
					set:  func() { w.setup.hash = bytes.Clone(w.setup.hash); w.setup.hash[0] ^= 1 },
					undo: func() { w.setup.hash[0] ^= 1 }},
				{name: "another CEB epoch", supply: errCurrentLocalDependency, transfer: errCurrentLocalDependency,
					set: func() { w.bindingEpoch = 2 }, undo: func() { w.bindingEpoch = 0 }},
				{name: "the identifier's lifecycle is sealed", supply: errSupplyAccounting, transfer: errSetupLocalState,
					set: func() {
						qualRecordPut(t, store, activationKey, qualLifecycleParent(w.token, w.setup.x.f.owner.id, "WindDownDeny"))
						w.lifecyclePhase("WIND_DOWN_SEALED")
					},
					undo: func() { qualRecordPut(t, store, activationKey, activation); w.lifecyclePhase("OPEN") }},
				{name: "the identifier's lifecycle cannot be verified", supply: errLifecycleClosed, transfer: errLifecycleClosed,
					set:  func() { w.setup.h.faults["lifecycle"] = errLifecycleClosed },
					undo: func() { delete(w.setup.h.faults, "lifecycle") }},
			}
			for _, state := range states {
				state.set()
				for _, nonce := range nonces {
					name := state.name
					id := sp235Nonce(nonce)
					err := w.unchanged(name, func() error { return w.supplyAt(w.burn(id, []byte{1})) })
					require.ErrorIs(t, err, state.supply, "%s: burn of nonce %d", name, nonce)
					if !unique {
						err = w.unchanged(name, func() error { return w.supplyAt(w.add(id, []byte{1})) })
						require.ErrorIs(t, err, state.supply, "%s: added quantity on nonce %d", name, nonce)
					}
					err = w.unchanged(name, func() error { return w.move(w.transferInput(w.holder(), sp235Leg{nonce, 1})) })
					require.ErrorIs(t, err, state.transfer, "%s: transfer of nonce %d", name, nonce)
				}
				err := w.unchanged(state.name, func() error { return w.supplyAt(w.create([]byte{1})) })
				require.ErrorIs(t, err, state.supply, "%s: a new nonce", state.name)
				state.undo()
			}

			// With the identifier's policy restored every nonce is admitted.
			for _, nonce := range nonces {
				require.NoError(t, w.move(w.transferInput(w.holder(), sp235Leg{nonce, 1})), "nonce %d", nonce)
				w.refresh(t)
				require.EqualValues(t, 1, w.position(nonce, w.holder()))
				require.EqualValues(t, uint64(quantity)-1, w.position(nonce, w.origin))
			}
			if !unique {
				for _, nonce := range nonces {
					w.applied(w.burn(sp235Nonce(nonce), []byte{1}))
					w.applied(w.add(sp235Nonce(nonce), []byte{2}))
				}
			}
		})
	}
}

// A multi-transfer naming several nonces of one identifier keeps the position
// accounting exact per nonce and holder and leaves the supply record alone; a
// batch with one invalid leg applies no leg.
func TestQualSP235MultiNonceTransferIsExactAndAllOrNothing(t *testing.T) {
	ordinary := []byte("ORDIN-abcdef")
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			account, err := w.db.LoadAccount(w.holder())
			require.NoError(t, err)
			require.NoError(t, w.db.SaveAccount(account))
			origin, err := w.db.GetExistingAccount(w.origin)
			require.NoError(t, err)
			balance, err := w.args.Marshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(9)})
			require.NoError(t, err)
			require.NoError(t, origin.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(
				append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), ordinary...), balance))
			require.NoError(t, w.db.SaveAccount(origin))
			w.lifecyclePhase("OPEN")
			w.begin(t)
			unique := uniqueNonceFamily(family)
			quantity := int64(5)
			if unique {
				quantity = 1
			}
			for i := 0; i < 3; i++ {
				w.applied(w.create([]byte{byte(quantity)}))
			}
			supplyKey, _ := qualSetupKeys()
			supply := w.read(t, supplyKey)
			to := w.holder()

			mixed := w.transferInput(to, sp235Leg{1, 1}, sp235Leg{2, 1})
			mixed.Arguments[1] = []byte{3}
			mixed.Arguments = append(mixed.Arguments, ordinary, nil, []byte{1})
			refusals := map[string]*vmcommon.ContractCallInput{
				"the last leg names a nonce that does not exist": w.transferInput(to, sp235Leg{1, 1}, sp235Leg{2, 1}, sp235Leg{4, 1}),
				"the last leg has more than its nonce holds":     w.transferInput(to, sp235Leg{1, 1}, sp235Leg{3, quantity + 1}),
				"a leg of quantity zero":                         w.transferInput(to, sp235Leg{1, 1}, sp235Leg{2, 0}),
				"a leg of nonce zero":                            w.transferInput(to, sp235Leg{1, 1}, sp235Leg{0, 1}),
				"a leg of an ordinary token":                     mixed,
			}
			if unique {
				refusals["two legs of one unique item"] = w.transferInput(to, sp235Leg{1, 1}, sp235Leg{1, 1})
			} else {
				refusals["two legs that together exceed one nonce"] = w.transferInput(to, sp235Leg{1, 3}, sp235Leg{1, 3})
			}
			for name, input := range refusals {
				_ = w.unchanged(name, func() error { return w.move(input) })
			}
			for _, nonce := range []uint64{1, 2, 3} {
				require.Zero(t, w.position(nonce, to))
				require.EqualValues(t, quantity, w.position(nonce, w.origin))
			}

			moved := map[uint64]int64{1: 1, 2: 1, 3: 1}
			legs := []sp235Leg{{3, 1}, {1, 1}, {2, 1}}
			if !unique {
				moved = map[uint64]int64{1: 3, 2: 5, 3: 1}
				legs = []sp235Leg{{3, 1}, {1, 2}, {2, 5}, {1, 1}}
			}
			require.NoError(t, w.move(w.transferInput(to, legs...)))
			w.refresh(t)
			require.Equal(t, supply, w.read(t, supplyKey), "a transfer changes no supply record")
			w.positions(t, w.action+1, uint64(3*quantity))
			for nonce, amount := range moved {
				require.EqualValues(t, amount, w.position(nonce, to), "nonce %d", nonce)
				require.EqualValues(t, quantity-amount, w.position(nonce, w.origin), "nonce %d", nonce)
			}
		})
	}
}

// The same decisions after the store is committed and reopened, and a block
// that is aborted leaves no record of its nonces.
func TestQualSP235RestartAndRollback(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			quantity := byte(3)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			w.applied(w.create([]byte{quantity}))
			w.applied(w.create([]byte{quantity}))
			decisions := func() []string {
				var seen []string
				for _, input := range []*vmcommon.ContractCallInput{
					w.burn([]byte{3}, []byte{1}), w.add([]byte{3}, []byte{1}), w.burn([]byte{1}, []byte{quantity + 1}),
					w.add([]byte{1}, []byte{0}), w.create([]byte{0}),
				} {
					seen = append(seen, w.unchanged(input.Function, func() error { return w.supplyAt(input) }).Error())
				}
				seen = append(seen, w.unchanged("transfer", func() error {
					return w.move(w.transferInput(w.holder(), sp235Leg{1, 1}, sp235Leg{3, 1}))
				}).Error())
				return seen
			}
			before := decisions()
			roots, _, err := w.owner.Commit()
			require.NoError(t, err)
			leaves := []*nonceSupply{w.leaf(1), w.leaf(2)}

			w.db = qualReopenSupplyAccounts(t, w.setup, roots[0], nil)
			w.args.Accounts = w.db
			w.begin(t)
			require.Equal(t, before, decisions(), "the reopened store gives the same decisions")
			require.Equal(t, leaves, []*nonceSupply{w.leaf(1), w.leaf(2)})
			w.totals(2*uint64(quantity), 2*uint64(quantity))

			// A block that creates a third nonce and moves the first, then aborts.
			committed, err := w.db.RootHash()
			require.NoError(t, err)
			committed = bytes.Clone(committed)
			w.applied(w.create([]byte{quantity}))
			require.NoError(t, w.move(w.transferInput(w.holder(), sp235Leg{1, 1})))
			require.NotNil(t, w.leaf(3))
			require.NoError(t, w.owner.Abort())
			w.action--
			after, err := w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, committed, after)
			require.Nil(t, w.leaf(3), "the rolled-back nonce has no leaf")
			require.Zero(t, w.position(1, w.holder()))
			require.EqualValues(t, 2, w.latest(), "the creator nonce is rolled back with it")
			w.refresh(t)
			w.totals(2*uint64(quantity), 2*uint64(quantity))
		})
	}
}

// The single-item transfer names one existing nonce and a quantity the source
// holds; the position leaves of that nonce move exactly, no other nonce's.
func TestQualSP235SingleItemTransferBounds(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			quantity := int64(4)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			w.applied(w.create([]byte{byte(quantity)}))
			w.applied(w.create([]byte{byte(quantity)}))
			to := w.holder()
			single := func(nonce, amount []byte) *vmcommon.ContractCallInput {
				return w.input(core.BuiltInFunctionESDTNFTTransfer, w.origin, w.origin, w.token, nonce, amount, to)
			}
			for name, input := range map[string]*vmcommon.ContractCallInput{
				"nonce zero":                   single([]byte{0}, []byte{1}),
				"empty nonce":                  single(nil, []byte{1}),
				"latest plus one":              single([]byte{3}, []byte{1}),
				"the maximum nonce":            single(sp235Nonce(math.MaxUint64), []byte{1}),
				"quantity zero":                single([]byte{1}, []byte{0}),
				"empty quantity":               single([]byte{1}, nil),
				"one more than the nonce has":  single([]byte{1}, []byte{byte(quantity + 1)}),
				"the token's total in one leg": single([]byte{1}, []byte{byte(2 * quantity)}),
			} {
				_ = w.unchanged(name, func() error { return w.move(input) })
			}
			require.NoError(t, w.move(single([]byte{2}, []byte{byte(quantity)})))
			w.refresh(t)
			require.EqualValues(t, quantity, w.position(2, to))
			require.Zero(t, w.position(2, w.origin))
			require.EqualValues(t, quantity, w.position(1, w.origin), "the other nonce is untouched")
			require.Zero(t, w.position(1, to))
			w.positions(t, w.action+1, uint64(2*quantity))
			_ = w.unchanged("a nonce the source no longer holds", func() error { return w.move(single([]byte{2}, []byte{1})) })
		})
	}
}

// The binding names one identifier. A call that names another token of the
// same family, which the origin holds with every role, is refused under it on
// both routes: the policy resolved for one identifier admits no other token.
func TestQualSP235AnotherTokenUnderTheIdentifiersBindingIsRefused(t *testing.T) {
	other := []byte("OTHER-abcdef")
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			account, err := w.db.LoadAccount(w.holder())
			require.NoError(t, err)
			require.NoError(t, w.db.SaveAccount(account))
			// The other token: roles, type and two items, created by the native
			// built-in itself, outside the protected route.
			creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(w.args)
			require.NoError(t, err)
			require.NoError(t, creator.CreateBuiltInFunctionContainer())
			require.NoError(t, creator.ESDTGlobalSettingsHandler().(vmcommon.GlobalMetadataHandler).SetTokenType(
				append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), other...), uint32(family)))
			origin, err := w.db.GetExistingAccount(w.origin)
			require.NoError(t, err)
			user := origin.(vmcommon.UserAccountHandler)
			roles, err := w.args.Marshalizer.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate),
				[]byte(core.ESDTRoleNFTBurn), []byte(core.ESDTRoleNFTAddQuantity)}})
			require.NoError(t, err)
			require.NoError(t, user.AccountDataHandler().SaveKeyValue(
				append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), other...), roles))
			quantity := byte(3)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			create, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTNFTCreate)
			require.NoError(t, err)
			for i := 0; i < 2; i++ {
				output, createErr := create.ProcessBuiltinFunction(user, user, w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin,
					other, []byte{quantity}, []byte("name"), nil, nil, nil, []byte("uri")))
				require.NoError(t, createErr)
				require.Equal(t, vmcommon.Ok, output.ReturnCode)
			}
			require.NoError(t, w.db.SaveAccount(user))
			w.lifecyclePhase("OPEN")
			w.begin(t)
			w.applied(w.create([]byte{quantity}))
			w.applied(w.create([]byte{quantity}))

			named := func(input *vmcommon.ContractCallInput, at int) *vmcommon.ContractCallInput {
				input.Arguments[at] = other
				return input
			}
			for name, input := range map[string]*vmcommon.ContractCallInput{
				"creation of the other token":       named(w.create([]byte{quantity}), 0),
				"added quantity on the other token": named(w.add([]byte{1}, []byte{1}), 0),
				"burn of the other token":           named(w.burn([]byte{1}, []byte{1}), 0),
			} {
				if uniqueNonceFamily(family) && input.Function == core.BuiltInFunctionESDTNFTAddQuantity {
					continue
				}
				err := w.unchanged(name, func() error { return w.supplyAt(input) })
				require.ErrorIs(t, err, errSupplyAccounting, name)
			}
			for name, input := range map[string]*vmcommon.ContractCallInput{
				"a transfer of the other token":   named(w.transferInput(w.holder(), sp235Leg{1, 1}), 2),
				"a second leg of the other token": named(w.transferInput(w.holder(), sp235Leg{1, 1}, sp235Leg{2, 1}), 5),
				"a single-item transfer of the other token": named(w.input(core.BuiltInFunctionESDTNFTTransfer, w.origin, w.origin,
					w.token, []byte{1}, []byte{1}, w.holder()), 0),
			} {
				err := w.unchanged(name, func() error { return w.move(input) })
				require.ErrorIs(t, err, errSetupLocalState, name)
			}
			// The same calls for the bound identifier are admitted.
			require.NoError(t, w.move(w.transferInput(w.holder(), sp235Leg{1, 1}, sp235Leg{2, 1})))
		})
	}
}
