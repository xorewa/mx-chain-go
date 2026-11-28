package drwa

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-35: exact nonce and quantity handling of the protected supply route, at
// its bounds, for every supported nonce family. Real account store, the real
// pinned native built-ins and the row's own supply writer; the header, CEB and
// authorization providers are the qualification fixtures of the supply rows.
// Every refusal is checked to leave the store, the journal, the published
// outputs and both DRWA records exactly as they were.

var sp235Families = []core.ESDTType{core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta}

// sp235Refusals names, for every refused case of this row's supply tests, the
// check that refuses it: the row's accounting ("invalid DRWA supply
// accounting"), the supply gate of the pinned fork in front of the native
// effect ("action is not allowed"), or the native built-in's own validation,
// which the protected route runs before its first write.
var sp235Refusals = map[string]string{
	"quantity zero":                                      "invalid quantity",
	"quantity empty":                                     "invalid quantity",
	"a unique item of two units":                         errSupplyAccounting.Error(),
	"a unique item of the largest quantity":              errSupplyAccounting.Error(),
	"a quantity wider than the admitted amount":          "max length for quantity in nft create is 32",
	"one more unit on the same nonce":                    errSupplyAccounting.Error(),
	"one more unit on a new nonce":                       errSupplyAccounting.Error(),
	"a burn does not make room in the cumulative total":  errSupplyAccounting.Error(),
	"latest nonce at the maximum":                        "action is not allowed",
	"the creation after the last nonce":                  "action is not allowed",
	"the creator nonce was set back under a live item":   errSupplyAccounting.Error(),
	"the creator nonce was set back under a burned item": errSupplyAccounting.Error(),
	"add: nonce zero":                                    "new NFT data on sender",
	"add: empty nonce":                                   "new NFT data on sender",
	"add: latest plus one":                               "new NFT data on sender",
	"add: the maximum nonce":                             "new NFT data on sender",
	"add: a nonce wider than 64 bits":                    "new NFT data on sender",
	"add: quantity zero":                                 "invalid arguments to process built-in function",
	"add: empty quantity":                                "invalid arguments to process built-in function",
	"add: too wide a quantity":                           "max length for add nft quantity is 32",
	"burn: nonce zero":                                   "new NFT data on sender",
	"burn: empty nonce":                                  "new NFT data on sender",
	"burn: latest plus one":                              "new NFT data on sender",
	"burn: the maximum nonce":                            "new NFT data on sender",
	"burn: a nonce wider than 64 bits":                   "new NFT data on sender",
	"burn: quantity zero":                                "invalid arguments to process built-in function",
	"burn: empty quantity":                               "invalid arguments to process built-in function",
	"burn: one more than the nonce has":                  "invalid NFT quantity",
	"burn: the token's total from one nonce":             "invalid NFT quantity",
	"add: a unique item has no added quantity":           errSupplyAccounting.Error(),
	"burn: an item already burned":                       "new NFT data on sender",
	"add: an item already burned":                        "new NFT data on sender",
	"burn: a nonce with nothing left":                    "new NFT data on sender",
	"add: a nonce the origin no longer holds":            "new NFT data on sender",
}

type sp235World struct {
	*qualOwnedSupplyWriter
	t      *testing.T
	family core.ESDTType
	action uint64
	// bindingEpoch, when set, is the CEB epoch a caller binds instead of 1.
	bindingEpoch uint64
}

func sp235New(t *testing.T, family core.ESDTType) *sp235World {
	t.Helper()
	w := &sp235World{qualOwnedSupplyWriter: qualOwnedSupplyNew(t, family), t: t, family: family}
	return w
}

// unit is the quantity every family admits in a creation: one.
func (w *sp235World) create(quantity []byte) *vmcommon.ContractCallInput {
	return w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin, w.token, quantity, []byte("name"), nil, nil, nil, []byte("uri"))
}

func (w *sp235World) add(nonce, quantity []byte) *vmcommon.ContractCallInput {
	return w.input(core.BuiltInFunctionESDTNFTAddQuantity, w.origin, w.origin, w.token, nonce, quantity)
}

func (w *sp235World) burn(nonce, quantity []byte) *vmcommon.ContractCallInput {
	return w.input(core.BuiltInFunctionESDTNFTBurn, w.origin, w.origin, w.token, nonce, quantity)
}

// applied runs one admitted supply action and advances the action counter.
func (w *sp235World) applied(input *vmcommon.ContractCallInput) *vmcommon.VMOutput {
	w.t.Helper()
	before := len(w.owner.outputs)
	require.NoError(w.t, w.supply(w.t, input, w.action, nil))
	w.action++
	w.refresh(w.t)
	require.Len(w.t, w.owner.outputs, before+1)
	return w.owner.outputs[before]
}

// supplyAt runs one supply action at the current action counter with the
// world's binding epoch; it does not advance the counter.
func (w *sp235World) supplyAt(input *vmcommon.ContractCallInput) error {
	w.t.Helper()
	return w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		op, err := newSupplyNativeOperation(w.args, input.Function)
		require.NoError(w.t, err)
		resolver := &routeOperationTestFixture{args: w.args}
		policy := &qualSupplyOperationPolicy{classify: func(string, []byte) (bool, error) { return true, nil },
			check: func(string, vmcommon.DRWASupplyEffect, *vmcommon.ContractCallInput) error { return nil }}
		output, err := op.executeOwned(owner, w.reader, w.setup.context, input, policy, resolver.resolve,
			supplyWriteBinding{token: w.token, cebHash: w.setup.hash, epoch: w.epoch(), actionNonce: w.action, leafVersion: &w.leafVersion})
		if err != nil {
			return nil, err
		}
		return []*vmcommon.VMOutput{output}, nil
	})
}

// refused runs one supply action that must be denied and proves no effect.
func (w *sp235World) refused(name string, input *vmcommon.ContractCallInput) {
	w.t.Helper()
	w.refusedWith(name, func() error { return w.supply(w.t, input, w.action, nil) })
}

func (w *sp235World) refusedWith(name string, invoke func() error) {
	w.t.Helper()
	supplyKey, positionKey := qualSetupKeys()
	root, err := w.db.RootHash()
	require.NoError(w.t, err, name)
	root = bytes.Clone(root)
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
	err = invoke()
	want, listed := sp235Refusals[name]
	require.True(w.t, listed, name)
	require.ErrorContains(w.t, err, want, name)
	require.Equal(w.t, journal, w.db.JournalLen(), name)
	require.Len(w.t, w.owner.outputs, outputs, name)
	require.Equal(w.t, w.host.supply, w.read(w.t, supplyKey), name)
	require.Equal(w.t, w.host.positions, w.read(w.t, positionKey), name)
	after, err := w.db.RootHash()
	require.NoError(w.t, err, name)
	require.Equal(w.t, root, after, name)
}

func (w *sp235World) latestKey() []byte {
	return append([]byte(core.ProtectedKeyPrefix+core.ESDTNFTLatestNonceIdentifier), w.token...)
}

// setLatest writes the native creator-nonce item of the origin account, in the
// native encoding, before the block's owner starts.
func (w *sp235World) setLatest(nonce uint64) {
	w.t.Helper()
	account, err := w.db.GetExistingAccount(w.origin)
	require.NoError(w.t, err)
	require.NoError(w.t, account.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(
		w.latestKey(), new(big.Int).SetUint64(nonce).Bytes()))
	require.NoError(w.t, w.db.SaveAccount(account))
}

func (w *sp235World) latest() uint64 {
	w.t.Helper()
	account, err := w.db.GetExistingAccount(w.origin)
	require.NoError(w.t, err)
	raw, _, err := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(w.latestKey())
	require.NoError(w.t, err)
	return new(big.Int).SetBytes(raw).Uint64()
}

// leaf reads one nonce's supply leaf (issued, live); absent is nil.
func (w *sp235World) leaf(nonce uint64) *nonceSupply {
	w.t.Helper()
	supplyKey, _ := qualSetupKeys()
	key, err := w.reader.records.nonceKey(w.token, w.family, nonce)
	require.NoError(w.t, err)
	leaves, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, supplyKey, w.read(w.t, supplyKey), [][]byte{key})
	require.NoError(w.t, err)
	if len(leaves[0].Value) == 0 {
		return nil
	}
	value, err := w.reader.records.decodeNonceValue(w.family, leaves[0].Value)
	require.NoError(w.t, err)
	return &value
}

func (w *sp235World) totals(issued, live uint64) {
	w.t.Helper()
	record := w.recordsSupply(w.t)
	require.Equal(w.t, w.action, record.accounting.nextSupplyNonce)
	require.Equal(w.t, new(big.Int).SetUint64(issued), record.accounting.cumulativeIssued)
	require.Equal(w.t, new(big.Int).SetUint64(live), record.accounting.liveSupply)
	w.positions(w.t, w.action, live)
}

func sp235Nonce(nonce uint64) []byte { return new(big.Int).SetUint64(nonce).Bytes() }

// Creation: the generated nonce is the native successor, starting at one; the
// quantity is exactly one for a unique family and at least one otherwise.
func TestQualSP235CreationNonceAndQuantityBounds(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			w.begin(t)
			unique := uniqueNonceFamily(family)

			w.refused("quantity zero", w.create([]byte{0}))
			w.refused("quantity empty", w.create(nil))
			if unique {
				w.refused("a unique item of two units", w.create([]byte{2}))
				w.refused("a unique item of the largest quantity", w.create(bytes.Repeat([]byte{0xff}, 32)))
			}
			w.refused("a quantity wider than the admitted amount", w.create(append([]byte{1}, make([]byte, 32)...)))
			require.Zero(t, w.latest(), "no refusal consumed a creator nonce")
			require.Nil(t, w.leaf(1))

			quantity := uint64(1)
			if !unique {
				quantity = 4
			}
			first := w.applied(w.create([]byte{byte(quantity)}))
			require.Equal(t, [][]byte{{1}}, first.ReturnData, "the first nonce is one")
			second := w.applied(w.create([]byte{byte(quantity)}))
			require.Equal(t, [][]byte{{2}}, second.ReturnData)
			require.EqualValues(t, 2, w.latest())
			w.totals(2*quantity, 2*quantity)
			for _, nonce := range []uint64{1, 2} {
				leaf := w.leaf(nonce)
				require.NotNil(t, leaf)
				require.EqualValues(t, quantity, leaf.issued.Uint64())
				require.EqualValues(t, quantity, leaf.live.Uint64())
			}
			require.Nil(t, w.leaf(3), "latest plus one does not exist")
		})
	}
}

// The largest quantity the admitted amount width holds is created exactly; one
// unit more on the same nonce or on the token is refused.
func TestQualSP235LargestQuantity(t *testing.T) {
	for _, family := range []core.ESDTType{core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			w.begin(t)
			width := w.reader.records.maxAmountBytes
			largest := bytes.Repeat([]byte{0xff}, width)
			w.applied(w.create(largest))
			leaf := w.leaf(1)
			require.Equal(t, largest, leaf.issued.Bytes())
			require.Equal(t, largest, leaf.live.Bytes())
			require.Equal(t, largest, w.recordsSupply(t).accounting.cumulativeIssued.Bytes())
			w.refused("one more unit on the same nonce", w.add([]byte{1}, []byte{1}))
			w.refused("one more unit on a new nonce", w.create([]byte{1}))
			w.applied(w.burn([]byte{1}, []byte{1}))
			w.refused("a burn does not make room in the cumulative total", w.add([]byte{1}, []byte{1}))
		})
	}
}

// G19.H-latest-overflow: the native creator nonce at its maximum. The native
// create computes nonce+1 unchecked; the protected route denies before any
// native effect. One below the maximum is the last creation.
func TestQualSP235LatestNonceOverflowIsDenied(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			w.setLatest(math.MaxUint64)
			w.begin(t)
			w.refused("latest nonce at the maximum", w.create([]byte{1}))
			require.EqualValues(t, uint64(math.MaxUint64), w.latest(), "the native item is not wrapped")
			require.Nil(t, w.leaf(math.MaxUint64))
			account, err := w.db.GetExistingAccount(w.origin)
			require.NoError(t, err)
			zero, _, err := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(
				append(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...), 0))
			require.NoError(t, err)
			require.Empty(t, zero, "nothing is saved at nonce zero")

			last := sp235New(t, family)
			last.setLatest(math.MaxUint64 - 1)
			last.begin(t)
			output := last.applied(last.create([]byte{1}))
			require.Equal(t, [][]byte{bytes.Repeat([]byte{0xff}, 8)}, output.ReturnData)
			require.NotNil(t, last.leaf(math.MaxUint64))
			last.totals(1, 1)
			last.refused("the creation after the last nonce", last.create([]byte{1}))
			require.EqualValues(t, uint64(math.MaxUint64), last.latest())
		})
	}
}

// A creator nonce that would give an existing nonce again is refused: a nonce
// is created once, also after every unit of it was burned.
func TestQualSP235ReusedNonceIsDenied(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			live := sp235New(t, family)
			live.begin(t)
			live.applied(live.create([]byte{1}))
			_, err := live.db.Commit()
			require.NoError(t, err)
			live.setLatest(0)
			live.refused("the creator nonce was set back under a live item", live.create([]byte{1}))

			burned := sp235New(t, family)
			burned.begin(t)
			burned.applied(burned.create([]byte{1}))
			burned.applied(burned.burn([]byte{1}, []byte{1}))
			burned.totals(1, 0)
			_, err = burned.db.Commit()
			require.NoError(t, err)
			burned.setLatest(0)
			burned.refused("the creator nonce was set back under a burned item", burned.create([]byte{1}))
			leaf := burned.leaf(1)
			require.EqualValues(t, 1, leaf.issued.Uint64())
			require.Zero(t, leaf.live.Sign())
		})
	}
}

// Added quantity and burn name one existing nonce exactly.
func TestQualSP235AddQuantityAndBurnBounds(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			w.begin(t)
			unique := uniqueNonceFamily(family)
			quantity := byte(3)
			if unique {
				quantity = 1
			}
			w.applied(w.create([]byte{quantity}))
			w.applied(w.create([]byte{quantity}))

			for name, input := range map[string]*vmcommon.ContractCallInput{
				"add: nonce zero":                        w.add([]byte{0}, []byte{1}),
				"add: empty nonce":                       w.add(nil, []byte{1}),
				"add: latest plus one":                   w.add([]byte{3}, []byte{1}),
				"add: the maximum nonce":                 w.add(sp235Nonce(math.MaxUint64), []byte{1}),
				"add: a nonce wider than 64 bits":        w.add(append([]byte{1}, make([]byte, 8)...), []byte{1}),
				"add: quantity zero":                     w.add([]byte{1}, []byte{0}),
				"add: empty quantity":                    w.add([]byte{1}, nil),
				"add: too wide a quantity":               w.add([]byte{1}, append([]byte{1}, make([]byte, 32)...)),
				"burn: nonce zero":                       w.burn([]byte{0}, []byte{1}),
				"burn: empty nonce":                      w.burn(nil, []byte{1}),
				"burn: latest plus one":                  w.burn([]byte{3}, []byte{1}),
				"burn: the maximum nonce":                w.burn(sp235Nonce(math.MaxUint64), []byte{1}),
				"burn: a nonce wider than 64 bits":       w.burn(append([]byte{1}, make([]byte, 8)...), []byte{1}),
				"burn: quantity zero":                    w.burn([]byte{1}, []byte{0}),
				"burn: empty quantity":                   w.burn([]byte{1}, nil),
				"burn: one more than the nonce has":      w.burn([]byte{1}, []byte{quantity + 1}),
				"burn: the token's total from one nonce": w.burn([]byte{1}, []byte{2 * quantity}),
			} {
				w.refused(name, input)
			}
			if unique {
				w.refused("add: a unique item has no added quantity", w.add([]byte{1}, []byte{1}))
				w.applied(w.burn([]byte{2}, []byte{1}))
				w.totals(2, 1)
				require.Zero(t, w.leaf(2).live.Sign())
				require.EqualValues(t, 1, w.leaf(1).live.Uint64(), "the other nonce is untouched")
				w.refused("burn: an item already burned", w.burn([]byte{2}, []byte{1}))
				w.refused("add: an item already burned", w.add([]byte{2}, []byte{1}))
				return
			}
			w.applied(w.add([]byte{2}, []byte{2}))
			w.totals(8, 8)
			require.EqualValues(t, 5, w.leaf(2).issued.Uint64())
			require.EqualValues(t, 3, w.leaf(1).issued.Uint64(), "the other nonce is untouched")
			w.applied(w.burn([]byte{1}, []byte{3}))
			w.totals(8, 5)
			require.Zero(t, w.leaf(1).live.Sign())
			require.EqualValues(t, 5, w.leaf(2).live.Uint64())
			w.refused("burn: a nonce with nothing left", w.burn([]byte{1}, []byte{1}))
			w.refused("add: a nonce the origin no longer holds", w.add([]byte{1}, []byte{1}))
			w.applied(w.burn([]byte{2}, []byte{5}))
			w.totals(8, 0)
		})
	}
}

// The native parse reads a nonce argument as an unsigned integer of any
// length and keeps its low 64 bits. A wider or zero-padded argument therefore
// names an existing nonce; the supply record and the native item then change
// for exactly that nonce, never for another one.
func TestQualSP235NonCanonicalNonceArgumentNamesExactlyOneNonce(t *testing.T) {
	for _, family := range []core.ESDTType{core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			w.begin(t)
			w.applied(w.create([]byte{4}))
			w.applied(w.create([]byte{4}))
			for _, nonce := range [][]byte{{0, 2}, {7, 0, 0, 0, 0, 0, 0, 0, 2}} {
				w.applied(w.burn(nonce, []byte{1}))
			}
			require.EqualValues(t, 2, w.leaf(2).live.Uint64())
			require.EqualValues(t, 4, w.leaf(1).live.Uint64())
			w.totals(8, 6)
			w.applied(w.add([]byte{0, 0, 1}, []byte{3}))
			require.EqualValues(t, 7, w.leaf(1).issued.Uint64())
			require.EqualValues(t, 4, w.leaf(2).issued.Uint64())
			w.totals(11, 9)
		})
	}
}
