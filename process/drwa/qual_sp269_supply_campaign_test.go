package drwa

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
)

// SP2-69 campaign C1: adversarial stateful supply/position accounting.
//
// Target: supplyAccounting.advance (supplyAccounting.go), the per-nonce
// rootLeafRecords.nonceSupplyAfter and the supply record codec
// (supplyPositionRecords.go). The Dependency lane's nominal campaign
// (qual_sp269_nominal_supply_history_test.go, signed 683880ed41) covers lawful
// histories only; this campaign adds invalid, out-of-order and boundary
// operations and corrupted predecessors.
//
// Independent model (SP2-17 S7 L115-145 relation, Part A supply rules as
// restated in the component contract): issued is cumulative and never
// decreases; live never exceeds issued; a decrease never replenishes the cap;
// every accepted action consumes exactly the expected action nonce; a refused
// action changes nothing and the predecessor record is never mutated; every
// value fits the admitted width. Per nonce: create only on a virgin leaf,
// add-quantity only for non-unique families, unique families hold exactly one,
// and a burn never exceeds the live quantity.

type sp269SupplyModel struct {
	issued, live *big.Int
	nonce        uint64
}

func sp269Fits(v *big.Int, width int) bool {
	return v != nil && width > 0 && v.Sign() >= 0 && (v.BitLen()+7)/8 <= width
}

func sp269Limit(width int) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), uint(8*width))
}

// sp269Quantity draws a quantity concentrated on the boundaries of width and
// of the current model state.
func sp269Quantity(s *sp269Stream, width int, m *sp269SupplyModel) *big.Int {
	limit := sp269Limit(width)
	switch s.intn(12) {
	case 0:
		return nil
	case 1:
		return big.NewInt(0)
	case 2:
		return big.NewInt(-1 - int64(s.intn(3)))
	case 3:
		return new(big.Int).Sub(limit, big.NewInt(1))
	case 4:
		return new(big.Int).Set(limit)
	case 5:
		if m.live.Sign() > 0 {
			return new(big.Int).Set(m.live)
		}
		return big.NewInt(1)
	case 6:
		return new(big.Int).Add(m.live, big.NewInt(1))
	case 7:
		return new(big.Int).Sub(limit, m.issued)
	default:
		return big.NewInt(1 + int64(s.intn(200)))
	}
}

func sp269Cap(s *sp269Stream, width int, m *sp269SupplyModel, q *big.Int) *big.Int {
	sum := new(big.Int).Set(m.issued)
	if q != nil {
		sum.Add(sum, q)
	}
	switch s.intn(7) {
	case 0, 1:
		return nil
	case 2:
		return sum
	case 3:
		return new(big.Int).Sub(sum, big.NewInt(1))
	case 4:
		return sp269Limit(width)
	case 5:
		return big.NewInt(-1)
	default:
		return new(big.Int).Add(sum, big.NewInt(int64(s.intn(50))))
	}
}

func sp269CloneAccounting(a *supplyAccounting) *supplyAccounting {
	c := &supplyAccounting{nextSupplyNonce: a.nextSupplyNonce}
	if a.cumulativeIssued != nil {
		c.cumulativeIssued = new(big.Int).Set(a.cumulativeIssued)
	}
	if a.liveSupply != nil {
		c.liveSupply = new(big.Int).Set(a.liveSupply)
	}
	return c
}

func sp269SameAccounting(a, b *supplyAccounting) bool {
	eq := func(x, y *big.Int) bool { return (x == nil) == (y == nil) && (x == nil || x.Cmp(y) == 0) }
	return eq(a.cumulativeIssued, b.cumulativeIssued) && eq(a.liveSupply, b.liveSupply) && a.nextSupplyNonce == b.nextSupplyNonce
}

// sp269ExpectAdvance is the independent model of one detached step.
func sp269ExpectAdvance(m *sp269SupplyModel, valid bool, action uint64, increase bool, q, cap *big.Int, width int) (*sp269SupplyModel, bool) {
	if !valid || !sp269Fits(m.issued, width) || !sp269Fits(m.live, width) || !sp269Fits(q, width) || q.Sign() == 0 ||
		m.live.Cmp(m.issued) > 0 || action != m.nonce || m.nonce == math.MaxUint64 || cap != nil && !sp269Fits(cap, width) {
		return nil, false
	}
	next := &sp269SupplyModel{issued: new(big.Int).Set(m.issued), live: new(big.Int).Set(m.live), nonce: m.nonce + 1}
	if increase {
		next.issued.Add(next.issued, q)
		next.live.Add(next.live, q)
		if cap != nil && next.issued.Cmp(cap) > 0 {
			return nil, false
		}
	} else {
		if m.live.Cmp(q) < 0 {
			return nil, false
		}
		next.live.Sub(next.live, q)
	}
	if !sp269Fits(next.issued, width) || !sp269Fits(next.live, width) {
		return nil, false
	}
	return next, true
}

func sp269RunSupply(data []byte, stats sp269Stats) error {
	s := &sp269Stream{data: data}
	widths := []int{1, 2, 4, 8, 32}
	width := widths[s.intn(len(widths))]
	m := &sp269SupplyModel{issued: new(big.Int), live: new(big.Int)}
	cur := newSupplyAccounting()
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: 512}
	r, err := newRootLeafRecords(codec, width)
	if err != nil {
		return fmt.Errorf("fixture: %w", err)
	}
	// The first half of the stream drives the identifier-wide accounting, the
	// second half the per-nonce primitive.
	half := len(data) / 2
	for step := 0; s.pos < half; step++ {
		// Occasionally present a corrupted predecessor: the model of that
		// predecessor is the corrupted value, and every guard must hold.
		probe, pm, valid := cur, m, true
		switch s.intn(16) {
		case 0:
			probe = sp269CloneAccounting(cur)
			probe.liveSupply = new(big.Int).Add(probe.cumulativeIssued, big.NewInt(1))
			pm = &sp269SupplyModel{issued: probe.cumulativeIssued, live: probe.liveSupply, nonce: probe.nextSupplyNonce}
		case 1:
			probe = sp269CloneAccounting(cur)
			probe.nextSupplyNonce = math.MaxUint64
			pm = &sp269SupplyModel{issued: probe.cumulativeIssued, live: probe.liveSupply, nonce: probe.nextSupplyNonce}
		case 2:
			probe = sp269CloneAccounting(cur)
			probe.cumulativeIssued = nil
			valid = false
		}
		action := pm.nonce
		switch s.intn(6) {
		case 0:
			action = pm.nonce + 1
		case 1:
			action = pm.nonce - 1
		}
		increase := s.bool()
		q := sp269Quantity(s, width, pm)
		cap := sp269Cap(s, width, pm, q)
		before := sp269CloneAccounting(probe)
		got, gotErr := probe.advance(action, increase, q, cap, width)
		want, accept := sp269ExpectAdvance(pm, valid, action, increase, q, cap, width)
		desc := fmt.Sprintf("step %d width %d action %d/%d increase %v q %v cap %v issued %v live %v", step, width, action, pm.nonce, increase, q, cap, pm.issued, pm.live)
		if !sp269SameAccounting(before, probe) {
			return fmt.Errorf("%s: predecessor mutated", desc)
		}
		if accept != (gotErr == nil) || accept != (got != nil) {
			return fmt.Errorf("%s: accepted=%v model=%v err=%v", desc, gotErr == nil, accept, gotErr)
		}
		stats.add(fmt.Sprintf("advance/accept=%v", accept))
		if !accept {
			if gotErr != errSupplyAccounting {
				return fmt.Errorf("%s: refusal is not errSupplyAccounting: %v", desc, gotErr)
			}
			continue
		}
		if got.cumulativeIssued.Cmp(want.issued) != 0 || got.liveSupply.Cmp(want.live) != 0 || got.nextSupplyNonce != want.nonce {
			return fmt.Errorf("%s: successor %v/%v/%d, model %v/%v/%d", desc, got.cumulativeIssued, got.liveSupply, got.nextSupplyNonce, want.issued, want.live, want.nonce)
		}
		if got.cumulativeIssued == probe.cumulativeIssued || got.liveSupply == probe.liveSupply {
			return fmt.Errorf("%s: successor shares predecessor storage", desc)
		}
		if probe != cur {
			continue
		}
		// Global safety: issued never decreases, live never exceeds issued.
		if want.issued.Cmp(m.issued) < 0 || want.live.Cmp(want.issued) > 0 {
			return fmt.Errorf("%s: model invariant broken", desc)
		}
		// The accepted state survives the canonical record codec unchanged.
		if err = sp269SupplyRoundTrip(r, got); err != nil {
			return fmt.Errorf("%s: %w", desc, err)
		}
		cur, m = got, want
	}
	return sp269RunNonceSupply(s, r, width, stats)
}

func sp269SupplyRoundTrip(r *rootLeafRecords, a *supplyAccounting) error {
	family := core.SemiFungible
	root := bytes.Repeat([]byte{7}, common.HashSize)
	if a.cumulativeIssued.Sign() == 0 {
		root = bytes.Clone(common.EmptyTrieHash)
	}
	rec := &initializedSupplyState{token: []byte("RWA-abcdef"), family: family, origin: bytes.Repeat([]byte{1}, 32),
		originShard: 1, accounting: a, nonceRoot: root}
	raw, err := r.encodeSupplyRecord(rec)
	if err != nil {
		return fmt.Errorf("record of an accepted state refused: %w", err)
	}
	back, err := r.decodeSupplyRecord(raw)
	if err != nil {
		return fmt.Errorf("record of an accepted state does not decode: %w", err)
	}
	if !sp269SameAccounting(back.accounting, a) {
		return fmt.Errorf("record round trip changed accounting")
	}
	// A single-byte corruption never decodes to a different accepted state.
	if len(raw) > 0 {
		bad := bytes.Clone(raw)
		bad[len(bad)/2] ^= 0x01
		if d, e := r.decodeSupplyRecord(bad); e == nil && sp269SameAccounting(d.accounting, a) && bytes.Equal(d.token, rec.token) &&
			bytes.Equal(d.origin, rec.origin) && bytes.Equal(d.nonceRoot, rec.nonceRoot) && d.originShard == rec.originShard {
			return fmt.Errorf("corrupted record decodes to the original state")
		}
	}
	return nil
}

// sp269RunNonceSupply continues the stream over the per-nonce primitive.
func sp269RunNonceSupply(s *sp269Stream, r *rootLeafRecords, width int, stats sp269Stats) error {
	families := []core.ESDTType{core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta, core.Fungible}
	functions := []string{core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTNFTBurn, "ESDTNFTUpdateAttributes"}
	unique := func(f core.ESDTType) bool { return f == core.NonFungibleV2 || f == core.DynamicNFT }
	nonceFam := func(f core.ESDTType) bool { return f != core.Fungible }
	family := families[s.intn(len(families))]
	var prior *nonceSupply
	for step := 0; !s.exhausted(); step++ {
		if s.intn(32) == 0 { // a fresh leaf, possibly of another family
			family, prior = families[s.intn(len(families))], nil
		}
		fn := functions[s.intn(len(functions))]
		m := &sp269SupplyModel{issued: new(big.Int), live: new(big.Int)}
		if prior != nil {
			m.issued.Set(prior.issued)
			m.live.Set(prior.live)
		}
		q := sp269Quantity(s, width, m)
		var cap *big.Int
		if s.bool() {
			cap = sp269Cap(s, width, m, q)
		}
		// Independent per-nonce model.
		accept := nonceFam(family) && sp269Fits(q, width) && q.Sign() != 0 &&
			(cap == nil || sp269Fits(cap, width) && !unique(family))
		want := &sp269SupplyModel{issued: new(big.Int).Set(m.issued), live: new(big.Int).Set(m.live)}
		if accept {
			switch fn {
			case core.BuiltInFunctionESDTNFTCreate:
				accept = prior == nil
				want.issued.Set(q)
				want.live.Set(q)
			case core.BuiltInFunctionESDTNFTAddQuantity:
				accept = prior != nil && !unique(family)
				if accept {
					want.issued.Add(want.issued, q)
					want.live.Add(want.live, q)
				}
			case core.BuiltInFunctionESDTNFTBurn:
				accept = prior != nil && m.live.Cmp(q) >= 0
				if accept {
					want.live.Sub(want.live, q)
				}
			default:
				accept = false
			}
		}
		if accept {
			accept = sp269Fits(want.issued, width) && sp269Fits(want.live, width) && want.issued.Sign() > 0 &&
				want.live.Cmp(want.issued) <= 0 && (!unique(family) || want.issued.IsUint64() && want.issued.Uint64() == 1) &&
				(fn == core.BuiltInFunctionESDTNFTBurn || cap == nil || want.issued.Cmp(cap) <= 0)
		}
		var priorCopy *nonceSupply
		if prior != nil {
			priorCopy = &nonceSupply{new(big.Int).Set(prior.issued), new(big.Int).Set(prior.live)}
		}
		got, err := r.nonceSupplyAfter(family, fn, prior, q, cap)
		desc := fmt.Sprintf("nonce step %d family %d fn %s q %v cap %v prior %v/%v", step, family, fn, q, cap, m.issued, m.live)
		if priorCopy != nil && (priorCopy.issued.Cmp(prior.issued) != 0 || priorCopy.live.Cmp(prior.live) != 0) {
			return fmt.Errorf("%s: prior mutated", desc)
		}
		if accept != (err == nil) {
			return fmt.Errorf("%s: accepted=%v model=%v err=%v", desc, err == nil, accept, err)
		}
		stats.add(fmt.Sprintf("nonce/accept=%v", accept))
		if !accept {
			continue
		}
		if got.issued.Cmp(want.issued) != 0 || got.live.Cmp(want.live) != 0 {
			return fmt.Errorf("%s: got %v/%v model %v/%v", desc, got.issued, got.live, want.issued, want.live)
		}
		if prior != nil && (got.issued == prior.issued || got.live == prior.live) {
			return fmt.Errorf("%s: successor shares prior storage", desc)
		}
		next := got
		prior = &next
	}
	return nil
}

// TestQualSP269SupplyCampaign is the recorded seeded budget of campaign C1.
func TestQualSP269SupplyCampaign(t *testing.T) {
	seeds, stream := sp269Budget(256, 4096)
	sp269Campaign(t, "supply", seeds, stream, sp269RunSupply)
}

// FuzzSP269SupplyAccounting is the coverage-guided form of campaign C1.
func FuzzSP269SupplyAccounting(f *testing.F) {
	for seed := 0; seed < 8; seed++ {
		f.Add(sp269SeedStream("supply", uint64(seed), 512))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := sp269RunSupply(data, nil); err != nil {
			t.Fatal(err)
		}
	})
}
