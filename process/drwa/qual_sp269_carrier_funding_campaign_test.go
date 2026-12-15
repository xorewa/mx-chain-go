package drwa

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// SP2-69 campaign C3: carrier funding, stateful, with rollback and restart.
//
// Target: CarrierFunding Accept/Outcome/Redrive/Read (carrierFunding.go) on a
// real AccountsDB over a real trie, with active-schedule changes between
// operations, journal reverts and restarts from the committed root.
//
// Independent model (Part A 4.7.4, E.18; the component contract): an effect is
// admitted once, at the price active at admission, only when the gas in hand
// covers source work plus, per leg, destination work, the larger of the two
// mutually exclusive outcomes and completion (no completion in an AdminEffect
// leg); the retained price, never a later schedule, governs every outcome and
// redrive; each leg has at most one outcome and a repeated outcome writes and
// charges nothing; an underfunded outcome or redrive writes nothing; the
// record is never deleted or reopened. A journal revert restores the exact
// prior records; a restart from a committed root reads the same records.

type sp269Prices struct{ active map[string]CarrierPrice }

func (p *sp269Prices) IsInterfaceNil() bool { return p == nil }
func (p *sp269Prices) CarrierPrice(class string) (CarrierPrice, error) {
	price, ok := p.active[class]
	if !ok {
		return CarrierPrice{}, ErrCarrierFunding
	}
	return price, nil
}

type sp269Effect struct {
	price    CarrierPrice
	legs     uint32
	outcomes map[uint32]bool
	redrives uint64
}

func (e *sp269Effect) clone() *sp269Effect {
	c := &sp269Effect{price: e.price, legs: e.legs, outcomes: map[uint32]bool{}, redrives: e.redrives}
	for k, v := range e.outcomes {
		c.outcomes[k] = v
	}
	return c
}

type sp269FundingModel map[string]*sp269Effect

func (m sp269FundingModel) clone() sp269FundingModel {
	c := sp269FundingModel{}
	for k, v := range m {
		c[k] = v.clone()
	}
	return c
}

// sp269Reserve is the model of one reservation in unbounded integers.
func sp269Reserve(class string, price CarrierPrice, legs uint32, available uint64) (legGas, total uint64, err error) {
	completion := price.Completion
	if class == AdminEffectCarrierClass {
		completion = 0
	}
	outcome := price.Success
	if price.Refund > outcome {
		outcome = price.Refund
	}
	maxU64 := new(big.Int).SetUint64(^uint64(0))
	leg := new(big.Int).SetUint64(price.Destination)
	leg.Add(leg, new(big.Int).SetUint64(outcome))
	leg.Add(leg, new(big.Int).SetUint64(completion))
	// The per-leg sum is formed with the source-free prefix, as the source
	// work is added once below.
	if leg.Cmp(maxU64) > 0 {
		return 0, 0, ErrCarrierFunding
	}
	sum := new(big.Int).Mul(leg, new(big.Int).SetUint64(uint64(legs)))
	sum.Add(sum, new(big.Int).SetUint64(price.Source))
	if sum.Cmp(maxU64) > 0 {
		return 0, 0, ErrCarrierFunding
	}
	if sum.Sign() == 0 {
		return 0, 0, ErrCarrierFunding
	}
	if sum.Uint64() > available {
		return 0, 0, ErrCarrierUnderfunded
	}
	return leg.Uint64(), sum.Uint64(), nil
}

type sp269FundingWorld struct {
	t       *testing.T
	store   *qualNativeStore
	prices  *sp269Prices
	funding *CarrierFunding
	block   *sp223Block
}

func (w *sp269FundingWorld) build() {
	var err error
	w.funding, err = NewCarrierFunding(ArgsCarrierFunding{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: w.block, Prices: w.prices, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(w.t, err)
}

func sp269NewFundingWorld(t *testing.T) *sp269FundingWorld {
	store := qualRegistrationStore(t, 0)
	budget := make([]byte, 32)
	budget[7], budget[15], budget[23] = 1, byte(len(sp223BudgetKey)+32), 10
	qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
	_, err := store.Commit()
	require.NoError(t, err)
	w := &sp269FundingWorld{t: t, store: store, prices: &sp269Prices{active: map[string]CarrierPrice{}},
		block: &sp223Block{epoch: 10, hash: qualA38Hash([]byte("sp269 block")), header: []byte("header")}}
	w.build()
	return w
}

func (w *sp269FundingWorld) restart() {
	root, err := w.store.Commit()
	require.NoError(w.t, err)
	args, _ := qualContainmentArgs(w.t, w.store.backing)
	adb, err := state.NewAccountsDB(args)
	require.NoError(w.t, err)
	require.NoError(w.t, adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	w.store = &qualNativeStore{AccountsAdapter: adb, backing: w.store.backing}
	w.build()
}

func sp269Price(s *sp269Stream) CarrierPrice {
	pick := func() uint64 {
		switch s.intn(10) {
		case 0:
			return 0
		case 1:
			return ^uint64(0) / uint64(1+s.intn(4))
		default:
			return uint64(s.intn(40))
		}
	}
	return CarrierPrice{Source: pick(), Destination: pick(), Success: pick(), Refund: pick(), Completion: pick()}
}

func sp269Gas(s *sp269Stream, around uint64) uint64 {
	switch s.intn(6) {
	case 0:
		return around
	case 1:
		if around > 0 {
			return around - 1
		}
		return 0
	case 2:
		return around + 1
	case 3:
		return ^uint64(0)
	default:
		return around + uint64(s.intn(100))
	}
}

func (w *sp269FundingWorld) check(model sp269FundingModel, classes []string, effects [][]byte, trace *sp269Trace) {
	for _, class := range classes {
		for _, effect := range effects {
			got, err := w.funding.Read(class, effect)
			require.NoError(w.t, err, "%s", trace)
			want := model[class+"/"+string(effect)]
			if want == nil {
				require.Nil(w.t, got, "never admitted reads absent\n%s", trace)
				continue
			}
			require.NotNil(w.t, got, "%s", trace)
			require.Equal(w.t, want.price, got.Price, "retained price\n%s", trace)
			require.Equal(w.t, want.legs, got.Legs, "%s", trace)
			require.Equal(w.t, want.redrives, got.Redrives, "%s", trace)
			applied := uint32(0)
			for leg := uint32(0); leg < 256; leg++ {
				require.Equal(w.t, want.outcomes[leg], got.HasOutcome(leg), "leg %d outcome\n%s", leg, trace)
				if want.outcomes[leg] {
					applied++
				}
			}
			phase := CarrierOutcome
			switch applied {
			case 0:
				phase = CarrierOpen
			case want.legs:
				phase = CarrierTerminal
			}
			require.Equal(w.t, phase, got.Phase, "phase\n%s", trace)
		}
	}
}

func sp269RunFunding(t *testing.T, data []byte, stats sp269Stats) {
	s := &sp269Stream{data: data}
	w := sp269NewFundingWorld(t)
	classes := []string{AdminEffectCarrierClass, ActivationStateCarrierClass, "sp269/unpriced"}
	w.prices.active[AdminEffectCarrierClass] = CarrierPrice{Source: 3, Destination: 11, Success: 4, Refund: 2, Completion: 5}
	w.prices.active[ActivationStateCarrierClass] = CarrierPrice{Source: 1, Destination: 7, Success: 2, Refund: 9, Completion: 3}
	effects := [][]byte{[]byte("effect-0"), []byte("effect-1"), []byte("effect-2"), []byte("effect-3")}
	model := sp269FundingModel{}
	var snapModel sp269FundingModel
	snapJournal := -1
	trace := &sp269Trace{}
	for step := 0; !s.exhausted(); step++ {
		class := classes[s.intn(len(classes))]
		effect := effects[s.intn(len(effects))]
		id := class + "/" + string(effect)
		e := model[id]
		switch op := s.intn(20); {
		case op < 6: // Accept
			legs := uint32(s.intn(5))
			if s.intn(16) == 0 {
				legs = uint32(255 + s.intn(2))
			}
			price, priced := w.prices.active[class]
			var around uint64
			if priced {
				if _, total, err := sp269Reserve(class, price, legs, ^uint64(0)); err == nil {
					around = total
				}
			}
			available := sp269Gas(s, around)
			var wantErr error
			var legGas, total uint64
			switch {
			case legs == 0 || legs > 255 || e != nil:
				wantErr = ErrCarrierFunding
			case !priced:
				wantErr = ErrCarrierFunding
			default:
				legGas, total, wantErr = sp269Reserve(class, price, legs, available)
			}
			trace.add("%d accept %s legs %d available %d price %+v -> %v", step, id, legs, available, price, wantErr)
			journal := w.store.JournalLen()
			got, err := w.funding.Accept(class, effect, legs, available)
			stats.add(fmt.Sprintf("accept/ok=%v", wantErr == nil))
			if wantErr != nil {
				require.ErrorIs(t, err, wantErr, "%s", trace)
				require.Equal(t, journal, w.store.JournalLen(), "a refused admission writes nothing\n%s", trace)
				break
			}
			require.NoError(t, err, "%s", trace)
			require.Equal(t, price, got.Price, "%s", trace)
			require.Equal(t, legs, got.Legs, "%s", trace)
			require.Equal(t, legGas, got.LegGas, "%s", trace)
			require.Equal(t, total, got.Total, "%s", trace)
			require.Equal(t, available-total, got.Remaining, "%s", trace)
			model[id] = &sp269Effect{price: price, legs: legs, outcomes: map[uint32]bool{}}
		case op < 11: // Outcome
			var leg uint32
			var around uint64
			if e != nil {
				leg = uint32(s.intn(int(e.legs) + 1))
				around = e.price.Completion
			}
			provided := sp269Gas(s, around)
			journal := w.store.JournalLen()
			got, err := w.funding.Outcome(class, effect, leg, provided)
			trace.add("%d outcome %s leg %d provided %d", step, id, leg, provided)
			switch {
			case e == nil || leg >= e.legs:
				stats.add("outcome/refused")
				require.Error(t, err, "%s", trace)
				require.Equal(t, journal, w.store.JournalLen(), "%s", trace)
			case e.outcomes[leg]:
				stats.add("outcome/repeat")
				require.NoError(t, err, "%s", trace)
				require.False(t, got.Applied, "a leg has one outcome\n%s", trace)
				require.Equal(t, provided, got.Remaining, "a repeated outcome is not charged\n%s", trace)
				require.Zero(t, got.Completion, "%s", trace)
				require.Equal(t, journal, w.store.JournalLen(), "a repeated outcome writes nothing\n%s", trace)
			case provided < e.price.Completion:
				stats.add("outcome/underfunded")
				require.ErrorIs(t, err, ErrCarrierUnderfunded, "%s", trace)
				require.Equal(t, journal, w.store.JournalLen(), "%s", trace)
			default:
				stats.add("outcome/applied")
				require.NoError(t, err, "%s", trace)
				e.outcomes[leg] = true
				terminal := uint32(len(e.outcomes)) == e.legs
				require.True(t, got.Applied, "%s", trace)
				require.Equal(t, terminal, got.Terminal, "%s", trace)
				require.Equal(t, e.price.Completion, got.Completion, "the retained completion, never the active one\n%s", trace)
				require.Equal(t, provided-e.price.Completion, got.Remaining, "%s", trace)
			}
		case op < 14: // Redrive
			var leg uint32
			var around uint64
			if e != nil {
				leg = uint32(s.intn(int(e.legs) + 1))
				if _, total, err := sp269Reserve(class, e.price, 1, ^uint64(0)); err == nil {
					around = total
				}
			}
			available := sp269Gas(s, around)
			journal := w.store.JournalLen()
			got, err := w.funding.Redrive(class, effect, leg, available)
			trace.add("%d redrive %s leg %d available %d", step, id, leg, available)
			if e == nil || leg >= e.legs || e.outcomes[leg] {
				stats.add("redrive/refused")
				require.Error(t, err, "%s", trace)
				require.Equal(t, journal, w.store.JournalLen(), "%s", trace)
				break
			}
			legGas, total, wantErr := sp269Reserve(class, e.price, 1, available)
			if wantErr != nil {
				stats.add("redrive/unfunded")
				require.ErrorIs(t, err, wantErr, "%s", trace)
				require.Equal(t, journal, w.store.JournalLen(), "%s", trace)
				break
			}
			stats.add("redrive/ok")
			require.NoError(t, err, "%s", trace)
			require.Equal(t, e.price, got.Price, "a redrive uses the retained price\n%s", trace)
			require.Equal(t, legGas, got.LegGas, "%s", trace)
			require.Equal(t, total, got.Total, "%s", trace)
			e.redrives++
		case op < 16: // a new active schedule for new admissions only
			if class != "sp269/unpriced" {
				w.prices.active[class] = sp269Price(s)
				trace.add("%d reprice %s %+v", step, class, w.prices.active[class])
			}
		case op == 16: // open a journal snapshot
			snapJournal, snapModel = w.store.JournalLen(), model.clone()
			trace.add("%d snapshot at %d", step, snapJournal)
		case op == 17: // revert to the snapshot
			if snapJournal >= 0 {
				require.NoError(t, w.store.RevertToSnapshot(snapJournal))
				model, snapJournal = snapModel.clone(), -1
				trace.add("%d revert", step)
				stats.add("revert")
			}
		default: // commit and restart from the committed root
			w.restart()
			snapJournal = -1
			trace.add("%d restart", step)
			stats.add("restart")
		}
		w.check(model, classes, effects, trace)
	}
}

// TestQualSP269CarrierFundingCampaign is the recorded seeded budget of C3.
func TestQualSP269CarrierFundingCampaign(t *testing.T) {
	seeds, stream := sp269Budget(48, 3072)
	stats := sp269Stats{}
	for seed := 0; seed < seeds; seed++ {
		data := sp269SeedStream("carrier-funding", uint64(seed), stream)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) { sp269RunFunding(t, data, stats) })
	}
	t.Logf("carrier funding: %d seeds x %d stream bytes; outcomes: %s", seeds, stream, stats)
}

// FuzzSP269CarrierFunding is the coverage-guided form of campaign C3.
func FuzzSP269CarrierFunding(f *testing.F) {
	for seed := 0; seed < 4; seed++ {
		f.Add(sp269SeedStream("carrier-funding", uint64(seed), 512))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		sp269RunFunding(t, data, nil)
	})
}
