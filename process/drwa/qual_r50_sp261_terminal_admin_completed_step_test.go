package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Only the separately owning canonical result is supplied. The original
// metachain AdminEffects history, funding/outcomes and effect removal are
// native. Destination role mutation/authority/positive admission is NOT
// established by this fixture.
type qualR50TerminalAckItem struct {
	shard                uint32
	origin, raw, witness []byte
}
type qualR50TerminalAdminAckSource struct {
	items       map[string]qualR50TerminalAckItem
	unavailable bool
}

func (s *qualR50TerminalAdminAckSource) IsInterfaceNil() bool { return s == nil }
func (s *qualR50TerminalAdminAckSource) ReadFinalItem(shard uint32, key, w []byte) ([]byte, []byte, error) {
	item, ok := s.items[string(key)]
	if s.unavailable || !ok || item.shard != shard || !bytes.Equal(item.witness, w) {
		return nil, nil, errors.New("TEST ONLY canonical admin result unavailable")
	}
	return bytes.Clone(item.origin), bytes.Clone(item.raw), nil
}

func TestQualR50SP261TerminalAdminNativeACKSet(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		t.Run(profile, func(t *testing.T) {
			store, roots, effects, _, h := qualR50LocalTerminalFixture(t, profile, core.MetachainShardId, "")
			c := roots.codec
			h.lifecycle = "WIND_DOWN"
			h.binding.Action = c.hasher.Compute("TEST ONLY exact retirement GAS")
			k, e := lifecycleSealKey(c, h.binding.Token)
			require.NoError(t, e)
			v, e := lifecycleSealRecord(c, h.binding.Token, h.binding.CEBEpoch, h.lifecycle)
			require.NoError(t, e)
			qualRecordPut(t, store, k, v)
			_, e = store.Commit()
			require.NoError(t, e)
			meta := sp223New(t, sp223Ample())
			// TEST ONLY initialized registration budget from the existing
			// convergence fixture: native histories retain against it.
			budgetAccount, e := meta.records.codec.state.systemAccount()
			require.NoError(t, e)
			budget, _, e := budgetAccount.RetrieveValue([]byte(sp223BudgetKey))
			require.NoError(t, e)
			qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
			_, e = store.Commit()
			require.NoError(t, e)
			limits := sp223Ample()
			canonical := &qualR50TerminalAdminAckSource{items: map[string]qualR50TerminalAckItem{}}
			build := func() (*AdminEffects, *RollbackContainment) {
				f, e := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: c.marshaller, Hasher: c.hasher,
					Block: meta.block, Prices: &sp232Prices{price: sp232Price()}, Limits: limits, RecordBytes: c.maxBytes})
				require.NoError(t, e)
				a, e := NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: c.marshaller, Hasher: c.hasher,
					Domain: func() []byte { return sp232Domain }, Funding: f, Block: meta.block, Evidence: canonical, Limits: limits,
					RecordBytes: c.maxBytes, Shards: h.executionShards})
				require.NoError(t, e)
				require.NoError(t, a.SetOpenEffects(effects))
				o, e := NewRollbackContainment(store)
				require.NoError(t, e)
				return a, o
			}
			a, owner := build()
			// History is normally installed at the same native registration as the
			// already-initialized accumulator. This fixture joins the actual owner.
			require.NoError(t, a.initializeHistory(h.binding.Token))
			_, e = store.Commit()
			require.NoError(t, e)
			owner, e = NewRollbackContainment(store)
			require.NoError(t, e)
			step := terminalAdminLastUseStep{binding: h.binding, planHash: c.hasher.Compute("TEST ONLY immutable terminal plan"), semanticsHash: h.semanticsHash, index: 2, capability: core.ESDTRoleLocalMint}
			// TEST ONLY exact immutable plan and original operation identity. The
			// fixture supplies expected native destination state, not authority.
			r := AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: c.hasher.Compute("TEST ONLY original admin operation"),
				TokenID: h.binding.Token, TokenType: []byte(core.FungibleESDT), Binding: "TERMINAL", Epoch: h.binding.CEBEpoch,
				ActionID: h.binding.Action, PlanDigest: step.planHash, PlanStep: &step.index,
				Payload: sp232Payload(core.BuiltInFunctionUnSetESDTRole, h.binding.Token, []byte(step.capability)),
				Legs: []AdminEffectLeg{
					{Shard: 0, Target: bytes.Repeat([]byte{9}, 32), Predecessor: c.hasher.Compute("TEST ONLY prior target 0"), Result: c.hasher.Compute("TEST ONLY result 0")},
					{Shard: 1, Target: bytes.Repeat([]byte{8}, 32), Predecessor: c.hasher.Compute("TEST ONLY prior target 1"), Result: c.hasher.Compute("TEST ONLY result 1")},
				}}
			var id []byte
			require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
				out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
				var e error
				id, _, e = a.Open(out, r, 100000)
				return out, e
			}))
			_, _, e = owner.Commit()
			require.NoError(t, e)
			owner, e = NewRollbackContainment(store)
			require.NoError(t, e)
			carrier, e := a.carrier()
			require.NoError(t, e)
			proofs := [][]byte{[]byte("TEST ONLY final item leg 0"), []byte("TEST ONLY final item leg 1")}
			for i, leg := range r.Legs {
				raw, e := a.Leg(id, uint32(i))
				require.NoError(t, e)
				envelope, e := carrier.decode(raw)
				require.NoError(t, e)
				key, e := carrier.appliedKey(id, envelope.legID)
				require.NoError(t, e)
				canonical.items[string(key)] = qualR50TerminalAckItem{shard: leg.Shard, raw: raw, witness: proofs[i],
					origin: c.hasher.Compute(string(proofs[i]))}
			}
			_, e = readTerminalAdminACKSet(a, h, step, r, proofs)
			require.Error(t, e, "open planned step is not completed")
			for i := range r.Legs {
				require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
					p, e := a.Acknowledge(id, uint32(i), proofs[i], 35)
					require.NoError(t, e)
					require.Equal(t, i == len(r.Legs)-1, p.Closed)
					return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, e
				}))
				_, _, e = owner.Commit()
				require.NoError(t, e)
				owner, e = NewRollbackContainment(store)
				require.NoError(t, e)
				if i == 0 {
					_, e = readTerminalAdminACKSet(a, h, step, r, proofs)
					require.Error(t, e, "one ACK is not an ACK_SET")
				}
			}
			root, j := qualSP224State(t, store)
			got, e := readTerminalAdminACKSet(a, h, step, r, proofs)
			require.NoError(t, e)
			require.Len(t, got, 32)
			after, j2 := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, j, j2)
			canonical.unavailable = true
			_, e = readTerminalAdminACKSet(a, h, step, r, proofs)
			require.Error(t, e)
			canonical.unavailable = false
			// Ordinary unavailable native storage/codec services, including
			// during reconstruction of the exact retained complete step.
			fault, restore := sp238Faulted(store, errors.New("TEST ONLY native read unavailable"))
			observed, e := readTerminalAdminACKSet(a, h, step, r, proofs)
			require.NoError(t, e)
			require.Equal(t, got, observed)
			reads, loads := fault.reads, fault.loads
			// Member, seal, two CEB reads, activation, history, funding, open.
			require.Equal(t, 8, reads)
			// Initial system account, funding and open effect.
			require.Equal(t, 3, loads)
			for n := 1; n <= reads; n++ {
				fault.reads, fault.loads, fault.failRead = 0, 0, n
				value, e := readTerminalAdminACKSet(a, h, step, r, proofs)
				require.Error(t, e, "native read %d", n)
				require.Nil(t, value)
				// The CEB reader owns its existing separate refusal class.
				// Every other data read preserves the underlying native cause.
				if n == 3 || n == 4 {
					require.ErrorIs(t, e, errTerminalEvidenceReadback)
				} else {
					require.ErrorIs(t, e, fault.failure)
					require.NotErrorIs(t, e, errTerminalAdminLastUse)
				}
				readRoot, readJournal := qualSP224State(t, store)
				require.Equal(t, root, readRoot)
				require.Equal(t, j, readJournal)
			}
			fault.failRead = 0
			for n := 1; n <= loads; n++ {
				fault.reads, fault.loads, fault.failLoad = 0, 0, n
				value, e := readTerminalAdminACKSet(a, h, step, r, proofs)
				require.Error(t, e, "native load %d", n)
				require.ErrorIs(t, e, fault.failure)
				require.NotErrorIs(t, e, errTerminalAdminLastUse)
				require.Nil(t, value)
				loadRoot, loadJournal := qualSP224State(t, store)
				require.Equal(t, root, loadRoot)
				require.Equal(t, j, loadJournal)
			}
			restore()
			// Round 57: a missing trie node at every read and load keeps
			// the node-local class and cause, the CEB reads included.
			qualR57EveryPositionNodeLocal(t, store, func() error {
				_, e := readTerminalAdminACKSet(a, h, step, r, proofs)
				return e
			}, "terminal admin ACK set")
			original := a.codec.marshaller
			calls, fail := 0, 0
			a.codec.marshaller = &marshallerMock.MarshalizerStub{
				MarshalCalled: func(v interface{}) ([]byte, error) {
					calls++
					if calls == fail {
						return nil, errors.New("TEST ONLY codec unavailable")
					}
					return original.Marshal(v)
				}, UnmarshalCalled: original.Unmarshal,
			}
			_, e = readTerminalAdminACKSet(a, h, step, r, proofs)
			require.NoError(t, e)
			count := calls
			for n := 1; n <= count; n++ {
				calls, fail = 0, n
				_, e = readTerminalAdminACKSet(a, h, step, r, proofs)
				require.Error(t, e, "native marshal %d", n)
			}
			a.codec.marshaller = original
			_, e = readTerminalAdminACKSet(nil, h, step, r, proofs)
			require.Error(t, e)
			incomplete := r
			incomplete.TokenType = nil
			_, e = readTerminalAdminACKSet(a, h, step, incomplete, proofs)
			require.Error(t, e)
			incomplete = r
			incomplete.Payload = nil
			_, e = readTerminalAdminACKSet(a, h, step, incomplete, proofs)
			require.Error(t, e)
			_, e = readTerminalAdminACKSet(a, h, step, r, nil)
			require.Error(t, e)
			_, e = readTerminalAdminACKSet(a, h, step, r, [][]byte{proofs[0], nil})
			require.Error(t, e)
			domain := a.args.Domain
			a.args.Domain = func() []byte { return nil }
			_, e = readTerminalAdminACKSet(a, h, step, r, proofs)
			require.Error(t, e)
			a.args.Domain = domain
			after, j2 = qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, j, j2)
			store = qualSP224Reopen(t, store)
			c, e = newRegistrationRecords(store, c.marshaller, c.hasher, c.maxBytes)
			require.NoError(t, e)
			effects, e = NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: c.marshaller, Hasher: c.hasher, RecordBytes: c.maxBytes})
			require.NoError(t, e)
			a, _ = build()
			again, e := readTerminalAdminACKSet(a, h, step, r, proofs)
			require.NoError(t, e)
			require.Equal(t, got, again)
		})
	}
}
