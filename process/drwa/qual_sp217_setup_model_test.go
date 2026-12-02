package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-17 model S5/P08 v1, restricted to the lifecycle ordering and readiness
// premises in Plan L436, L453, L560-567 and tracker SP2-37/SP2-38 (L78-79).
// This is deliberately not a model of registration, activation, certificate
// encoding, supply, funding, or production readiness providers. The fixture
// supplies completed seal/quiescence evidence for the OPEN submodel.
type sp217SetupState struct {
	phase string
	ready bool
}

type sp217SetupAction struct {
	target     string
	authorized bool
}

func sp217SetupExpected(s sp217SetupState, a sp217SetupAction) (sp217SetupState, bool) {
	if !a.authorized || !s.ready {
		return s, false
	}
	switch {
	case s.phase == "SETUP" && a.target == "SETUP_SEALED":
		return sp217SetupState{"SETUP_SEALED", true}, true
	case s.phase == "SETUP_SEALED" && a.target == "OPEN":
		return sp217SetupState{"OPEN", true}, true
	default:
		return s, false
	}
}

func sp217SetupProduct(x *qualSetupLifecycleFixture, a sp217SetupAction) error {
	x.h.admin = a.authorized
	switch a.target {
	case "SETUP_SEALED":
		return x.advance(a.target, "READY")
	case "OPEN":
		return x.advance(a.target, "SEALED", "QUIESCENCE")
	default:
		panic("action outside bounded model")
	}
}

// Enumerate the complete graph for this projection from two initial
// partitions (all readiness evidence complete or one ACK pending). Each
// reachable state is reconstructed independently, via a shortest accepted
// path, and subjected to each action using the real setup lifecycle writer.
// The model has two forward lifecycle transitions, hence path bound 2.
// Rejections are self-loops and must preserve the native root and journal.
func TestQualSP217SetupOrderingModelV1(t *testing.T) {
	actions := []sp217SetupAction{
		{"SETUP_SEALED", true}, {"OPEN", true},
		{"SETUP_SEALED", false}, {"OPEN", false},
	}
	type node struct {
		state sp217SetupState
		path  []sp217SetupAction
	}
	for _, ready := range []bool{false, true} {
		t.Run(fmt.Sprintf("ready=%t", ready), func(t *testing.T) {
			initial := sp217SetupState{"SETUP", ready}
			nodes := []node{{state: initial}}
			seen := map[sp217SetupState]bool{initial: true}
			for i := 0; i < len(nodes); i++ {
				n := nodes[i]
				require.LessOrEqual(t, len(n.path), 2)
				require.True(t, n.state.phase == "SETUP" || n.state.ready)
				for _, a := range actions {
					next, admitted := sp217SetupExpected(n.state, a)
					if admitted && !seen[next] {
						seen[next] = true
						path := append(append([]sp217SetupAction{}, n.path...), a)
						nodes = append(nodes, node{next, path})
					}
					t.Run(fmt.Sprintf("%s/%s/authorized=%t", n.state.phase, a.target, a.authorized), func(t *testing.T) {
						x := qualSetupLifecycleWithPendingReady(t, !ready)
						t.Cleanup(x.f.x.f.end)
						for _, prior := range n.path {
							require.NoError(t, sp217SetupProduct(x, prior))
						}
						require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), qualA38U64(1), []byte(n.state.phase)), x.lrc(t))
						store := x.f.x.f.store
						root, err := store.RootHash()
						require.NoError(t, err)
						journal := store.JournalLen()
						err = sp217SetupProduct(x, a)
						if admitted {
							require.NoError(t, err)
						} else {
							require.Error(t, err)
							after, e := store.RootHash()
							require.NoError(t, e)
							require.Equal(t, root, after)
							require.Equal(t, journal, store.JournalLen())
						}
						require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), qualA38U64(1), []byte(next.phase)), x.lrc(t))
					})
				}
			}
			// Progress is conditional on completed readiness and authority.
			// The pending partition is an explicit wait/refusal boundary, not
			// an availability proof for the missing evidence producer.
			if !ready {
				require.Len(t, nodes, 1)
				return
			}
			require.Len(t, nodes, 3)
			for _, n := range nodes {
				s := n.state
				for step := 0; step < 2 && s.phase != "OPEN"; step++ {
					progress := false
					for _, a := range actions {
						if next, ok := sp217SetupExpected(s, a); ok {
							s, progress = next, true
							break
						}
					}
					require.True(t, progress)
				}
				require.Equal(t, "OPEN", s.phase)
			}
		})
	}
}

// S5/P08 v1 readiness census. Three execution shards are a test topology
// consistent with Plan L542; the test does not select a deployment limit.
// Plan L436/L453/L567 and tracker SP2-37 require monotonic sealing with
// lagging-shard composition. Model readiness as the set of acknowledged
// required shards: sealing needs the entire set, not an ACK count from a
// subset. For every subset, exercise completion and the real writer, then
// supply the missing evidence to demonstrate conditional bounded progress.
func TestQualSP217SetupReadinessModelV1(t *testing.T) {
	const all = uint8(0b111)
	for mask := uint8(0); mask <= all; mask++ {
		t.Run(fmt.Sprintf("readiness=%03b", mask), func(t *testing.T) {
			w := sp237New(t)
			ready := w.ready()
			require.NoError(t, w.life.phases.create(ready))
			add := func(shard int) {
				w.produce(ready, w.shards[shard])
				require.NoError(t, w.acknowledge(ready, w.shards[shard]))
			}
			for shard := 0; shard < 3; shard++ {
				if mask&(1<<shard) != 0 {
					add(shard)
				}
			}
			require.Equal(t, sp237Record(sp237Token, 1, "SETUP"), w.held())
			if mask != all {
				w.denied("incomplete readiness", func() error { return w.life.phases.complete(ready) })
				w.denied("incomplete readiness cannot seal", func() error {
					return w.advance("SETUP_SEALED", ready)
				})
				require.Equal(t, sp237Record(sp237Token, 1, "SETUP"), w.held())
			}
			// Progress witness: canonical ACKs of all remaining required
			// shards followed by completion and the seal. At most 5 steps.
			steps := 2
			for shard := 0; shard < 3; shard++ {
				if mask&(1<<shard) == 0 {
					add(shard)
					steps++
				}
			}
			require.LessOrEqual(t, steps, 5)
			require.NoError(t, w.life.phases.complete(ready))
			require.NoError(t, w.advance("SETUP_SEALED", ready))
			require.Equal(t, sp237Record(sp237Token, 1, "SETUP_SEALED"), w.held())
		})
	}
}

// S5/P01 V-1, Plan L377/L383/L387: With the other activation premises
// satisfied, the consumed registration plan must equal the genesis plan.
// A mismatch preserves registration and all activation/genesis state;
// a later matching request may proceed. The domain consists of the two
// valid plans, not all encoded inputs or the omitted K.13 cases.
func TestQualSP217ActivationPlanModelV1(t *testing.T) {
	plans := []string{"burn-and-retire", "preserve-and-close"}
	for _, registered := range plans {
		for _, proposed := range plans {
			t.Run(registered+"/"+proposed, func(t *testing.T) {
				x := qualActivationForPlan(t, registered)
				t.Cleanup(x.f.end)
				store := x.f.store
				token := []byte(qualActivationToken)
				id := x.f.owner.id
				intentKey := append([]byte(registrationIntentPrefix), id...)
				associationKey := append([]byte(registrationAssociationPrefix), token...)
				memberKey := append([]byte(registryMemberKeyPrefix), token...)
				activationKey := append([]byte(registrationActivationPrefix), token...)
				genesisKey := append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, qualA38U64(1))...)
				lrcKey := append([]byte(lifecycleRecordPrefix), qualRecordFrame(token)...)
				intent := qualRecordFrame(x.f.verify.body, []byte("CONSUMED"), token)
				association := qualActivationValue(t, store, associationKey)
				require.NotEmpty(t, association)
				invariant := func() {
					require.Equal(t, intent, qualActivationValue(t, store, intentKey))
					require.Equal(t, association, qualActivationValue(t, store, associationKey))
					require.Equal(t, []byte{1}, qualActivationValue(t, store, memberKey))
					require.Equal(t, qualA38U64(1), qualActivationValue(t, store, []byte(registryCountKey)))
				}
				invariant()
				require.Equal(t, qualRecordFrame(token, id, []byte("BootstrapDeny")), qualActivationValue(t, store, activationKey))
				root, err := store.RootHash()
				require.NoError(t, err)
				journal := store.JournalLen()
				x.h.view.closurePlan = []byte(proposed)
				err = x.activate()
				if proposed != registered {
					require.Error(t, err)
					after, e := store.RootHash()
					require.NoError(t, e)
					require.Equal(t, root, after)
					require.Equal(t, journal, store.JournalLen())
					require.Equal(t, qualRecordFrame(token, id, []byte("BootstrapDeny")), qualActivationValue(t, store, activationKey))
					require.Empty(t, qualActivationValue(t, store, genesisKey))
					require.Empty(t, qualActivationValue(t, store, lrcKey))
					invariant()
					// Bound 1 after refusal: the registered plan remains
					// available to a fresh lawful activation request.
					x.h.view.closurePlan = []byte(registered)
					err = x.activate()
				}
				require.NoError(t, err)
				require.Equal(t, qualRecordFrame(token, id, []byte("Active")), qualActivationValue(t, store, activationKey))
				require.Equal(t, x.genesis, qualActivationValue(t, store, genesisKey))
				require.Equal(t, qualRecordFrame(token, qualA38U64(1), []byte("SETUP")), qualActivationValue(t, store, lrcKey))
				invariant()
			})
		}
	}
}

// S5/P08 v2. Architecture §4.1 Step 5 (L2487–2503) specifies the
// shard seal census and forward-only OPEN propagation. For three execution
// shards the model state is (meta lifecycle, seal set, open set). Quiescence,
// administration and supply premises are held satisfied by the fixture;
// no claim is made about their producers. All six orders of each of the two
// independent deliveries are enumerated, including every reachable prefix.
func TestQualSP217SealPropagationModelV2(t *testing.T) {
	orders := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	const all = uint8(7)
	for _, sealOrder := range orders {
		for _, openOrder := range orders {
			t.Run(fmt.Sprintf("seal=%v/open=%v", sealOrder, openOrder), func(t *testing.T) {
				w := sp237New(t)
				ready, sealed, quiescent := w.ready(), w.sealed(), w.quiescent()
				require.NoError(t, w.life.phases.create(ready))
				for _, shard := range w.shards {
					w.produce(ready, shard)
					require.NoError(t, w.acknowledge(ready, shard))
				}
				require.NoError(t, w.life.phases.complete(ready))
				require.NoError(t, w.advance("SETUP_SEALED", ready))
				require.NoError(t, w.life.phases.create(sealed))
				legs := w.replicate("SETUP_SEALED", w.binding(sealed))
				require.NoError(t, w.life.phases.create(quiescent))
				for _, shard := range w.shards {
					w.produce(quiescent, shard)
					require.NoError(t, w.acknowledge(quiescent, shard))
				}
				require.NoError(t, w.life.phases.complete(quiescent))

				var sealSet, openSet uint8
				meta := "SETUP_SEALED"
				check := func() {
					require.Equal(t, sp237Record(sp237Token, 1, meta), w.held())
					require.Zero(t, openSet&^sealSet)
					if meta == "OPEN" {
						require.Equal(t, all, sealSet)
					}
					for i, shard := range w.shards {
						expected := "SETUP"
						if sealSet&(1<<i) != 0 {
							expected = "SETUP_SEALED"
						}
						if openSet&(1<<i) != 0 {
							expected = "OPEN"
						}
						require.Equal(t, sp237Record(sp237Token, 1, expected), shard.sp237Held(sp237Token))
					}
				}
				check()
				for _, id := range sealOrder {
					// A strict subset cannot complete the seal census.
					w.denied("seal census incomplete", func() error { return w.life.phases.complete(sealed) })
					w.denied("OPEN waits for all seal acknowledgements", func() error {
						return w.advance("OPEN", sealed, quiescent)
					})
					out, err := w.deliver(w.shards[id], legs[id])
					require.NoError(t, err)
					_, receipt, err := w.origin.Outcome(sp237Callback(uint32(id), out))
					require.NoError(t, err)
					require.True(t, receipt.Applied)
					require.NoError(t, w.acknowledge(sealed, w.shards[id]))
					sealSet |= 1 << id
					check()
				}
				require.Equal(t, all, sealSet)
				require.NoError(t, w.life.phases.complete(sealed))
				require.NoError(t, w.advance("OPEN", sealed, quiescent))
				meta = "OPEN"
				check()
				open := w.replicate("OPEN", nil)
				for _, id := range openOrder {
					_, err := w.deliver(w.shards[id], open[id])
					require.NoError(t, err)
					openSet |= 1 << id
					check()
				}
				// Every prefix lies on an exhibited successful continuation:
				// at most three seal deliveries, completion, OPEN, and
				// three OPEN deliveries, with canonical outcomes available.
				require.Equal(t, all, openSet)
			})
		}
	}
}

// S5/P01 v2 registration atomicity projection. Architecture L2507–2509:
// pre-creation failure leaves OPEN; successful atomic creation consumes the
// intent once. P01 requires all seven families. For each family and both
// closure plans, exhaust the two-state relation: native creation succeeds or
// fails from OPEN, and either attempt from CONSUMED is refused. Other
// authentication/admission premises are held satisfied.
func TestQualSP217RegistrationRetryModelV2(t *testing.T) {
	families := []string{
		core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT,
	}
	for _, family := range families {
		for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
			t.Run(family+"/"+plan, func(t *testing.T) {
				f := qualRegistrationAdmissionForPlan(t, family, plan)
				t.Cleanup(f.end)
				const token = "TOKEN-abcdef"
				consumed := false
				intentKey := registrationIntentPrefix + string(f.owner.id)
				check := func() {
					want := qualRecordFrame(f.verify.body, []byte("OPEN"), nil)
					if consumed {
						want = qualRecordFrame(f.verify.body, []byte("CONSUMED"), []byte(token))
					}
					require.Equal(t, want, qualRegistryValue(t, f.store, intentKey))
					if consumed {
						require.Equal(t, qualA38U64(1), qualRegistryValue(t, f.store, registryCountKey))
						require.Equal(t, []byte{1}, qualRegistryValue(t, f.store, registryMemberKeyPrefix+token))
						require.Equal(t, qualRecordFrame([]byte(token), f.owner.id, []byte("BootstrapDeny")), qualRegistryValue(t, f.store, registrationActivationPrefix+token))
					} else {
						require.Empty(t, qualRegistryValue(t, f.store, registryMemberKeyPrefix+token))
						require.Empty(t, qualRegistryValue(t, f.store, registrationActivationPrefix+token))
					}
				}
				check()
				// These four steps cover every edge of the two-state graph.
				// A successful retry after failure is an actual progress witness.
				for _, nativeSuccess := range []bool{false, true, false, true} {
					admitted := !consumed && nativeSuccess
					shouldCall := !consumed
					root, err := f.store.RootHash()
					require.NoError(t, err)
					journal := f.store.JournalLen()
					calls := 0
					err = f.register(t, func(accounts state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
						calls++
						if !nativeSuccess {
							return nil, nil, errors.New("fixture native creation unavailable")
						}
						return qualRegistrationCreator(t, token)(accounts)
					})
					require.Equal(t, shouldCall, calls == 1)
					require.LessOrEqual(t, calls, 1)
					if admitted {
						require.NoError(t, err)
						consumed = true
					} else {
						require.Error(t, err)
						after, e := f.store.RootHash()
						require.NoError(t, e)
						require.Equal(t, root, after)
						require.Equal(t, journal, f.store.JournalLen())
					}
					check()
				}
				require.True(t, consumed)
				_, outputs, err := f.boundary.Commit()
				require.NoError(t, err)
				require.Len(t, outputs, 1)
				require.Equal(t, [][]byte{[]byte(token)}, outputs[0].ReturnData)
			})
		}
	}
}
