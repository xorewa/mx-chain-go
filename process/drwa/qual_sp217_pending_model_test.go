package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// S4/P03 v1: Architecture L5208-5232 specifies staging one pending
// successor, reading the final head only, and exact promotion with deletion
// of the pending record and finalization item. This projection supplies two
// successive ordinary valid decision requests and fixture canonical verdicts;
// it does not select the route-specific finality predicate (AR-01), prove
// destination-time receipt admission, or admit a real holder writer.
type sp217PendingState uint8

const sp217PendingTerminal sp217PendingState = 4

// Even states have no pending candidate; odd states have the next candidate
// waiting for canonical finality. An unavailable prerequisite is a refusal
// and does not move the model. Two successive decisions give four forward
// steps, with a terminal after the second promotion.
func sp217PendingNext(state sp217PendingState, available bool) (sp217PendingState, bool) {
	if state == sp217PendingTerminal || !available {
		return state, false
	}
	return state + 1, true
}

func TestQualSP217PendingPromotionModelV1(t *testing.T) {
	for state := sp217PendingState(0); state <= sp217PendingTerminal; state++ {
		for _, available := range []bool{false, true} {
			if state == sp217PendingTerminal && available {
				continue // terminal has no requested third decision
			}
			t.Run(fmt.Sprintf("state=%d/available=%t", state, available), func(t *testing.T) {
				f := qualPendingFinalNew(t)
				first := f.c
				second := pendingFinalCandidate{key: bytes.Clone(first.key), version: 1,
					predecessor: bytes.Clone(f.digest), body: []byte("synthetic next holder decision"),
					origin: []byte("synthetic next execution")}
				candidates := []pendingFinalCandidate{first, second}
				encoded := [][]byte{f.encoded, qualRecordFrame(second.key, binary.BigEndian.AppendUint64(nil, 1),
					second.predecessor, second.body, second.origin)}
				digests := [][]byte{f.digest, blake2b.NewBlake2b().Compute(string(encoded[1]))}
				itemKeys := [][]byte{f.itemKey, append([]byte(pendingFinalPrefix+"item@"), qualRecordFrame(second.origin, second.key)...)}
				check := func(s sp217PendingState) {
					final, hash, err := f.r.final(first.key)
					require.NoError(t, err)
					completed := int(s) / 2
					if completed == 0 {
						require.Empty(t, final)
						require.Empty(t, hash)
					} else {
						require.Equal(t, encoded[completed-1], final)
						require.Equal(t, digests[completed-1], hash)
					}
					if s%2 == 0 {
						require.Empty(t, qualRegistryValue(t, f.s, string(f.pendingKey)))
					} else {
						require.Equal(t, encoded[completed], qualRegistryValue(t, f.s, string(f.pendingKey)))
					}
					for i, key := range itemKeys {
						items, e := f.r.originItems(candidates[i].origin)
						require.NoError(t, e)
						if s%2 == 1 && i == completed {
							require.Equal(t, digests[i], qualRegistryValue(t, f.s, string(key)))
							require.Equal(t, [][]byte{digests[i]}, items)
						} else {
							require.Empty(t, qualRegistryValue(t, f.s, string(key)))
							require.Empty(t, items)
						}
					}
					require.Equal(t, (int(s)+1)/2, f.h.initializations)
					require.Equal(t, completed, f.h.observations)
				}

				apply := func(s sp217PendingState, supplied bool) error {
					i := int(s) / 2
					f.c = candidates[i]
					f.h.expected = encoded[i]
					f.h.fault = ""
					var err error
					if s%2 == 0 {
						if !supplied {
							f.h.fault = "admit"
						}
						err = f.r.stage(f.c)
					} else {
						if !supplied {
							f.h.fault = "canonical"
						}
						err = f.promote()
					}
					if err != nil {
						return err
					}
					roots, _, e := f.o.Commit()
					require.NoError(t, e)
					require.NoError(t, f.s.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
					f.reopen(t)
					return nil
				}

				check(0)
				for s := sp217PendingState(0); s < state; s++ {
					require.NoError(t, apply(s, true))
					check(s + 1)
				}
				if state == sp217PendingTerminal {
					return
				}
				root, err := f.s.RootHash()
				require.NoError(t, err)
				journal := f.s.JournalLen()
				next, admitted := sp217PendingNext(state, available)
				err = apply(state, available)
				if admitted {
					require.NoError(t, err)
				} else {
					require.Error(t, err)
					after, e := f.s.RootHash()
					require.NoError(t, e)
					require.Equal(t, root, after)
					require.Equal(t, journal, f.s.JournalLen())
				}
				check(next)

				// Every nonterminal state witnesses a continuation of at
				// most four steps if its prerequisites become available.
				for step := 0; next != sp217PendingTerminal; step++ {
					require.Less(t, step, 4)
					successor, ok := sp217PendingNext(next, true)
					require.True(t, ok)
					require.NoError(t, apply(next, true))
					check(successor)
					next = successor
				}
			})
		}
	}
}
