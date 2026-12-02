package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S8/P19 projection, architecture L3132, L4511-4514, L5141, L6088 and L7426:
// the first synchronous same-shard gated-direct fungible holder transfer
// must be OPEN, conserve the nonnegative holdings and preserve total supply.
// Conditional on the real policy owner supplying a lawful admission and
// the fixture's funded native request. One original signed request is the
// bound: it either settles atomically or is refused, not a partial debit.
type sp217FirstTransferState struct {
	sender, receiver uint64
}

func sp217FirstTransferExpected(s sp217FirstTransferState, phase string, amount uint64) (sp217FirstTransferState, bool) {
	if phase != "OPEN" || amount == 0 || amount > s.sender {
		return s, false
	}
	return sp217FirstTransferState{s.sender - amount, s.receiver + amount}, true
}

func TestQualSP217FirstTransferModelV1(t *testing.T) {
	// The fixture's exact bounded origin supply is 20, of which sender
	// holds 12 and receiver holds 0. Enumerate each positive amount up to
	// and including the first insufficient amount under each setup phase.
	for _, phase := range []string{"SETUP", "SETUP_SEALED", "OPEN"} {
		for amount := uint64(1); amount <= 13; amount++ {
			t.Run(fmt.Sprintf("%s/%d", phase, amount), func(t *testing.T) {
				f := directRouteWorld(t, byte(amount))
				w := f.w
				w.lifecyclePhase(phase)
				w.refresh(t)
				initial := sp217FirstTransferState{12, 0}
				next, allowed := sp217FirstTransferExpected(initial, phase, amount)
				supplyKey, positionKey := qualSetupKeys()
				supply := w.read(t, supplyKey)
				positions := w.read(t, positionKey)
				root, err := w.db.RootHash()
				require.NoError(t, err)
				journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
				observe := func(want sp217FirstTransferState) {
					for i, holder := range [][]byte{f.tx.SndAddr, f.tx.RcvAddr} {
						expected := []uint64{want.sender, want.receiver}[i]
						require.Equal(t, expected, w.position(0, holder))
						account, e := w.db.GetExistingAccount(holder)
						require.NoError(t, e)
						user := account.(state.UserAccountHandler)
						raw, _, e := user.RetrieveValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...))
						// A deliberately empty native ESDT wallet may lack a data
						// trie. Require the exact empty-trie condition, not a
						// generic read failure. The mandatory DRWA position record
						// above must be present and readable independently.
						if e != nil {
							require.ErrorIs(t, e, state.ErrNilTrie)
							require.True(t, len(user.GetRootHash()) == 0 || bytes.Equal(user.GetRootHash(), common.EmptyTrieHash))
							require.Zero(t, expected)
							require.Empty(t, raw)
						}
						actual := uint64(0)
						if len(raw) != 0 {
							value := &esdt.ESDigitalToken{}
							require.NoError(t, w.args.Marshalizer.Unmarshal(value, raw))
							require.True(t, value.Value.IsUint64())
							actual = value.Value.Uint64()
						}
						require.Equal(t, expected, actual)
					}
					require.EqualValues(t, 12, want.sender+want.receiver)
					require.Equal(t, supply, w.read(t, supplyKey))
					require.EqualValues(t, 20, w.recordsSupply(t).accounting.liveSupply.Uint64())
					record, e := w.reader.records.decodePositionRecord(w.read(t, positionKey))
					require.NoError(t, e)
					require.EqualValues(t, 20, record.quantity.Uint64())
				}
				observe(initial)
				out, gas, err := f.run(t)
				if allowed {
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, out.ReturnCode)
					require.EqualValues(t, 19, gas)
					require.EqualValues(t, 20000-19-7, out.GasRemaining)
				} else {
					require.Error(t, err)
					require.Nil(t, out)
					if phase != "OPEN" {
						require.ErrorIs(t, err, errDirectHolderRoute)
					}
					after, e := w.db.RootHash()
					require.NoError(t, e)
					require.Equal(t, root, after)
					require.Equal(t, journal, w.db.JournalLen())
					require.Len(t, w.owner.outputs, outputs)
					require.Equal(t, positions, w.read(t, positionKey))
				}
				observe(next)
				// Only the request is terminal; closing a setup or making
				// funds available belongs to another owning operation.
				// Every admitted OPEN request has a one-step witness here.
			})
		}
	}
}
