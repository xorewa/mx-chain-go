package processing

import (
	"bytes"
	"context"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/stretchr/testify/require"
)

// Logical leaf observation of the two accounts used by the existing
// registration fixture. It is neither physical storage cost nor a count of
// internal trie accesses; no production instrumentation is substituted.
func r17SP267RegistrationLeaves(t *testing.T, db *state.AccountsDB) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	for _, address := range [][]byte{core.SystemAccountAddress, core.ESDTSCAddress} {
		account, err := db.GetExistingAccount(address)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		channels := &common.TrieIteratorChannels{
			LeavesChan: make(chan core.KeyValueHolder, 64),
			ErrChan:    errChan.NewErrChanWrapper(),
		}
		require.NoError(t, user.GetAllLeaves(channels, context.Background()))
		for leaf := range channels.LeavesChan {
			key := string(address) + string(leaf.Key())
			_, exists := out[key]
			require.False(t, exists)
			out[key] = bytes.Clone(leaf.Value())
		}
		require.NoError(t, channels.ErrChan.ReadFromChanNonBlocking())
	}
	return out
}

func r17SP267LogicalBytes(leaves map[string][]byte) int {
	n := 0
	for key, value := range leaves {
		// Keys include the account address to distinguish the two tries.
		// Count it only as an identity, not as part of each stored key.
		n += len(key) - len(core.SystemAccountAddress) + len(value)
	}
	return n
}

func r17SP267Fees(r *qualSP238Registering) *big.Int {
	total := new(big.Int)
	for _, fee := range r.w.fees {
		total.Add(total, fee)
	}
	return total
}

// FUNCTIONAL, labelled fixture: genuine native registration operations on
// the existing factory-built world, with the existing planted admission
// prerequisites and synthetic tariff. Not authentic funding or an accepted
// limit, not a workload/capacity qualification.
func TestQualR17SP267NominalRegistrationObservation(t *testing.T) {
	// Observe only committed data. The intent-only specimen and the complete
	// registration specimen each retain the original fixture's block boundary.
	for _, specimen := range []string{"intent-only", "intent-and-registration"} {
		t.Run(specimen, func(t *testing.T) {
			r := qualSP238RegisteringNew(t, core.FungibleESDT)
			db := r.w.node.user
			require.Len(t, r.planted, 6)
			intentKey := "DRWA@registration@intent@" + string(r.intentID)
			initial := r17SP267RegistrationLeaves(t, db)
			require.NotEmpty(t, initial)
			require.Empty(t, r.value(intentKey))

			observe := func(label string, value int64, call string) {
				t.Helper()
				beforeFee := r17SP267Fees(r)
				last, err, outcomes := r.send(value, call)
				require.NoError(t, err)
				require.Zero(t, last)
				for _, line := range outcomes {
					require.False(t, strings.HasPrefix(line, "signalError|"))
				}
				fee := new(big.Int).Sub(r17SP267Fees(r), beforeFee)
				require.GreaterOrEqual(t, fee.Sign(), 0)
				t.Logf("SP267_NOMINAL %s fee_callback_delta=%s", label, fee.String())
			}
			observe("intent", 0, r.intentCall())
			require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value(intentKey))
			if specimen == "intent-and-registration" {
				observe("registration", 1000, r.registrationCall())
				require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
				token := r.value("DRWA@registry@entry@" + string(drwaBuilders.U64(0)))
				require.NotEmpty(t, token)
				require.Equal(t, drwaBuilders.Frame(r.body, []byte("CONSUMED"), token), r.value(intentKey))
			}
			root, err := db.Commit()
			require.NoError(t, err)
			require.NotEmpty(t, root)
			require.Zero(t, db.JournalLen())
			committed := r17SP267RegistrationLeaves(t, db)
			require.Greater(t, len(committed), len(initial))
			require.Equal(t, committed, r17SP267RegistrationLeaves(t, db))
			again, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, again)
			require.Zero(t, db.JournalLen())
			t.Logf("SP267_NOMINAL %s committed logical_leaves=%d->%d logical_bytes=%d->%d",
				specimen, len(initial), len(committed), r17SP267LogicalBytes(initial), r17SP267LogicalBytes(committed))
		})
	}
}
