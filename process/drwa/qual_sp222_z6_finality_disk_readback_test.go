package drwa

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
)

// The existing synthetic positive finality fixture is used without changing
// its proof, class or header construction. Only its native AccountsDB backing
// is replaced with the same real disk fixture used by the convergence tests.
// A graceful close/reopen verifies local persistence, not network finality.
func TestQualSP222Z6OrdinaryFinalityDiskReadback(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		balanced bool
	}{
		{name: "ordinary trie", balanced: false},
		{name: "balanced trie", balanced: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			require.NoError(t, n.store.Close())
			path := filepath.Join(t.TempDir(), "finality")
			store, closeStore := qualConvergenceDiskOpen(t, path, scenario.balanced)
			require.NoError(t, qualContainmentBalance(store, 100))
			system, err := store.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			require.NoError(t, store.SaveAccount(system))
			_, err = store.Commit()
			require.NoError(t, err)
			n.store = store
			n.faults = &sp222FaultStore{qualNativeStore: store}
			n.imp = n.owner()

			// Same successful metachain lifecycle as the existing positive fixture.
			n.run(n.next(false), "class/a")
			n.run(n.next(true))
			n.run(n.next(false))
			n.run(n.next(false))
			n.run(n.next(false))
			root := n.root()
			encoded, commitment, err := n.imp.Final([]byte("class/a"))
			require.NoError(t, err)
			require.NotEmpty(t, encoded)
			require.NotEmpty(t, commitment)
			wantEncoded, wantCommitment := bytes.Clone(encoded), bytes.Clone(commitment)
			closeStore()

			// Fresh disk, trie, account cache and finality owner; retain only the
			// existing public synthetic source fixture and the committed root.
			reopened, closeReopened := qualConvergenceDiskOpen(t, path, scenario.balanced)
			defer closeReopened()
			require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			fresh := &sp222Node{
				t: t, self: n.self, store: reopened,
				src: n.src, class: &sp222Class{gas: 7},
				oracle: &canonicalTestProofVerifier{}, mar: &marshal.GogoProtoMarshalizer{},
			}
			fresh.faults = &sp222FaultStore{qualNativeStore: reopened}
			fresh.imp = fresh.owner()
			require.Equal(t, root, fresh.root())
			gotEncoded, gotCommitment, err := fresh.imp.Final([]byte("class/a"))
			require.NoError(t, err)
			require.Equal(t, wantEncoded, gotEncoded)
			require.Equal(t, wantCommitment, gotCommitment)
			account, err := reopened.GetExistingAccount(qualContainmentAddress)
			require.NoError(t, err)
			ordinary, ok := account.(state.UserAccountHandler)
			require.True(t, ok)
			require.Equal(t, big.NewInt(100), ordinary.GetBalance())
			require.Equal(t, root, fresh.root())
		})
	}
}
