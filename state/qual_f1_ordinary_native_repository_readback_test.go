package state_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// The separate readers share only the memory-backed local storage of the
// actual native writer. The selected roots below are real committed fixture
// roots, while current/final labels and block identifiers are local labels;
// no protocol finality, authority, deployment or live history is implied.
func TestQualF1OrdinaryNativeRepositoryReadback(t *testing.T) {
	store := &ordinaryAccountResourceStore{SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock()}
	writer := newOrdinaryResourceAccountDB(t, store)
	address := bytes.Repeat([]byte{0x61}, 32)
	laterAddress := bytes.Repeat([]byte{0x62}, 32)
	missingAddress := bytes.Repeat([]byte{0x63}, 32)
	key := []byte("notebook/title")
	// An opaque storage-only code record; no executable program is launched.
	code := []byte("ordinary stored content sample")
	account, err := writer.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	user.SetUserName([]byte("notebook"))
	user.SetCode(code)
	user.IncreaseNonce(1)
	require.NoError(t, user.AddToBalance(big.NewInt(11)))
	require.NoError(t, user.SaveKeyValue(key, []byte("draft")))
	require.NoError(t, writer.SaveAccount(user))
	codeHash := bytes.Clone(user.GetCodeHash())
	require.Equal(t, blake2b.NewBlake2b().Compute(string(code)), codeHash)
	firstDataRoot := bytes.Clone(user.GetRootHash())
	firstRoot, err := writer.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, firstRoot)
	require.Zero(t, writer.JournalLen())

	account, err = writer.GetExistingAccount(address)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	user.IncreaseNonce(1)
	require.NoError(t, user.AddToBalance(big.NewInt(5)))
	require.NoError(t, user.SaveKeyValue(key, []byte("published")))
	require.NoError(t, writer.SaveAccount(user))
	secondDataRoot := bytes.Clone(user.GetRootHash())
	later, err := writer.LoadAccount(laterAddress)
	require.NoError(t, err)
	laterUser := later.(state.UserAccountHandler)
	laterUser.SetUserName([]byte("index"))
	require.NoError(t, laterUser.AddToBalance(big.NewInt(4)))
	require.NoError(t, writer.SaveAccount(laterUser))
	secondRoot, err := writer.Commit()
	require.NoError(t, err)
	require.NotEqual(t, firstRoot, secondRoot)
	require.NotEqual(t, firstDataRoot, secondDataRoot)
	require.Zero(t, writer.JournalLen())

	currentInfo := holders.NewBlockInfo([]byte("fixture-second"), 2, secondRoot)
	finalInfo := holders.NewBlockInfo([]byte("fixture-first"), 1, firstRoot)
	currentDB := newOrdinaryResourceAccountDB(t, store)
	finalDB := newOrdinaryResourceAccountDB(t, store)
	historyDB := newOrdinaryResourceAccountDB(t, store)
	current, err := state.NewAccountsDBApi(currentDB, &testscommon.BlockInfoProviderStub{
		GetBlockInfoCalled: func() common.BlockInfo { return currentInfo },
	})
	require.NoError(t, err)
	final, err := state.NewAccountsDBApi(finalDB, &testscommon.BlockInfoProviderStub{
		GetBlockInfoCalled: func() common.BlockInfo { return finalInfo },
	})
	require.NoError(t, err)
	historical, err := state.NewAccountsDBApiWithHistory(historyDB)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{
		CurrentStateAccountsWrapper: current, FinalStateAccountsWrapper: final, HistoricalStateAccountsWrapper: historical,
	})
	require.NoError(t, err)
	require.Same(t, current, repo.GetCurrentStateAccountsWrapper())

	_ = store.observe()
	for _, observation := range []struct {
		name           string
		options        api.AccountQueryOptions
		root, dataRoot []byte
		nonce          uint64
		balance        int64
		title          string
	}{
		{"current", api.AccountQueryOptions{}, secondRoot, secondDataRoot, 2, 16, "published"},
		{"final", api.AccountQueryOptions{OnFinalBlock: true}, firstRoot, firstDataRoot, 1, 11, "draft"},
		{"history_first", api.AccountQueryOptions{BlockRootHash: firstRoot}, firstRoot, firstDataRoot, 1, 11, "draft"},
		{"history_second", api.AccountQueryOptions{BlockRootHash: secondRoot}, secondRoot, secondDataRoot, 2, 16, "published"},
		{"history_first_again", api.AccountQueryOptions{BlockRootHash: firstRoot}, firstRoot, firstDataRoot, 1, 11, "draft"},
	} {
		t.Run(observation.name, func(t *testing.T) {
			found, info, err := repo.GetAccountWithBlockInfo(address, observation.options)
			require.NoError(t, err)
			require.Equal(t, observation.root, info.GetRootHash())
			ordinary, ok := found.(state.UserAccountHandler)
			require.True(t, ok)
			require.Equal(t, observation.nonce, ordinary.GetNonce())
			require.Equal(t, big.NewInt(observation.balance), ordinary.GetBalance())
			require.Equal(t, []byte("notebook"), ordinary.GetUserName())
			require.Equal(t, observation.dataRoot, ordinary.GetRootHash())
			require.Equal(t, codeHash, ordinary.GetCodeHash())
			val, _, err := ordinary.RetrieveValue(key)
			require.NoError(t, err)
			require.Equal(t, []byte(observation.title), val)
			gotCode, codeInfo, err := repo.GetCodeWithBlockInfo(codeHash, observation.options)
			require.NoError(t, err)
			require.Equal(t, code, gotCode)
			require.Equal(t, observation.root, codeInfo.GetRootHash())
		})
	}
	absent, _, err := repo.GetAccountWithBlockInfo(laterAddress, api.AccountQueryOptions{BlockRootHash: firstRoot})
	var notFound *state.ErrAccountNotFoundAtBlock
	require.ErrorAs(t, err, &notFound)
	require.Nil(t, absent)
	require.Equal(t, firstRoot, notFound.BlockInfo.GetRootHash())
	laterFound, laterInfo, err := repo.GetAccountWithBlockInfo(laterAddress, api.AccountQueryOptions{BlockRootHash: secondRoot})
	require.NoError(t, err)
	require.Equal(t, secondRoot, laterInfo.GetRootHash())
	require.Equal(t, big.NewInt(4), laterFound.(state.UserAccountHandler).GetBalance())

	// Derive the account bytes from the actual native root, and consume
	// them through the ordinary API decoder (not a constructed payload).
	mainAtSecond, err := current.GetTrie(secondRoot)
	require.NoError(t, err)
	record, _, err := mainAtSecond.Get(address)
	require.NoError(t, err)
	require.NotEmpty(t, record)
	decoded, err := current.GetAccountFromBytes(address, record)
	require.NoError(t, err)
	decodedUser := decoded.(state.UserAccountHandler)
	require.Equal(t, uint64(2), decodedUser.GetNonce())
	require.Equal(t, secondDataRoot, decodedUser.GetRootHash())
	decodedTitle, _, err := decodedUser.RetrieveValue(key)
	require.NoError(t, err)
	require.Equal(t, []byte("published"), decodedTitle)

	ephemeral, err := state.NewAccountsEphemeralProvider(current)
	require.NoError(t, err)
	nonce, balance, exists, err := ephemeral.GetAccountNonceAndBalance(address)
	require.NoError(t, err)
	require.True(t, exists)
	require.Equal(t, uint64(2), nonce)
	require.Equal(t, big.NewInt(16), balance)
	nonce, balance, exists, err = ephemeral.GetAccountNonceAndBalance(missingAddress)
	require.NoError(t, err)
	require.False(t, exists)
	require.Zero(t, nonce)
	require.Zero(t, balance.Sign())
	root, err := ephemeral.GetRootHash()
	require.NoError(t, err)
	require.Equal(t, secondRoot, root)
	require.Zero(t, writer.JournalLen())
	require.Zero(t, currentDB.JournalLen())
	require.Zero(t, finalDB.JournalLen())
	require.Zero(t, historyDB.JournalLen())
	require.Zero(t, store.observe().Puts)
}

// Ordinary shared content is stored once with native reference accounting.
// This exercises only the local fixture account lifecycle, never executes any
// content, and does not operate on the protected stores or system account.
func TestQualF1OrdinaryNativeSharedContentLifecycle(t *testing.T) {
	store := &ordinaryAccountResourceStore{SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock()}
	db := newOrdinaryResourceAccountDB(t, store)
	hash, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	oldContent, newContent := []byte("ordinary document one"), []byte("ordinary document two")
	oldHash, newHash := hash.Compute(string(oldContent)), hash.Compute(string(newContent))
	firstAddress, secondAddress := bytes.Repeat([]byte{0x64}, 32), bytes.Repeat([]byte{0x65}, 32)
	key := []byte("notebook/title")
	var childRoots [][]byte
	for i, address := range [][]byte{firstAddress, secondAddress} {
		raw, err := db.LoadAccount(address)
		require.NoError(t, err)
		user := raw.(state.UserAccountHandler)
		user.SetCode(oldContent)
		require.NoError(t, user.SaveKeyValue(key, []byte{byte('a' + i)}))
		require.NoError(t, db.SaveAccount(user))
		require.Equal(t, oldHash, user.GetCodeHash())
		childRoots = append(childRoots, bytes.Clone(user.GetRootHash()))
	}
	firstRoot, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, childRoots[0], childRoots[1])

	checkContent := func(root, id, expected []byte, references uint32) {
		t.Helper()
		main, err := db.GetTrie(root)
		require.NoError(t, err)
		wire, _, err := main.Get(id)
		require.NoError(t, err)
		if references == 0 {
			require.Empty(t, wire)
			return
		}
		var entry state.CodeEntry
		require.NoError(t, codec.Unmarshal(&entry, wire))
		require.Equal(t, references, entry.NumReferences)
		require.Equal(t, expected, entry.Code)
	}
	checkContent(firstRoot, oldHash, oldContent, 2)
	tries, err := db.RecreateAllTries(firstRoot)
	require.NoError(t, err)
	require.Len(t, tries, 3)
	wantNodes := uint64(0)
	for _, root := range append([][]byte{firstRoot}, childRoots...) {
		require.Contains(t, tries, string(root))
		actualRoot, err := tries[string(root)].RootHash()
		require.NoError(t, err)
		require.Equal(t, root, actualRoot)
		hashes, err := tries[string(root)].GetAllHashes()
		require.NoError(t, err)
		require.NotEmpty(t, hashes)
		wantNodes += uint64(len(hashes))
	}
	stats, err := db.GetStatsForRootHash(firstRoot)
	require.NoError(t, err)
	require.Equal(t, wantNodes, stats.GetNumNodes())

	raw, err := db.GetExistingAccount(firstAddress)
	require.NoError(t, err)
	first := raw.(state.UserAccountHandler)
	first.SetCode(newContent)
	require.NoError(t, db.SaveAccount(first))
	secondRoot, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, firstRoot, secondRoot)
	checkContent(secondRoot, oldHash, oldContent, 1)
	checkContent(secondRoot, newHash, newContent, 1)
	require.Equal(t, childRoots[0], first.GetRootHash())

	require.NoError(t, db.RemoveAccount(secondAddress))
	thirdRoot, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, secondRoot, thirdRoot)
	checkContent(thirdRoot, oldHash, nil, 0)
	checkContent(thirdRoot, newHash, newContent, 1)
	require.Empty(t, db.GetCode(oldHash))
	require.Equal(t, newContent, db.GetCode(newHash))
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(thirdRoot)))
	remainingTries, err := db.RecreateAllTries(thirdRoot)
	require.NoError(t, err)
	require.Len(t, remainingTries, 2)
	require.Contains(t, remainingTries, string(thirdRoot))
	require.Contains(t, remainingTries, string(childRoots[0]))
	require.NotContains(t, remainingTries, string(childRoots[1]))
	wantNodes = 0
	for _, tr := range remainingTries {
		hashes, err := tr.GetAllHashes()
		require.NoError(t, err)
		wantNodes += uint64(len(hashes))
	}
	stats, err = db.GetStatsForRootHash(thirdRoot)
	require.NoError(t, err)
	require.Equal(t, wantNodes, stats.GetNumNodes())
	missing, err := db.GetExistingAccount(secondAddress)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	require.Nil(t, missing)
	raw, err = db.GetExistingAccount(firstAddress)
	require.NoError(t, err)
	first = raw.(state.UserAccountHandler)
	require.Equal(t, newHash, first.GetCodeHash())
	require.Equal(t, childRoots[0], first.GetRootHash())
	value, _, err := first.RetrieveValue(key)
	require.NoError(t, err)
	require.Equal(t, []byte("a"), value)
	require.Zero(t, db.JournalLen())
	// History was retained in this memory fixture with pruning disabled.
	checkContent(firstRoot, oldHash, oldContent, 2)
	checkContent(secondRoot, oldHash, oldContent, 1)
}
