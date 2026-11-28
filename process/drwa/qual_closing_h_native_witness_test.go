package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
)

// The builder of a native account witness reads a source store that it does
// not own. These tests give it the real committed store of a shard through a
// view that misbehaves in one way at a time, as a defective or hostile source
// would: it must return no witness for any of them, and the exact witness for
// the store itself.

var errClosingSource = errors.New("selected source failure")

// closingSource is a view of an account store whose tries are replaced.
type closingSource struct {
	state.AccountsAdapter
	trie func(common.Trie) (common.Trie, error)
}

func (s *closingSource) GetTrie(root []byte) (common.Trie, error) {
	inner, err := s.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	return s.trie(inner)
}

// closingPlainTrie is a trie without the native proof query.
type closingPlainTrie struct {
	common.Trie
	root     func() ([]byte, error)
	recreate func(common.RootHashHolder) (common.Trie, error)
}

func (t *closingPlainTrie) RootHash() ([]byte, error) {
	if t.root != nil {
		return t.root()
	}
	return t.Trie.RootHash()
}

func (t *closingPlainTrie) Recreate(holder common.RootHashHolder) (common.Trie, error) {
	if t.recreate != nil {
		return t.recreate(holder)
	}
	return t.Trie.Recreate(holder)
}

// closingQueryTrie has the native proof query, with its answer replaceable.
type closingQueryTrie struct {
	closingPlainTrie
	query func(key []byte) ([][]byte, []byte, error)
}

func (t *closingQueryTrie) GetProofForQuery(key []byte) ([][]byte, []byte, error) {
	if t.query != nil {
		return t.query(key)
	}
	return t.Trie.(interface {
		GetProofForQuery([]byte) ([][]byte, []byte, error)
	}).GetProofForQuery(key)
}

func TestQualClosingNativeWitnessFromADefectiveSource(t *testing.T) {
	s := sp232ShardNew(t, 1)
	key := []byte(core.ProtectedKeyPrefix + "closing witness item")
	qualRecordPut(t, s.store, key, []byte("closing witness value"))
	s.settle()
	reader := s.f.reader.accounts
	header := s.f.hash(s.f.w.Account.Header)
	build := func(source state.AccountsAdapter, address []byte, limit int) (AccountItemWitness, error) {
		return reader.BuildNativeWitness(source, header, s.id, address, key, s.f.w.Account, limit)
	}
	good, err := build(s.store, core.SystemAccountAddress, 1<<20)
	require.NoError(t, err)
	require.NotEmpty(t, good.AccountProof)
	require.NotEmpty(t, good.DataProof)
	accountBytes, dataBytes := 0, 0
	for _, node := range good.AccountProof {
		accountBytes += len(node)
	}
	for _, node := range good.DataProof {
		dataBytes += len(node)
	}

	view := func(trie func(common.Trie) (common.Trie, error)) state.AccountsAdapter {
		return &closingSource{AccountsAdapter: s.store, trie: trie}
	}
	queried := func(inner common.Trie) *closingQueryTrie {
		return &closingQueryTrie{closingPlainTrie: closingPlainTrie{Trie: inner}}
	}
	// The same view with nothing replaced gives the exact witness.
	same, err := build(view(func(inner common.Trie) (common.Trie, error) { return queried(inner), nil }), core.SystemAccountAddress, 1<<20)
	require.NoError(t, err)
	require.Equal(t, good, same)

	otherRoot := func() ([]byte, error) { return bytes.Repeat([]byte{9}, 32), nil }
	failing := func() ([]byte, error) { return nil, errClosingSource }
	// dataView replaces the account's data trie only.
	dataView := func(replace func(common.Trie) (common.Trie, error)) state.AccountsAdapter {
		return view(func(inner common.Trie) (common.Trie, error) {
			main := queried(inner)
			main.recreate = func(holder common.RootHashHolder) (common.Trie, error) {
				data, recreateErr := inner.Recreate(holder)
				if recreateErr != nil {
					return nil, recreateErr
				}
				return replace(data)
			}
			return main, nil
		})
	}
	for _, c := range []struct {
		label  string
		source state.AccountsAdapter
		want   error
	}{
		{"no trie for the root", view(func(common.Trie) (common.Trie, error) { return nil, nil }), ErrInvalidAccountWitness},
		{"a trie that cannot be opened", view(func(common.Trie) (common.Trie, error) { return nil, errClosingSource }), errClosingSource},
		{"a trie whose root cannot be read", view(func(inner common.Trie) (common.Trie, error) {
			trie := queried(inner)
			trie.root = failing
			return trie, nil
		}), errClosingSource},
		{"a trie of another root", view(func(inner common.Trie) (common.Trie, error) {
			trie := queried(inner)
			trie.root = otherRoot
			return trie, nil
		}), ErrInvalidAccountWitness},
		{"a trie without the native proof query", view(func(inner common.Trie) (common.Trie, error) {
			return &closingPlainTrie{Trie: inner}, nil
		}), state.ErrFunctionalityNotImplemented},
		{"a query that fails", view(func(inner common.Trie) (common.Trie, error) {
			trie := queried(inner)
			trie.query = func([]byte) ([][]byte, []byte, error) { return nil, nil, errClosingSource }
			return trie, nil
		}), errClosingSource},
		{"an account without a proof", view(func(inner common.Trie) (common.Trie, error) {
			trie := queried(inner)
			trie.query = func([]byte) ([][]byte, []byte, error) { return nil, []byte("account"), nil }
			return trie, nil
		}), ErrInvalidAccountWitness},
		{"a proof without an account", view(func(inner common.Trie) (common.Trie, error) {
			trie := queried(inner)
			trie.query = func([]byte) ([][]byte, []byte, error) { return good.AccountProof, nil, nil }
			return trie, nil
		}), ErrInvalidAccountWitness},
		{"account bytes that are no account", view(func(inner common.Trie) (common.Trie, error) {
			trie := queried(inner)
			trie.query = func([]byte) ([][]byte, []byte, error) { return good.AccountProof, []byte{0xff, 0xff, 0xff}, nil }
			return trie, nil
		}), ErrInvalidAccountWitness},
		{"no data trie for the account", dataView(func(common.Trie) (common.Trie, error) { return nil, nil }), ErrInvalidAccountWitness},
		{"a data trie that cannot be opened", dataView(func(common.Trie) (common.Trie, error) { return nil, errClosingSource }), errClosingSource},
		{"a data trie whose root cannot be read", dataView(func(data common.Trie) (common.Trie, error) {
			trie := queried(data)
			trie.root = failing
			return trie, nil
		}), errClosingSource},
		{"a data trie of another root", dataView(func(data common.Trie) (common.Trie, error) {
			trie := queried(data)
			trie.root = otherRoot
			return trie, nil
		}), ErrInvalidAccountWitness},
		{"a data trie without the native proof query", dataView(func(data common.Trie) (common.Trie, error) {
			return &closingPlainTrie{Trie: data}, nil
		}), state.ErrFunctionalityNotImplemented},
		{"a data query that fails", dataView(func(data common.Trie) (common.Trie, error) {
			trie := queried(data)
			trie.query = func([]byte) ([][]byte, []byte, error) { return nil, nil, errClosingSource }
			return trie, nil
		}), errClosingSource},
	} {
		w, buildErr := build(c.source, core.SystemAccountAddress, 1<<20)
		require.ErrorIs(t, buildErr, c.want, c.label)
		require.Empty(t, w.DataProof, c.label)
	}

	// The byte bound covers both proofs together, exactly.
	_, err = build(s.store, core.SystemAccountAddress, accountBytes+dataBytes)
	require.NoError(t, err)
	_, err = build(s.store, core.SystemAccountAddress, accountBytes+dataBytes-1)
	require.ErrorIs(t, err, ErrInvalidAccountWitness, "one byte short for the data proof")
	_, err = build(s.store, core.SystemAccountAddress, accountBytes-1)
	require.ErrorIs(t, err, ErrInvalidAccountWitness, "one byte short for the account proof")

	// An address the account factory does not accept, for which a source
	// nevertheless answers with account bytes.
	short := []byte{1, 2, 3}
	_, err = build(view(func(inner common.Trie) (common.Trie, error) {
		trie := queried(inner)
		trie.query = func([]byte) ([][]byte, []byte, error) { return good.AccountProof, []byte("account"), nil }
		return trie, nil
	}), short, 1<<20)
	require.Error(t, err)
	// And an account of another address under the requested one.
	_, err = build(view(func(inner common.Trie) (common.Trie, error) {
		trie := queried(inner)
		trie.query = func([]byte) ([][]byte, []byte, error) {
			return inner.(interface {
				GetProofForQuery([]byte) ([][]byte, []byte, error)
			}).GetProofForQuery(core.SystemAccountAddress)
		}
		return trie, nil
	}), bytes.Repeat([]byte{7}, 32), 1<<20)
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
}
