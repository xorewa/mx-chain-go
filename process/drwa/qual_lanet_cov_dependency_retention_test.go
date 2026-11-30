package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Lane T coverage (Contract §6), round 2: the whole of dependencyRetention.go
// (admits L47–97, retain L101–113) on 11a2f259ab.
//
// Expected behaviour, fixed first from the file's own contract (L35–46,
// DEFECTS item 32, Part A L5452) and the budget it charges:
//   - a batch whose references and materials are not one-to-one, a reference
//     with an empty kind, id or version, an empty or over-bound material, or a
//     material that does not hash to its reference is refused with
//     errCurrentLocalDependency;
//   - an identity that cannot be framed within the record bound, or the same
//     identity twice in one batch, is refused the same way;
//   - an item already held with the same bytes is neither written nor charged;
//     other bytes under the same identity refuse;
//   - a failure to read the system account, an item, or the executing block is
//     returned unchanged, with no write decided;
//   - retain writes exactly what admits decided, charged to the budget, and
//     returns a failure to read the system account or the block unchanged.
// admits decides and never writes; only retain writes.

type lanetCovBlock struct {
	epoch uint32
	err   error
}

func (b *lanetCovBlock) ExecutingBlock() ([]byte, []byte, uint32, error) {
	return []byte("hash"), []byte("header"), b.epoch, b.err
}
func (b *lanetCovBlock) IsInterfaceNil() bool { return b == nil }

type lanetCovRetention struct {
	r     *dependencyRetention
	store state.AccountsAdapter
	block *lanetCovBlock
}

func lanetCovRetentionWith(t *testing.T, store state.AccountsAdapter) *lanetCovRetention {
	t.Helper()
	if native, ok := store.(*qualNativeStore); ok {
		// The node's retained-record budget as genesis leaves it: the budget
		// record itself is the one retained record.
		budgetKey := []byte(scopedAdmissionPrefix + "budget")
		budget := make([]byte, 32)
		binary.BigEndian.PutUint64(budget, 1)
		binary.BigEndian.PutUint64(budget[8:], uint64(len(budgetKey)+32))
		qualRecordPut(t, native, budgetKey, budget)
	}
	codec, err := newRegistrationRecords(store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 512)
	require.NoError(t, err)
	block := &lanetCovBlock{epoch: 3}
	r := &dependencyRetention{}
	require.True(t, r.setLimits(codec, block, RegistrationResourceLimits{Records: 10, RetainedBytes: 1 << 16, NewRecordsPerEpoch: 10}))
	return &lanetCovRetention{r: r, store: store, block: block}
}

func lanetCovReference(codec *registrationRecords, kind, id, version string, material []byte) LocalDependencyReference {
	return LocalDependencyReference{Kind: []byte(kind), ID: []byte(id), Version: []byte(version), Hash: codec.hasher.Compute(string(material))}
}

func lanetCovRoot(t *testing.T, store state.AccountsAdapter) []byte {
	t.Helper()
	root, err := store.RootHash()
	require.NoError(t, err)
	return bytes.Clone(root)
}

func TestQualLanetCovDependencyRetentionAdmitsAndRetains(t *testing.T) {
	material := []byte("lanet-cov dependency material")
	other := []byte("lanet-cov other material")

	t.Run("control: admitted once, then held and idempotent, other bytes refused", func(t *testing.T) {
		f := lanetCovRetentionWith(t, qualRegistrationStore(t, 0))
		ref := lanetCovReference(f.r.codec, "kind", "id", "v1", material)
		root := lanetCovRoot(t, f.store)
		writes, err := f.r.admits([]LocalDependencyReference{ref}, [][]byte{material})
		require.NoError(t, err)
		require.Len(t, writes, 1)
		require.Equal(t, root, lanetCovRoot(t, f.store), "admits writes nothing")
		require.NoError(t, f.r.retain(writes))
		account, err := f.r.codec.state.systemAccount()
		require.NoError(t, err)
		held, _, err := account.RetrieveValue(writes[0].key)
		require.NoError(t, err)
		require.Equal(t, material, held, "retain writes exactly what admits decided")

		again, err := f.r.admits([]LocalDependencyReference{ref}, [][]byte{material})
		require.NoError(t, err)
		require.Empty(t, again, "an item held with the same bytes is not written again")

		conflict := ref
		conflict.Hash = f.r.codec.hasher.Compute(string(other))
		_, err = f.r.admits([]LocalDependencyReference{conflict}, [][]byte{other})
		require.ErrorIs(t, err, errCurrentLocalDependency)
	})

	t.Run("malformed batches are refused and decide nothing", func(t *testing.T) {
		f := lanetCovRetentionWith(t, qualRegistrationStore(t, 0))
		good := lanetCovReference(f.r.codec, "kind", "id", "v1", material)
		huge := bytes.Repeat([]byte{'K'}, f.r.codec.maxBytes)
		cases := map[string]struct {
			refs      []LocalDependencyReference
			materials [][]byte
		}{
			"references and materials not one-to-one": {[]LocalDependencyReference{good}, nil},
			"empty kind":                            {[]LocalDependencyReference{{ID: good.ID, Version: good.Version, Hash: good.Hash}}, [][]byte{material}},
			"empty material":                        {[]LocalDependencyReference{good}, [][]byte{{}}},
			"material over the record bound":        {[]LocalDependencyReference{lanetCovReference(f.r.codec, "kind", "id", "v1", bytes.Repeat([]byte{1}, f.r.codec.maxBytes+1))}, [][]byte{bytes.Repeat([]byte{1}, f.r.codec.maxBytes+1)}},
			"material not hashing to its reference": {[]LocalDependencyReference{good}, [][]byte{other}},
			"identity beyond the record bound":      {[]LocalDependencyReference{{Kind: huge, ID: good.ID, Version: good.Version, Hash: good.Hash}}, [][]byte{material}},
			"the same identity twice in one batch":  {[]LocalDependencyReference{good, good}, [][]byte{material, material}},
		}
		for name, c := range cases {
			writes, err := f.r.admits(c.refs, c.materials)
			require.ErrorIs(t, err, errCurrentLocalDependency, name)
			require.Nil(t, writes, name)
		}
	})

	t.Run("an unreadable executing block is returned by admits and retain", func(t *testing.T) {
		f := lanetCovRetentionWith(t, qualRegistrationStore(t, 0))
		ref := lanetCovReference(f.r.codec, "kind", "id", "v1", material)
		writes, err := f.r.admits([]LocalDependencyReference{ref}, [][]byte{material})
		require.NoError(t, err)
		require.Len(t, writes, 1)
		f.block.err = errors.New("lanet-cov: no executing block")
		root := lanetCovRoot(t, f.store)
		_, err = f.r.admits([]LocalDependencyReference{ref}, [][]byte{material})
		require.ErrorIs(t, err, f.block.err)
		require.ErrorIs(t, f.r.retain(writes), f.block.err)
		require.Equal(t, root, lanetCovRoot(t, f.store), "nothing was written")
	})

	t.Run("an unreadable system account or item is returned and decides nothing", func(t *testing.T) {
		readErr := errors.New("lanet-cov: account read failed")
		store := qualRegistrationStore(t, 0)
		f := lanetCovRetentionWith(t, store)
		ref := lanetCovReference(f.r.codec, "kind", "id", "v1", material)
		writes, err := f.r.admits([]LocalDependencyReference{ref}, [][]byte{material})
		require.NoError(t, err)

		// No system account: admits and retain return the read failure.
		f.r.codec.state.accounts = &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return nil, readErr
		}}
		_, err = f.r.admits([]LocalDependencyReference{ref}, [][]byte{material})
		require.ErrorIs(t, err, readErr)
		require.ErrorIs(t, f.r.retain(writes), readErr)

		// A system account whose item cannot be read.
		f.r.codec.state.accounts = &stateMock.AccountsStub{GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
			return &stateMock.UserAccountStub{
				Address:             bytes.Clone(core.SystemAccountAddress),
				RetrieveValueCalled: func([]byte) ([]byte, uint32, error) { return nil, 0, readErr },
			}, nil
		}}
		got, err := f.r.admits([]LocalDependencyReference{ref}, [][]byte{material})
		require.ErrorIs(t, err, readErr)
		require.Nil(t, got)
	})

	t.Run("retain of nothing writes nothing", func(t *testing.T) {
		f := lanetCovRetentionWith(t, qualRegistrationStore(t, 0))
		root := lanetCovRoot(t, f.store)
		require.NoError(t, f.r.retain(nil))
		require.Equal(t, root, lanetCovRoot(t, f.store))
	})
}
