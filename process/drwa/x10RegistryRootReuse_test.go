package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

type x10RegistryRecordDecoder struct {
	marshal.Marshalizer
	record []byte
	reads  int
}

func (m *x10RegistryRecordDecoder) Unmarshal(value interface{}, raw []byte) error {
	if _, ok := value.(*batch.Batch); ok && bytes.Equal(raw, m.record) {
		m.reads++
	}
	return m.Marshalizer.Unmarshal(value, raw)
}

// Each protected check selects a new committed shard root. The synthetic
// registry contains an actual pending member in the native system account.
func TestX10ProtectedRegistryReadinessReusesUnchangedRegistryAcrossTransfer(t *testing.T) {
	w := qualT4World(t)
	root := qualT4Commit(t, w, qualT4PendingMember(qualT4Token))
	decoder := &x10RegistryRecordDecoder{Marshalizer: w.imp.args.Marshaller, record: qualT4Record(qualT4Token, 0)}
	w.imp.args.Marshaller = decoder
	read := w.registry.settlement.retentionOriginReader()
	require.NotNil(t, read)
	want := map[string]struct{}{string(qualT4Origin()): {}}
	w.registry.settlement.readiness = func() error {
		origins, err := read(root)
		if err == nil {
			require.Equal(t, want, origins)
		}
		return err
	}
	sender, err := w.store.LoadAccount(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	recipient, err := w.store.LoadAccount(bytes.Repeat([]byte{2}, 32))
	require.NoError(t, err)
	from, to := sender.(state.UserAccountHandler), recipient.(state.UserAccountHandler)
	require.NoError(t, from.AddToBalance(big.NewInt(50)))
	senderBefore, recipientBefore := new(big.Int).Set(from.GetBalance()), new(big.Int).Set(to.GetBalance())
	require.NoError(t, w.store.SaveAccount(from))
	require.NoError(t, w.store.SaveAccount(to))
	root, err = w.store.Commit()
	require.NoError(t, err)
	system, err := w.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	registryRoot := bytes.Clone(system.(state.UserAccountHandler).GetRootHash())
	checkProtected := func() {
		require.NoError(t, w.registry.BeginExecution())
		member, err := w.registry.ClassifyToken(qualT4Token)
		require.NoError(t, err)
		require.True(t, member)
	}
	checkProtected()
	firstScan := decoder.reads
	require.Positive(t, firstScan, "initial check reads the actual retained ordinal")
	for range 3 {
		require.NoError(t, from.SubFromBalance(big.NewInt(1)))
		require.NoError(t, to.AddToBalance(big.NewInt(1)))
		require.NoError(t, w.store.SaveAccount(from))
		require.NoError(t, w.store.SaveAccount(to))
		previous := root
		root, err = w.store.Commit()
		require.NoError(t, err)
		require.NoError(t, w.registry.Committed())
		require.NotEqual(t, previous, root)
		system, err = w.store.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.Equal(t, registryRoot, system.(state.UserAccountHandler).GetRootHash())
		checkProtected()
		require.Equal(t, firstScan, decoder.reads, "ordinary balance changes do not rescan the registry")
	}
	require.Equal(t, new(big.Int).Sub(senderBefore, big.NewInt(3)), from.GetBalance())
	require.Equal(t, new(big.Int).Add(recipientBefore, big.NewInt(3)), to.GetBalance())

	// A new registry root must be validated even when the preceding account
	// roots shared a successful registry snapshot.
	newToken := []byte("OTHER-abcdef")
	newOrigin := bytes.Repeat([]byte{0x55}, 32)
	root = qualT4Commit(t, w, map[string][]byte{
		registryRecordedCountKey:                     qualT4U64(2),
		string(registryPendingOrdinalKey(1)):         newToken,
		string(qualT4RecordKey("pending", newToken)): qualRecordFrame(registryFinalKey(newToken), make([]byte, 8), nil, qualT4Body(1), newOrigin),
	})
	got, err := read(root)
	require.NoError(t, err)
	require.Equal(t, map[string]struct{}{string(qualT4Origin()): {}, string(newOrigin): {}}, got)
	require.Greater(t, decoder.reads, firstScan)
}
