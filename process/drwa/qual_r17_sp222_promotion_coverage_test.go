package drwa

import (
	"bytes"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/stretchr/testify/require"
)

type r17RegistryOriginReadFault struct {
	*sp222Source
	origin        []byte
	count, failAt int
}

func (s *r17RegistryOriginReadFault) Header(shard uint32, hash []byte) (data.HeaderHandler, error) {
	if bytes.Equal(hash, s.origin) {
		s.count++
		if s.count == s.failAt {
			return nil, errSP222Fault
		}
	}
	return s.sp222Source.Header(shard, hash)
}

func TestQualR17SP222RegistryPromotionJournalOutages(t *testing.T) {
	const token = "TOKEN-abcdef"
	w, delivery, in := r17RegistryCoverageWorld(t)
	index, err := NewSetupRoleInventory(ArgsOpenEffects{Accounts: w.faults, Marshaller: w.mar, Hasher: w.imp.args.Hasher, RecordBytes: w.imp.args.MaxRecordBytes})
	require.NoError(t, err)
	require.NoError(t, w.registry.SetSetupRoleInventory(index))
	w.beginRegistry(delivery)
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.commitRegistry(delivery)
	carry := w.next(true)
	w.beginRegistry(carry)
	w.commitRegistry(carry)
	m := w.meta([]data.HeaderHandler{carry}, []data.HeaderHandler{delivery})
	for _, ref := range [][]byte{m, w.meta(nil, nil)} {
		h := w.next(false, ref)
		w.beginRegistry(h)
		w.commitRegistry(h)
	}
	promoting := w.next(false, w.meta(nil, nil))
	root := w.root()
	s := w.registry.settlement
	require.ErrorIs(t, s.applyPromotion(registryFinalKey([]byte(token)), nil, nil), ErrInvalidRegistryDelta)
	origin := &r17RegistryOriginReadFault{sp222Source: w.src, origin: w.hash(delivery)}
	w.imp.args.Source = origin
	w.faults.totals = make(map[string]int)
	w.beginRegistry(promoting)
	totals := w.faults.totals
	w.faults.totals = nil
	originReads := origin.count
	require.Positive(t, originReads)
	_, holders, err := index.read([]byte(token))
	require.NoError(t, err)
	require.Empty(t, holders, "first application creates the empty role index")
	w.revert()
	origin.count, origin.failAt = 0, originReads
	require.NoError(t, w.registry.BeginExecution())
	require.Error(t, w.begin(promoting))
	w.revert()
	require.Equal(t, root, w.root())
	require.NoError(t, w.registry.BeginExecution())
	w.status(token, true, false)
	w.imp.args.Source = w.src
	for _, kind := range []string{"load", "read", "write", "save"} {
		require.Positive(t, totals[kind], kind)
		for at := 1; at <= totals[kind]; at++ {
			require.NoError(t, w.registry.BeginExecution())
			w.faults.kind, w.faults.at, w.faults.count = kind, at, 0
			err = w.begin(promoting)
			w.faults.kind = ""
			require.Error(t, err, "%s %d", kind, at)
			w.revert()
			require.Equal(t, root, w.root())
			require.NoError(t, w.registry.BeginExecution())
			w.status(token, true, false)
			_, _, err = index.read([]byte(token))
			require.Error(t, err, "no role index before promotion")
		}
	}
	w.beginRegistry(promoting)
	w.status(token, true, true)
	w.commitRegistry(promoting)
	_, holders, err = index.read([]byte(token))
	require.NoError(t, err)
	require.Empty(t, holders)
	// A final member remains a proven member only while its retained
	// record is available from the original account.
	account, err := w.registry.systemAccount()
	require.NoError(t, err)
	require.NoError(t, s.settledMember(account, []byte(token), 0))
	w.faults.kind, w.faults.at, w.faults.count = "read", 1, 0
	err = s.settledMember(account, []byte(token), 0)
	w.faults.kind = ""
	require.ErrorIs(t, err, errSP222Fault)
	savedMarshaller := w.imp.args.Marshaller
	w.imp.args.Marshaller = r17RegistryEncodeFault{savedMarshaller}
	require.ErrorIs(t, s.settledMember(account, []byte(token), 0), errSP222Fault)
	w.imp.args.Marshaller = savedMarshaller
	committed := w.root()
	codec, err := newRegistrationRecords(w.faults, w.mar, w.imp.args.Hasher, w.imp.args.MaxRecordBytes)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: codec}
	finalKey, err := records.key("final", registryFinalKey([]byte(token)))
	require.NoError(t, err)
	native, err := w.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	u := native.(state.UserAccountHandler)
	require.NoError(t, u.SaveKeyValue(finalKey, nil))
	require.NoError(t, w.store.SaveAccount(u))
	require.ErrorIs(t, w.registry.reconstruct(w.root()), ErrInvalidRegistryDelta)
	_, err = w.registry.ClassifyToken([]byte(token))
	require.ErrorIs(t, err, ErrClassificationUnresolved)
	require.NoError(t, w.store.RevertToSnapshot(0))
	require.Equal(t, committed, w.root())
	require.NoError(t, w.registry.BeginExecution())
	w.status(token, true, true)
}
