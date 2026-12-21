package processing

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

type f2FinalityReadFault struct {
	state.AccountsAdapter
	reads, failAt int
	failure       error
}

func (s *f2FinalityReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, core.SystemAccountAddress) {
		s.reads++
		if s.reads == s.failAt {
			return nil, s.failure
		}
	}
	return s.AccountsAdapter.GetExistingAccount(address)
}

func TestQualF2FinalityConstructionPropagatesEachBudgetReadFailure(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	w := qualSP238HLeaseNew(t, genesis)
	pcf := w.node.pcf
	require.False(t, pcf.drwaInitialProgrammeStartup.Persisted)
	sentinel := errors.New("committed budget store unavailable")
	store := &f2FinalityReadFault{AccountsAdapter: w.node.user, failure: sentinel}
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	validator := &processMocks.HeaderValidatorMock{}
	// The unfaulted owner is built over the node's own store, the store of
	// its one time source, as production does (lane J2, 344bebf3e4c;
	// BindNativeInitialCheckpointExtension refuses any other store).
	owners, err := pcf.newDRWAFinalityImport(w.node.user, validator)
	require.NoError(t, err)
	require.NotNil(t, owners)
	// Only a faulted construction uses the fault wrapper. Its node's time
	// source then reports that same wrapped store, the production pairing
	// the guard requires (time.GetAccountsAdapter() == Accounts).
	inject := func() func() {
		meta, shard := pcf.drwaMetaHeaderTime.source, pcf.drwaShardHeaderTime.source
		if meta != nil {
			pcf.drwaMetaHeaderTime.source = &f2FaultStoreTime{HeaderTimeSource: meta, accounts: store}
		}
		if shard != nil {
			pcf.drwaShardHeaderTime.source = &f2FaultStoreTime{HeaderTimeSource: shard, accounts: store}
		}
		return func() { pcf.drwaMetaHeaderTime.source, pcf.drwaShardHeaderTime.source = meta, shard }
	}
	require.True(t, pcf.drwaMetaHeaderTime.source != nil || pcf.drwaShardHeaderTime.source != nil)
	// Each budget read in turn is failed, until a construction makes fewer
	// reads than the armed index: that one made every read unfaulted.
	count := 0
	for at := 1; ; at++ {
		require.LessOrEqual(t, at, 1024, "bounded budget reads")
		store.reads, store.failAt = 0, at
		restore := inject()
		owners, err := pcf.newDRWAFinalityImport(store, validator)
		restore()
		after, rootErr := store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after)
		require.Equal(t, journal, store.JournalLen())
		if store.reads < at {
			require.NoError(t, err, "no armed read reached: the wrapped store constructs")
			require.NotNil(t, owners)
			break
		}
		require.ErrorIs(t, err, drwa.ErrBudgetLimits, "budget read %d", at)
		require.ErrorIs(t, err, sentinel, "budget read %d", at)
		require.Nil(t, owners)
		count = at
	}
	require.GreaterOrEqual(t, count, 3)
}

// f2FaultStoreTime is the node's own time source reporting the faulted
// store as its accounts adapter (TEST ONLY: used only while a fault is
// armed).
type f2FaultStoreTime struct {
	drwa.HeaderTimeSource
	accounts state.AccountsAdapter
}

func (s *f2FaultStoreTime) GetAccountsAdapter() state.AccountsAdapter { return s.accounts }

// A different real hash algorithm supplies a consistent but incompatible
// output width, not a mock that changes answers between constructors.
type f2WideHasher struct{}

func (*f2WideHasher) Compute(input string) []byte {
	h := sha512.Sum512([]byte(input))
	return h[:]
}
func (h *f2WideHasher) EmptyHash() []byte    { return h.Compute("") }
func (*f2WideHasher) Size() int              { return sha512.Size }
func (h *f2WideHasher) IsInterfaceNil() bool { return h == nil }

type f2WideCore struct {
	factory.CoreComponentsHolder
}

func (*f2WideCore) Hasher() hashing.Hasher { return &f2WideHasher{} }

func TestQualF2FinalityConstructionRefusesIncompatibleOpenEffectHashWidth(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	w := qualSP238HLeaseNew(t, genesis)
	pcf := w.node.pcf
	validator := &processMocks.HeaderValidatorMock{}
	owners, err := pcf.newDRWAFinalityImport(w.node.user, validator)
	require.NoError(t, err)
	require.NotNil(t, owners)
	root, err := w.node.user.RootHash()
	require.NoError(t, err)
	journal := w.node.user.JournalLen()
	pcf.coreData = &f2WideCore{CoreComponentsHolder: pcf.coreData}
	owners, err = pcf.newDRWAFinalityImport(w.node.user, validator)
	require.ErrorIs(t, err, drwa.ErrOpenEffects)
	require.Nil(t, owners)
	after, err := w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.node.user.JournalLen())
}

// A missing gas-schedule dependency is a construction refusal. It is not
// authority or a price, and should leave the committed account unchanged.
func TestQualR22FinalityConstructionWithoutGasSchedule(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	w := qualSP238HLeaseNew(t, genesis)
	pcf := w.node.pcf
	root, err := w.node.user.RootHash()
	require.NoError(t, err)
	journal := w.node.user.JournalLen()
	pcf.gasSchedule = nil
	owner, err := pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrCarrierFunding)
	require.Nil(t, owner)
	after, err := w.node.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.node.user.JournalLen())
}
