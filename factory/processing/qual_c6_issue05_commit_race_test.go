package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// C6 / Issue 05 and Issue 04 (Round 57 live stops of validator5, observer1
// and validator11 at "advance frontier / reconcile registry"). The live nodes
// had no restart, shuffle or epoch change near the stop, and two consecutive
// settled headers carried the same last-result root. In Supernova the
// headers executor commits every executed block on its own goroutine and
// calls the native registry's Committed(), which replaces the registry
// retention certificate pointer on every block, while the block-commit path
// reads the registry at the settled header's root under the window lock.
//
// This world uses the actual factory, FinalityImport, ShardRegistry, account
// trie, registry retention reader and separate native window store. The
// executor commit is injected between the reader's certificate capture and
// its trie read through the reader's own first flag query.
type c6RaceOwner struct {
	*qualT4Owner
	registry *drwa.ShardRegistry
	flags    *enableEpochsHandlerMock.EnableEpochsHandlerStub
	window   *claudeExt4Node
	execute  func()
	executed int
}

func newC6RaceOwner(t *testing.T, tipAhead bool) *c6RaceOwner {
	accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, accounts, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accounts)
	flags := qualWindowTimeFlags().(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = flags
	root, err := accounts.RootHash()
	require.NoError(t, err)
	o := &c6RaceOwner{qualT4Owner: &qualT4Owner{t: t, accounts: accounts, root: root, journal: accounts.JournalLen()}, flags: flags}
	o.mar, o.hasher = pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	fork := &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return o.nonce, o.selected }}
	handler, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, fork)
	require.NoError(t, err)
	importer := handler.(*drwa.FinalityImport)
	o.source = importer.EvidenceRetention().(*drwaFinalityEvidence)
	o.registry = pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.NoError(t, importer.BindRegistrySettlement(o.registry, pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens))
	require.NotNil(t, o.source.registryOrigins)
	// The native registry follows the executor: ready, certificate of its
	// committed root.
	require.NoError(t, o.registry.BeginExecution())
	require.NoError(t, o.registry.Committed())
	if tipAhead {
		// The executor runs ahead of the settled header: one ordinary
		// executed block moves the committed root past the settled one.
		o.executeOrdinaryBlock("labelled-ordinary-account-ahead-00")
	}

	// The separate native history of the live nodes (Round 57 runs used it).
	n, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	t.Cleanup(func() {
		if o.window != nil {
			o.window.close()
		}
	})
	o.window = n
	o.source.windowStore = n.e.windowStore
	o.source.retention.window = n.e.windowStore
	o.source.windowValidity = 596000

	o.origin = &block.HeaderV3{ShardID: 1, Nonce: 1, Round: 1, Epoch: 12, TimestampMs: 1000, LastExecutionResult: &block.ExecutionResultInfo{}}
	var raw []byte
	raw, o.originHash = o.encode(o.origin)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, o.origin, o.originHash, raw, nil, nil))
	proof := claudeExt4Proof(t, claudeExt4Header{header: o.origin, hash: o.originHash}, 0x0f)
	require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.ProofsUnit, o.origin, o.originHash, proof, nil, nil))

	// The reader's first flag query follows its certificate capture.
	flags.IsFlagEnabledCalled = func(flag core.EnableEpochFlag) bool {
		if o.execute != nil && flag == common.AutoBalanceDataTriesFlag {
			execute := o.execute
			o.execute = nil
			execute()
			o.executed++
		}
		return false
	}
	return o
}

// executeOrdinaryBlock is the headers executor's commit of one executed
// block with an ordinary account change, followed by the native registry's
// commit hook (process/block/baseProcess.go drwaStateCommitted).
func (o *c6RaceOwner) executeOrdinaryBlock(address string) {
	o.t.Helper()
	account, err := o.accounts.LoadAccount([]byte(address))
	require.NoError(o.t, err)
	require.NoError(o.t, o.accounts.SaveAccount(account))
	_, err = o.accounts.Commit()
	require.NoError(o.t, err)
	require.NoError(o.t, o.registry.Committed())
}

// settled is the settled V3 header at a frontier: its last notarized result
// is the registry root the settled header commits.
func (o *c6RaceOwner) settled(nonce, timestamp uint64) (*block.HeaderV3, []byte, []byte) {
	h := &block.HeaderV3{ShardID: 1, Nonce: nonce, Round: nonce, Epoch: 12, TimestampMs: timestamp,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: nonce - 1,
			HeaderHash: o.hasher.Compute("labelled ordinary preceding result"), RootHash: o.root}}}
	raw, hash := o.encode(h)
	o.nonce, o.selected = nonce, hash
	return h, hash, raw
}

func (o *c6RaceOwner) pin(unit dataRetriever.UnitType, h *block.HeaderV3, hash, raw []byte) error {
	if unit == dataRetriever.ProofsUnit {
		raw = claudeExt4Proof(o.t, claudeExt4Header{header: h, hash: hash}, 0x07)
	}
	err := o.source.PinNativeWindowRecord(unit, h, hash, raw, h, hash)
	if err != nil {
		// process/block observeNativeWindow: the refusal is recorded.
		o.source.RecordNativeWindowFault(err)
	}
	return err
}

func TestQualC6Issue05ExecutorCommitDuringRegistryWindowRead(t *testing.T) {
	for _, unit := range []dataRetriever.UnitType{dataRetriever.BlockHeaderUnit, dataRetriever.ProofsUnit} {
		for _, tc := range []struct {
			name     string
			tipAhead bool
			block    string
		}{
			// Idle chain, as on the live nodes (equal consecutive result
			// roots): the executor commits an empty block; the certificate
			// is replaced with the same root and generation.
			{name: "empty executed block", tipAhead: false},
			// Busy chain: the settled root is behind the executor's root and
			// the executor commits another ordinary block during the read.
			{name: "ordinary executed block ahead of settled root", tipAhead: true, block: "labelled-ordinary-account-race-00"},
		} {
			t.Run(unit.String()+"/"+tc.name, func(t *testing.T) {
				o := newC6RaceOwner(t, tc.tipAhead)
				// Three settled frontiers past expiry, spanning more than one
				// certificate validity; the executor commits during each read.
				for i, ts := range []uint64{1000 + 596000 + 1, 1000 + 596000 + 300000, 1000 + 2*596000 + 2} {
					h, hash, raw := o.settled(uint64(3+i), ts)
					o.execute = func() {
						if tc.block == "" {
							require.NoError(t, o.registry.Committed())
							return
						}
						o.executeOrdinaryBlock(tc.block)
						tc.block += "x"
					}
					before := o.executed
					err := o.pin(unit, h, hash, raw)
					if i == 0 {
						require.Equal(t, before+1, o.executed, "the executor committed during the registry read (frontier %d)", ts)
					}
					require.NoError(t, err, "an executor commit is not a native-window fault (frontier %d; revoked %v, stop %v)",
						ts, o.source.windowRevoked, o.source.stopRequested)
					require.False(t, o.source.windowRevoked, "native continuity must not be revoked")
					require.False(t, o.source.stopRequested)
				}
				require.EqualValues(t, 1000+2*596000+2, o.source.windowFrontier, "the window advanced to the last settled frontier")
				// The last frontier expires the first settled header: a second
				// registry read, again with an executor commit inside it.
				require.Equal(t, 2, o.executed)
				// The genuine empty registry releases the expired ordinary
				// origin; nothing was held for a later frontier.
				_, readErr := o.source.windowStore.read(dataRetriever.BlockHeaderUnit, o.originHash, nil)
				require.ErrorIs(t, readErr, storage.ErrKeyNotFound, "expired ordinary origin reconciled and released")
				require.Zero(t, o.source.settledDeferredSince)
				restarted, err := o.window.softRestart()
				require.NoError(t, err, "no continuity revocation survives restart")
				o.window = restarted
			})
		}
	}
}
