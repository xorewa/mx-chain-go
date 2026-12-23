package processing

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	dataBlock "github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/parsers"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-59 genesis-epoch same-database restart, revision 3 (design stage).
// These functions answer the independent validation's findings F-2.1, F-2.2,
// C-1, V-3 and V-4. Like drwaGenesisEpochRestartPlan.go they have no
// production caller: O19 = A keeps the refusal in Create until the design is
// independently validated, and a test fails if a production caller appears.

var errDRWAGenesisEpochState = fmt.Errorf("%w: genesis-epoch restart state unavailable or inconsistent", errDRWAProvenanceMismatch)

// restoreDRWAGenesisEpochUserState is D5: before storage bootstrap, set the
// user trie to the captured own-role genesis root without writing it, and
// prove that every main-trie and data-trie node of that root is present.
// Upstream gets this state from the genesis rerun; storage bootstrap does
// not set it when no block was committed (F-2.1). Missing nodes refuse.
func restoreDRWAGenesisEpochUserState(accountsDB state.AccountsAdapter, root []byte, marshaller marshal.Marshalizer) error {
	if check.IfNil(accountsDB) || check.IfNil(marshaller) || len(root) == 0 {
		return errDRWAGenesisEpochState
	}
	if err := accountsDB.RecreateTrie(holders.NewDefaultRootHashesHolder(bytes.Clone(root))); err != nil {
		return errors.Join(errDRWAGenesisEpochState, err)
	}
	live, err := accountsDB.RootHash()
	if err != nil || !bytes.Equal(live, root) {
		return errors.Join(errDRWAGenesisEpochState, err)
	}
	return verifyDRWAStateComplete(accountsDB, root, marshaller)
}

// drwaGenesisEpochHasCommittedBlock is storage bootstrap's own test for a
// committed block after genesis (baseStorageBootstrapper.go:120-126): the
// highest saved boot round is above the genesis round.
func drwaGenesisEpochHasCommittedBlock(highestBootRound int64, genesisRound uint64) bool {
	return highestBootRound > int64(genesisRound)
}

// prepareDRWAGenesisEpochUserState is D5a, revision 4. Before any block is
// committed the genesis state is the only state, so it must be restored
// completely or the restart refuses. Once a block is committed, storage
// bootstrap restores that block's state (checked by D5b) as it does upstream,
// and production pruning may already have removed genesis-only nodes
// (process/block/baseProcess.go:2676-2692, :3113-3121). Then the complete
// genesis state is restored when it is still present; otherwise the user
// trie is left at the empty root, with nothing written, and the restart
// continues on storage bootstrap. It returns whether the genesis state was
// restored.
func prepareDRWAGenesisEpochUserState(accountsDB state.AccountsAdapter, root []byte, committed bool,
	marshaller marshal.Marshalizer) (bool, error) {
	if check.IfNil(accountsDB) || check.IfNil(marshaller) || len(root) == 0 {
		return false, errDRWAGenesisEpochState
	}
	err := restoreDRWAGenesisEpochUserState(accountsDB, root, marshaller)
	if err == nil {
		return true, nil
	}
	if !committed {
		return false, err
	}
	if err = accountsDB.RecreateTrie(holders.NewDefaultRootHashesHolder(common.EmptyTrieHash)); err != nil {
		return false, errors.Join(errDRWAGenesisEpochState, err)
	}
	return false, nil
}

// verifyDRWAStateComplete reads every node of the main trie at root and of
// every account data trie it references. Any missing or unreadable node is a
// refusal; nothing is written.
func verifyDRWAStateComplete(accountsDB state.AccountsAdapter, root []byte, marshaller marshal.Marshalizer) error {
	leaves, err := readDRWATrieLeaves(accountsDB, root)
	if err != nil {
		return err
	}
	for _, value := range leaves {
		account := &accounts.UserAccountData{}
		if marshaller.Unmarshal(account, value) != nil {
			// A code leaf or another non-account value has no data trie.
			continue
		}
		dataRoot := account.GetRootHash()
		if len(dataRoot) == 0 || common.IsEmptyTrie(dataRoot) {
			continue
		}
		if _, err = readDRWATrieLeaves(accountsDB, dataRoot); err != nil {
			return err
		}
	}
	return nil
}

func readDRWATrieLeaves(accountsDB state.AccountsAdapter, root []byte) ([][]byte, error) {
	channels := &common.TrieIteratorChannels{
		LeavesChan: make(chan core.KeyValueHolder, common.TrieLeavesChannelDefaultCapacity),
		ErrChan:    errChan.NewErrChanWrapper(),
	}
	if err := accountsDB.GetAllLeaves(channels, context.Background(), bytes.Clone(root), parsers.NewMainTrieLeafParser()); err != nil {
		return nil, errors.Join(errDRWAGenesisEpochState, err)
	}
	var values [][]byte
	for leaf := range channels.LeavesChan {
		values = append(values, bytes.Clone(leaf.Value()))
	}
	if err := channels.ErrChan.ReadFromChanNonBlocking(); err != nil {
		return nil, errors.Join(errDRWAGenesisEpochState, err)
	}
	return values, nil
}

// checkValidatorStatsRoot is C-1: the root recomputed by
// finalizeGenesisHeaders (processComponents.go:1188) must equal, byte for
// byte, the captured metachain ValidatorStatsRootHash, or the restart refuses
// before the recomputed value replaces the captured one.
func (p *drwaGenesisEpochRestartPlan) checkValidatorStatsRoot(recomputed []byte) error {
	if p == nil {
		return errDRWAGenesisEpochState
	}
	meta, ok := p.headers[core.MetachainShardId].(data.MetaHeaderHandler)
	if !ok || check.IfNil(meta) || len(recomputed) == 0 || !bytes.Equal(meta.GetValidatorStatsRootHash(), recomputed) {
		return errDRWAGenesisEpochState
	}
	return nil
}

// drwaGenesisEpochBootstrapChain is the read-only part of the chain handler
// that the post-bootstrap check needs.
type drwaGenesisEpochBootstrapChain interface {
	GetGenesisHeader() data.HeaderHandler
	GetGenesisHeaderHash() []byte
	GetCurrentBlockHeader() data.HeaderHandler
	GetCurrentBlockRootHash() []byte
}

// drwaBootstrapSelectedRoots returns the user and peer roots that upstream
// storage bootstrap restores for the selected header. On a V3 (Supernova)
// header both come from its last execution result: the user root as in
// getRootHashForBlock (baseStorageBootstrapper.go:375-388) and the peer root
// as in RevertPeerState (process/peer/process.go:930-939); MetaBlockV3's own
// GetValidatorStatsRootHash is always nil. On an earlier header the user root
// is the one bootstrap recorded with the block (it can be the scheduled root,
// :390-400 and :650), and the metachain peer root is the header field.
func drwaBootstrapSelectedRoots(selected data.HeaderHandler, recordedRoot []byte) ([]byte, []byte, error) {
	if selected.IsHeaderV3() {
		result, err := common.ExtractBaseExecutionResultHandler(selected.GetLastExecutionResultHandler())
		if err != nil || check.IfNil(result) {
			return nil, nil, errors.Join(errDRWAGenesisEpochState, err)
		}
		var peerRoot []byte
		if selected.GetShardID() == core.MetachainShardId {
			meta, ok := selected.GetLastExecutionResultHandler().(data.LastMetaExecutionResultHandler)
			if !ok || check.IfNil(meta) || check.IfNil(meta.GetExecutionResultHandler()) {
				return nil, nil, errDRWAGenesisEpochState
			}
			peerRoot = meta.GetExecutionResultHandler().GetValidatorStatsRootHash()
		}
		return result.GetRootHash(), peerRoot, nil
	}
	var peerRoot []byte
	if meta, ok := selected.(data.MetaHeaderHandler); ok {
		peerRoot = meta.GetValidatorStatsRootHash()
	}
	return recordedRoot, peerRoot, nil
}

// verifyGenesisEpochBootstrapState is the post-bootstrap half of D5 and the
// answer to F-2.2. Upstream storage bootstrap drops a failed revert to the
// genesis roots (baseStorageBootstrapper.go:798-803). After bootstrap the
// live user root (and on the metachain the live peer root) must equal the
// roots of the block bootstrap selected; with no current block that is the
// captured genesis, whose state must then be complete.
func (p *drwaGenesisEpochRestartPlan) verifyGenesisEpochBootstrapState(self uint32, chain drwaGenesisEpochBootstrapChain,
	userState, peerState state.AccountsAdapter, marshaller marshal.Marshalizer) error {
	if p == nil || chain == nil || check.IfNil(userState) || check.IfNil(marshaller) ||
		(self == core.MetachainShardId) == check.IfNil(peerState) {
		return errDRWAGenesisEpochState
	}
	own, ok := p.headers[self]
	if !ok || check.IfNil(own) {
		return errDRWAGenesisEpochState
	}
	genesis := chain.GetGenesisHeader()
	if check.IfNil(genesis) || !bytes.Equal(chain.GetGenesisHeaderHash(), p.selfHash) {
		return errDRWAGenesisEpochState
	}
	ownRaw, err := marshaller.Marshal(own)
	if err != nil {
		return errors.Join(errDRWAGenesisEpochState, err)
	}
	chainRaw, err := marshaller.Marshal(genesis)
	if err != nil || !bytes.Equal(chainRaw, ownRaw) {
		return errors.Join(errDRWAGenesisEpochState, err)
	}

	selected := chain.GetCurrentBlockHeader()
	atGenesis := check.IfNil(selected)
	var userRoot, peerRoot []byte
	if atGenesis {
		// Genesis headers are never V3 (genesis/process builds none).
		userRoot = own.GetRootHash()
		if meta, isMeta := p.headers[core.MetachainShardId].(data.MetaHeaderHandler); isMeta && !check.IfNil(meta) {
			peerRoot = meta.GetValidatorStatsRootHash()
		}
	} else {
		userRoot, peerRoot, err = drwaBootstrapSelectedRoots(selected, chain.GetCurrentBlockRootHash())
		if err != nil {
			return err
		}
	}
	live, err := userState.RootHash()
	if err != nil || len(userRoot) == 0 || !bytes.Equal(live, userRoot) {
		return errors.Join(errDRWAGenesisEpochState, err)
	}
	if self == core.MetachainShardId {
		live, err = peerState.RootHash()
		if err != nil || len(peerRoot) == 0 || !bytes.Equal(live, peerRoot) {
			return errors.Join(errDRWAGenesisEpochState, err)
		}
	}
	if atGenesis {
		return verifyDRWAStateComplete(userState, userRoot, marshaller)
	}
	return nil
}

// drwaGenesisIndexing is the genesis indexing input rebuilt read-only from
// the writes the original start made in indexGenesisBlocks (V-3 option c).
type drwaGenesisIndexing struct {
	altered      data.HeaderHandler
	body         *dataBlock.Body
	transactions map[string]data.TransactionHandler
}

// readGenesisIndexing reads back what indexGenesisBlocks wrote at the
// original start instead of writing it again: the altered "_genesis" header
// and its nonce slot (processComponents.go:1691), the miniblocks (:1672) and
// transactions (:1678) it names. The plain nonce slot (:1686) is checked by
// newDRWAGenesisEpochRestartPlan. Every stored value must hash to its key and
// agree with the captured own header; nothing is written.
func (p *drwaGenesisEpochRestartPlan) readGenesisIndexing(self uint32, store drwaGenesisHeaderStore,
	nonces typeConverters.Uint64ByteSliceConverter, marshaller marshal.Marshalizer, hasher hashing.Hasher) (*drwaGenesisIndexing, error) {
	if p == nil || store == nil || check.IfNil(nonces) || check.IfNil(marshaller) || check.IfNil(hasher) {
		return nil, errDRWAGenesisEpochState
	}
	own, ok := p.headers[self]
	if !ok || check.IfNil(own) {
		return nil, errDRWAGenesisEpochState
	}
	alteredKey := append(bytes.Clone(p.selfHash), []byte(common.GenesisStorageSuffix)...)
	nonceKey := append(nonces.ToByteSlice(own.GetNonce()), []byte(common.GenesisStorageSuffix)...)
	slot, err := store.Get(dataRetriever.GetHdrNonceHashDataUnit(self), nonceKey)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("genesis-epoch altered nonce slot read", errDRWAGenesisEpochState, err)
	}
	if !bytes.Equal(slot, alteredKey) {
		return nil, vm.DRWALocalRecordFault("genesis-epoch altered nonce slot", errDRWAGenesisEpochState)
	}
	alteredRaw, err := store.Get(dataRetriever.GetHeadersDataUnit(self), alteredKey)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("genesis-epoch altered header read", errDRWAGenesisEpochState, err)
	}
	altered, err := process.UnmarshalHeader(self, marshaller, alteredRaw)
	if err != nil {
		return nil, errors.Join(errDRWAGenesisEpochState, err)
	}
	// The altered header is the captured header plus its miniblock headers
	// and, when the original start had outport drivers, its transaction count.
	stripped := altered.ShallowClone()
	if stripped.SetMiniBlockHeaderHandlers(nil) != nil || stripped.SetTxCount(own.GetTxCount()) != nil {
		return nil, errDRWAGenesisEpochState
	}
	strippedRaw, err := marshaller.Marshal(stripped)
	ownRaw, ownErr := marshaller.Marshal(own)
	if err != nil || ownErr != nil || !bytes.Equal(strippedRaw, ownRaw) {
		return nil, errors.Join(errDRWAGenesisEpochState, err, ownErr)
	}

	body := &dataBlock.Body{}
	transactions := make(map[string]data.TransactionHandler)
	for _, header := range altered.GetMiniBlockHeaderHandlers() {
		miniBlockRaw, getErr := store.Get(dataRetriever.MiniBlockUnit, header.GetHash())
		if getErr != nil {
			return nil, vm.DRWALocalRecordFault("genesis-epoch miniblock read", errDRWAGenesisEpochState, getErr)
		}
		if !bytes.Equal(hasher.Compute(string(miniBlockRaw)), header.GetHash()) {
			return nil, errDRWAGenesisEpochState
		}
		miniBlock := &dataBlock.MiniBlock{}
		if marshaller.Unmarshal(miniBlock, miniBlockRaw) != nil ||
			miniBlock.GetSenderShardID() != header.GetSenderShardID() || miniBlock.GetReceiverShardID() != header.GetReceiverShardID() ||
			int32(miniBlock.GetType()) != header.GetTypeInt32() || uint32(len(miniBlock.GetTxHashes())) != header.GetTxCount() {
			return nil, errDRWAGenesisEpochState
		}
		for _, txHash := range miniBlock.GetTxHashes() {
			txRaw, txErr := store.Get(dataRetriever.TransactionUnit, txHash)
			if txErr != nil {
				return nil, vm.DRWALocalRecordFault("genesis-epoch transaction read", errDRWAGenesisEpochState, txErr)
			}
			if !bytes.Equal(hasher.Compute(string(txRaw)), txHash) {
				return nil, errDRWAGenesisEpochState
			}
			tx := &transaction.Transaction{}
			if marshaller.Unmarshal(tx, txRaw) != nil {
				return nil, errDRWAGenesisEpochState
			}
			transactions[string(txHash)] = tx
		}
		body.MiniBlocks = append(body.MiniBlocks, miniBlock)
	}
	return &drwaGenesisIndexing{altered: altered, body: body, transactions: transactions}, nil
}

// newGenesisEpochPersistedNativeAcceptedHistory is the D8 rule. Persisted
// shards skip the chain-genesis comparison when reading
// (drwaNativeAcceptedHistory.go:220-222), so the anchor is the only binding
// of the chain genesis. At the genesis epoch the chain genesis is the real
// captured header (D3), so instead of the later-epoch rootless placeholder
// the chain genesis must equal the pinned capture's own-role header in bytes
// and hash. Another shard's header, a placeholder or any other header refuses.
func (pcf *processComponentsFactory) newGenesisEpochPersistedNativeAcceptedHistory(source *drwaFinalityEvidence,
	validator process.HeaderConstructionValidator) (*nativeAcceptedHistory, error) {
	startup := pcf.drwaInitialProgrammeStartup
	if startup == nil || !startup.Persisted || pcf.drwaPersistedProvenancePin == ([32]byte{}) || !pcf.drwaOriginalRoleBound ||
		source == nil || check.IfNil(source.marshaller) || check.IfNil(source.hasher) {
		return nil, errDRWAProvenanceMissing
	}
	identity, err := pcf.drwaInitialHistoryIdentityRead()
	if err != nil {
		// The identity unit belongs to this node. Preserve its classified
		// read failure and cause instead of treating it as absent history.
		return nil, err
	}
	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	chain, ok := pcf.data.Blockchain().(nativeAcceptedHistoryChain)
	integrity := pcf.bootstrapComponents.HeaderIntegrityVerifier()
	nonce := pcf.coreData.Uint64ByteSliceConverter()
	if identity == nil {
		return nil, vm.DRWAConfigFault("genesis-epoch persisted history: deployment identity owner", drwa.ErrDeploymentIdentity)
	}
	if !ok || check.IfNil(chain) || check.IfNil(validator) || check.IfNil(integrity) || check.IfNil(nonce) {
		return nil, vm.DRWAConfigFault("genesis-epoch persisted history: chain, validator, integrity or nonce owner", drwa.ErrFinalityImport)
	}
	shard, chainID := coordinator.SelfId(), pcf.coreData.ChainID()
	if shard == core.MetachainShardId || shard != pcf.drwaOriginalExecutingRole {
		return nil, errDRWAGenesisEpochState
	}
	unit := pcf.drwaIdentityOwner.currentUnit()
	anchor, err := unit.readOriginalGenerationProvenance(drwaOriginalGenerationExpectation{
		recordSHA256: pcf.drwaPersistedProvenancePin, originalConfig: startup.PredecessorConfiguration,
		originalDatabasePath: startup.OriginalDatabasePath, chainID: chainID,
		shardCount: coordinator.NumberOfShards(), shardID: shard,
		originalRole: pcf.drwaOriginalExecutingRole, originalRoleBound: true,
		genesisNonce: pcf.genesisNonce, genesisRound: pcf.genesisRound,
	}, source.marshaller, source.hasher)
	if err != nil {
		return nil, err
	}
	genesis := chain.GetGenesisHeader()
	if check.IfNil(genesis) || genesis.GetEpoch() != identity.GenesisEpoch() {
		return nil, errDRWAGenesisEpochState
	}
	raw, err := source.marshaller.Marshal(genesis)
	if err != nil || !bytes.Equal(raw, anchor.raw) || !bytes.Equal(source.hasher.Compute(string(raw)), anchor.hash) ||
		!bytes.Equal(chain.GetGenesisHeaderHash(), anchor.hash) {
		return nil, errors.Join(errDRWAGenesisEpochState, err)
	}
	return &nativeAcceptedHistory{chain: chain, validator: validator, integrity: integrity, nonce: nonce,
		deployment: pcf.drwaInitialHistoryIdentity, deploymentRead: pcf.drwaInitialHistoryIdentityRead, shard: shard, chainID: []byte(chainID),
		genesis: anchor.raw, genesisHash: anchor.hash, genesisNonce: pcf.genesisNonce,
		maxBytes: startup.Limits.AggregateBytes, persisted: true}, nil
}
