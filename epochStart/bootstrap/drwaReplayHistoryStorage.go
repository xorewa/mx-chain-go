package bootstrap

import (
	"bytes"
	"fmt"
	"maps"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
)

func drwaReplayHashSize(args StorageHandlerArgs) int {
	if !args.RetainDRWAReplayHistory {
		return 0
	}
	return args.Hasher.Size()
}

func (s *syncValidatorStatus) captureDRWAReplayValidatorInfos(values map[string]*state.ShardValidatorInfo) {
	if !s.drwaConfigured || len(values) == 0 {
		return
	}
	if s.drwaValidatorInfo == nil {
		s.drwaValidatorInfo = make(map[string]*state.ShardValidatorInfo, len(values))
	}
	maps.Copy(s.drwaValidatorInfo, values)
}

func (e *epochStartBootstrap) persistDRWABootstrapReplay(service dataRetriever.StorageService, peers []*block.MiniBlock, snapshotHeader data.HeaderHandler) error {
	if !e.drwaConfigured {
		return nil
	}
	headers := e.drwaHistoryHeaders
	if len(headers) == 0 {
		headers = []data.HeaderHandler{e.epochStartMeta, e.prevEpochStartMeta}
	}
	codec, hasher := e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher()
	var records []storageFactory.DRWAReplayRecord
	for _, header := range headers {
		if check.IfNil(header) || header.GetNonce() == 0 {
			continue
		}
		var err error
		records, err = e.appendDRWAHeaderRecords(records, header, nil)
		if err != nil {
			return err
		}
	}
	for hash, header := range e.drwaShardContinuation {
		var err error
		records, err = e.appendDRWAHeaderRecords(records, header, []byte(hash))
		if err != nil {
			return err
		}
	}

	for _, peer := range peers {
		raw, err := codec.Marshal(peer)
		if err != nil {
			return fmt.Errorf("encode DRWA replay peer miniblock: %w", err)
		}
		records = append(records, storageFactory.DRWAReplayRecord{Unit: dataRetriever.MiniBlockUnit, Key: hasher.Compute(string(raw)), Data: raw})
	}
	if status, ok := e.nodesConfigHandler.(*syncValidatorStatus); ok {
		for hash, info := range status.drwaValidatorInfo {
			raw, err := codec.Marshal(info)
			if err != nil {
				return fmt.Errorf("encode DRWA replay validator info hash=%x: %w", hash, err)
			}
			records = append(records, storageFactory.DRWAReplayRecord{Unit: dataRetriever.UnsignedTransactionUnit, Key: []byte(hash), Data: raw})
		}
	}
	headerHash, err := core.CalculateHash(codec, hasher, snapshotHeader)
	if err != nil {
		return err
	}
	return storageFactory.SaveDRWAReplayRecords(service, records, int64(snapshotHeader.GetRound()), headerHash)
}

func (e *epochStartBootstrap) commitDRWABootstrapReplay(service dataRetriever.StorageService, snapshotHeader data.HeaderHandler) error {
	if !e.drwaConfigured {
		return nil
	}
	headerHash, err := core.CalculateHash(e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher(), snapshotHeader)
	if err != nil {
		return err
	}
	return storageFactory.CommitDRWAReplayRecords(service, int64(snapshotHeader.GetRound()), headerHash)
}

func (e *epochStartBootstrap) drwaEpochStartProofRecord(header data.HeaderHandler, hash []byte) (storageFactory.DRWAReplayRecord, error) {
	proof, err := e.dataPool.Proofs().GetProof(header.GetShardID(), hash)
	if err != nil {
		return storageFactory.DRWAReplayRecord{}, err
	}
	if !check.IfNil(proof) && !bytes.Equal(proof.GetHeaderHash(), hash) {
		return storageFactory.DRWAReplayRecord{}, common.ErrInvalidHeaderProof
	}
	if err = common.VerifyProofAgainstHeader(proof, header); err != nil {
		return storageFactory.DRWAReplayRecord{}, err
	}
	raw, err := e.coreComponentsHolder.InternalMarshalizer().Marshal(proof)
	return storageFactory.DRWAReplayRecord{Unit: dataRetriever.ProofsUnit, Key: hash, Data: raw}, err
}

func (e *epochStartBootstrap) drwaContinuationObserver() func(data.HeaderHandler, []byte) {
	if !e.drwaConfigured {
		return nil
	}
	e.drwaShardContinuation = make(map[string]data.HeaderHandler)
	return func(header data.HeaderHandler, hash []byte) {
		e.drwaShardContinuation[string(hash)] = header
	}
}

func (e *epochStartBootstrap) appendDRWAHeaderRecords(records []storageFactory.DRWAReplayRecord, header data.HeaderHandler, expectedHash []byte) ([]storageFactory.DRWAReplayRecord, error) {
	raw, err := e.coreComponentsHolder.InternalMarshalizer().Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("encode DRWA replay header shard=%d epoch=%d nonce=%d: %w", header.GetShardID(), header.GetEpoch(), header.GetNonce(), err)
	}
	hash := e.coreComponentsHolder.Hasher().Compute(string(raw))
	if len(expectedHash) != 0 && !bytes.Equal(hash, expectedHash) {
		return nil, fmt.Errorf("DRWA replay header shard=%d epoch=%d nonce=%d hash=%x: %w", header.GetShardID(), header.GetEpoch(), header.GetNonce(), expectedHash, process.ErrBlockHashDoesNotMatch)
	}
	headerUnit, nonceUnit := dataRetriever.BlockHeaderUnit, dataRetriever.GetHdrNonceHashDataUnit(header.GetShardID())
	if header.GetShardID() == core.MetachainShardId {
		headerUnit, nonceUnit = dataRetriever.MetaBlockUnit, dataRetriever.MetaHdrNonceHashDataUnit
	}
	records = append(records, storageFactory.DRWAReplayRecord{Unit: headerUnit, Key: hash, Data: raw})
	if common.IsProofsFlagEnabledForHeader(e.enableEpochsHandler, header) {
		proof, proofErr := e.drwaEpochStartProofRecord(header, hash)
		if proofErr != nil {
			return nil, fmt.Errorf("DRWA replay header shard=%d epoch=%d nonce=%d hash=%x equivalent proof: %w", header.GetShardID(), header.GetEpoch(), header.GetNonce(), hash, proofErr)
		}
		nonceKey := e.coreComponentsHolder.Uint64ByteSliceConverter().ToByteSlice(header.GetNonce())
		records = append(records, proof, storageFactory.DRWAReplayRecord{Unit: nonceUnit, Key: nonceKey, Data: hash})
	}
	return records, nil
}
