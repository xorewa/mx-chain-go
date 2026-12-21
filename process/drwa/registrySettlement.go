package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
)

const registryFinalityClass = "registry-member/"
const registryRecordedCountKey = core.ProtectedKeyPrefix + "DRWA@registryRecorded@count"
const registryPendingOrdinalPrefix = core.ProtectedKeyPrefix + "DRWA@registryRecorded@ordinal@"
const registryRetentionAnchorKey = core.ProtectedKeyPrefix + "DRWA@registryRecorded@retentionAnchorV1"

// registrySettlement is the registry's private finality class. Only the
// original native delta owner can stage a member. Promotion is performed by
// the existing origin-local importer, not a receipt arrival or a registry scan.
type registrySettlement struct {
	registry  *ShardRegistry
	importer  *FinalityImport
	maxTokens uint64
	readiness func() error
	// permit is scoped to the original delivery under the importer lock.
	permitKey, permitBody []byte
	permitGas             uint64
}

func (s *registrySettlement) IsInterfaceNil() bool { return s == nil }

func (s *registrySettlement) requireReady() error {
	if s.readiness == nil {
		return nil
	}
	err := s.readiness()
	if err != nil && !errors.Is(err, vm.ErrDRWAExecution) {
		return vm.DRWAConfigFault("requireReady", err)
	}
	return err
}

// BindRegistrySettlement installs the class before native execution. The
// factory binds one original registry to its own processing store/importer.
func (f *FinalityImport) BindRegistrySettlement(r *ShardRegistry, maxTokens uint64) error {
	if f == nil || r == nil || f.args.Accounts != r.accounts ||
		f.args.SelfShardID != r.shard || maxTokens == 0 || r.settlement != nil ||
		f.args.RecipientEvidenceBytes <= 0 || check.IfNil(f.args.RecipientPools) {
		return ErrInvalidRegistryDelta
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	if f.records != nil || f.args.Classes[registryFinalityClass] != nil {
		return ErrInvalidRegistryDelta
	}
	for _, prefix := range f.prefixes {
		if bytes.HasPrefix([]byte(prefix), []byte(registryFinalityClass)) || bytes.HasPrefix([]byte(registryFinalityClass), []byte(prefix)) {
			return ErrInvalidRegistryDelta
		}
	}
	class := &registrySettlement{registry: r, importer: f, maxTokens: maxTokens}
	if owner, ok := f.args.Source.(interface {
		BindRegistryOriginRetention(func([]byte) (map[string]struct{}, error)) error
	}); ok {
		if err := owner.BindRegistryOriginRetention(class.retentionOriginReader()); err != nil {
			return err
		}
		if last, accepts := f.args.Source.(interface {
			BindRegistryLastUse(func([]byte) (map[string]struct{}, error)) error
		}); accepts {
			if err := last.BindRegistryLastUse(class.retentionLastUseReader()); err != nil {
				return err
			}
		}
	}
	if owner, ok := f.args.Source.(interface{ RegistrySettlementReady() error }); ok {
		class.readiness = owner.RegistrySettlementReady
	}
	f.args.Classes[registryFinalityClass] = class
	// The class must not overlap another owner, regardless of prefix order.
	f.prefixes = append(f.prefixes, registryFinalityClass)
	r.settlement = class
	return nil
}

func registryFinalKey(token []byte) []byte {
	return append([]byte(registryFinalityClass), token...)
}

func registryPendingOrdinalKey(ordinal uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte(registryPendingOrdinalPrefix), ordinal)
}

// Advance the commitment in the same account save as the mutation. For a
// pre-commitment account, its root binds all inherited registry entries.
func (s *registrySettlement) advanceRetentionAnchor(account vmcommon.UserAccountHandler, kind byte, token, body, origin []byte) error {
	hasher := s.importer.args.Hasher
	prior, err := shardRegistryValue(account, []byte(registryRetentionAnchorKey))
	if err != nil || (len(prior) != 0 && len(prior) != hasher.Size()) {
		return keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	}
	input := []byte(registryRetentionAnchorKey)
	if len(prior) == 0 {
		input = append(input, 0)
		prior = account.GetRootHash()
	} else {
		input = append(input, 1)
	}
	input = append(input, kind)
	for _, field := range [][]byte{prior, token, body, origin} {
		input = binary.BigEndian.AppendUint64(input, uint64(len(field)))
		input = append(input, field...)
	}
	return account.AccountDataHandler().SaveKeyValue([]byte(registryRetentionAnchorKey), hasher.Compute(string(input)))
}

func registryRecordedCount(account vmcommon.UserAccountHandler, cap uint64) (uint64, error) {
	applied, err := shardRegistryCount(account)
	if err != nil {
		return 0, err
	}
	raw, err := shardRegistryValue(account, []byte(registryRecordedCountKey))
	if err != nil {
		return 0, err
	}
	if len(raw) == 0 && applied == 0 {
		return 0, nil
	}
	if len(raw) != 8 {
		return 0, ErrInvalidRegistryDelta
	}
	count := binary.BigEndian.Uint64(raw)
	if count < applied || count > cap {
		return 0, ErrInvalidRegistryDelta
	}
	return count, nil
}

func (s *registrySettlement) settledMember(account vmcommon.UserAccountHandler, token []byte, ordinal uint64) error {
	codec, err := newRegistrationRecords(s.registry.accounts, s.importer.args.Marshaller, s.importer.args.Hasher, s.importer.args.MaxRecordBytes)
	if err != nil {
		return err
	}
	records := &pendingFinalRecords{codec: codec}
	key, err := records.key("final", registryFinalKey(token))
	if err != nil {
		return err
	}
	encoded, err := shardRegistryValue(account, key)
	if err != nil {
		return err
	}
	return s.validateMemberRecord(records, encoded, token, ordinal)
}

func (s *registrySettlement) validateMemberRecord(records *pendingFinalRecords, encoded, token []byte, ordinal uint64) error {
	fields, err := records.codec.unframe(encoded, 5)
	if err != nil || !bytes.Equal(fields[0], registryFinalKey(token)) ||
		len(fields[1]) != 8 || binary.BigEndian.Uint64(fields[1]) != 0 ||
		len(fields[2]) != 0 || len(fields[4]) != s.importer.args.Hasher.Size() {
		return ErrInvalidRegistryDelta
	}
	n, _, _, err := s.decodeBody(fields[3])
	if err != nil || n != ordinal {
		return ErrInvalidRegistryDelta
	}
	return nil
}

func (s *registrySettlement) pendingMember(account vmcommon.UserAccountHandler, ordinal uint64) ([]byte, error) {
	token, err := shardRegistryValue(account, registryPendingOrdinalKey(ordinal))
	if err != nil {
		return nil, err
	}
	if !vmcommon.ValidateToken(token) {
		return nil, ErrInvalidRegistryDelta
	}
	// The pending index must name a real candidate from the original store.
	codec, err := newRegistrationRecords(s.registry.accounts, s.importer.args.Marshaller,
		s.importer.args.Hasher, s.importer.args.MaxRecordBytes)
	if err != nil {
		return nil, err
	}
	records := &pendingFinalRecords{codec: codec}
	key, err := records.key("pending", registryFinalKey(token))
	if err != nil {
		return nil, err
	}
	raw, err := shardRegistryValue(account, key)
	if err != nil {
		return nil, err
	}
	if err = s.validateMemberRecord(records, raw, token, ordinal); err != nil {
		return nil, err
	}
	marker, err := shardRegistryMarker(account, token)
	if err != nil || marker {
		return nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	}
	return bytes.Clone(token), nil
}

// sourceOrigin binds the native SCR's hash to its single authenticated
// miniblock and the exact metachain reference of the executing shard header.
// It establishes delivery identity only; it grants no settlement permission.
func (s *registrySettlement) sourceOrigin(input *vmcommon.ContractCallInput) (uint64, []byte, error) {
	f := s.importer
	txHash := input.CurrentTxHash
	_, raw, _, err := f.executingBlock()
	if err != nil {
		return 0, nil, err
	}
	h, err := f.reader.header(raw, s.registry.shard)
	if err != nil {
		return 0, nil, err
	}
	b, ok := h.(*block.HeaderV3)
	remaining := f.args.RecipientEvidenceBytes
	if !ok || len(txHash) != f.args.Hasher.Size() || !recipientCharge(&remaining, raw, txHash) ||
		len(b.GetMetaBlockHashes()) == 0 || len(b.GetMetaBlockHashes()) > process.MaxMetaHeadersAllowedInOneShardBlock {
		return 0, nil, ErrInvalidRegistryDelta
	}
	miniHash, _, _, count, err := f.recipientNativeMiniBlock(b, core.MetachainShardId, s.registry.shard,
		txHash, block.SmartContractResultBlock, &remaining)
	if err != nil {
		return 0, nil, err
	}
	memberRaw, err := f.recipientNativeMemberBytes(core.MetachainShardId, s.registry.shard, txHash, block.SmartContractResultBlock, remaining)
	if err != nil {
		// A pool miss is pending and a pool fault node-local, at source
		// (nativeRecipientOriginal.go); only a refusal is the delta's.
		return 0, nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	}
	if !recipientCharge(&remaining, memberRaw) {
		return 0, nil, ErrInvalidRegistryDelta
	}
	scr := &smartContractResult.SmartContractResult{}
	if err = f.args.Marshaller.Unmarshal(scr, memberRaw); err != nil {
		return 0, nil, err
	}
	function, arguments, parseErr := parsers.NewCallArgsParser().ParseData(string(scr.Data))
	if scr.CallType != vmData.AsynchronousCall || scr.Value == nil || scr.Value.Sign() != 0 || input.GasProvided > scr.GasLimit ||
		!bytes.Equal(scr.SndAddr, input.CallerAddr) || !bytes.Equal(scr.RcvAddr, input.RecipientAddr) ||
		parseErr != nil || function != RegistryDeltaFunctionName || len(arguments) != 6 {
		return 0, nil, ErrInvalidRegistryDelta
	}
	for i, expected := range input.Arguments {
		if !bytes.Equal(arguments[i], expected) {
			return 0, nil, ErrInvalidRegistryDelta
		}
	}
	chain, err := f.recipientMetaChain(b.GetMetaBlockHashes(), &remaining)
	if err != nil {
		return 0, nil, err
	}
	var origin *finalityHeader
	for i, link := range chain {
		meta, err := f.reader.header(link.raw, core.MetachainShardId)
		if err != nil {
			return 0, nil, err
		}
		if _, err = f.reader.proof(link.proof, meta, link.hash); err != nil {
			return 0, nil, err
		}
		if i > 0 {
			if err = f.args.Validator.IsHeaderConstructionValid(chain[i-1].header, meta); err != nil {
				return 0, nil, err
			}
		}
		for _, result := range meta.(*block.MetaBlockV3).ExecutionResults {
			if result == nil {
				return 0, nil, ErrInvalidRegistryDelta
			}
			for _, mb := range result.MiniBlockHeaders {
				if !bytes.Equal(mb.Hash, miniHash) {
					continue
				}
				if origin != nil || mb.SenderShardID != core.MetachainShardId ||
					mb.ReceiverShardID != s.registry.shard || mb.Type != block.SmartContractResultBlock || mb.TxCount != count {
					return 0, nil, ErrInvalidRegistryDelta
				}
				origin = link
			}
		}
	}
	if origin == nil {
		return 0, nil, ErrInvalidRegistryDelta
	}
	return origin.header.GetNonce(), bytes.Clone(origin.hash), nil
}

func (s *registrySettlement) decodeBody(body []byte) (uint64, uint64, []byte, error) {
	hashBytes := s.importer.args.Hasher.Size()
	if len(body) != 16+2*hashBytes {
		return 0, 0, nil, ErrInvalidRegistryDelta
	}
	ordinal, nonce := binary.BigEndian.Uint64(body), binary.BigEndian.Uint64(body[8:])
	if ordinal >= s.maxTokens || nonce == 0 {
		return 0, 0, nil, ErrInvalidRegistryDelta
	}
	return ordinal, nonce, body[16 : 16+hashBytes], nil
}

func (s *registrySettlement) Admit(key []byte, version uint64, predecessor, body []byte) error {
	if s.permitGas == 0 || version != 0 || len(predecessor) != 0 ||
		!bytes.Equal(key, s.permitKey) || !bytes.Equal(body, s.permitBody) {
		return ErrInvalidRegistryDelta
	}
	_, _, _, err := s.decodeBody(body)
	return err
}

func (s *registrySettlement) FinalizationGas(_, _ int) uint64 {
	// The retained RegistryDelta destination tariff funds the entire bounded
	// destination operation including its later finalization; no free retry.
	// Its updated measured amount remains a schedule qualification obligation.
	return s.permitGas
}

func (s *registrySettlement) deliver(input *vmcommon.ContractCallInput, token []byte, ordinal uint64) (*vmcommon.VMOutput, error) {
	f, r := s.importer, s.registry
	f.mut.Lock()
	defer f.mut.Unlock()
	limit := binary.BigEndian.Uint64(input.Arguments[2])
	if f.records == nil || len(f.executing) == 0 || !vmcommon.ValidateToken(token) ||
		ordinal >= s.maxTokens || limit == 0 || input.GasProvided <= limit {
		return nil, ErrInvalidRegistryDelta
	}
	if f.args.Activation != nil {
		if err := f.args.Activation(f.header.GetEpoch(), f.header.GetRound()); err != nil {
			return nil, err
		}
	}
	if err := s.requireReady(); err != nil {
		return nil, err
	}
	originNonce, originHash, err := s.sourceOrigin(input)
	if err != nil {
		return nil, vm.NewDRWAPublicError(ErrInvalidRegistryDelta.Error(), err)
	}
	// A fresh execution shard may not yet have its system account. Use the
	// original account factory without saving it; the authenticated stage
	// below creates the account and all indexes in one native journal.
	account, err := r.systemAccount()
	if err != nil {
		return nil, err
	}
	fresh := account == nil
	if fresh {
		if ordinal != 0 {
			return nil, ErrInvalidRegistryDelta
		}
		loaded, e := r.accounts.LoadAccount(bytes.Clone(core.SystemAccountAddress))
		if e != nil {
			return nil, e
		}
		var ok bool
		account, ok = loaded.(vmcommon.UserAccountHandler)
		if !ok || check.IfNil(account) {
			return nil, ErrInvalidRegistryDelta
		}
	}
	applied, err := shardRegistryCount(account)
	if err != nil {
		return nil, err
	}
	recorded, err := registryRecordedCount(account, s.maxTokens)
	if err != nil {
		return nil, err
	}
	key := registryFinalKey(token)
	marker, err := shardRegistryMarker(account, token)
	if err != nil {
		return nil, err
	}
	if ordinal < applied {
		held, err := shardRegistryValue(account, localMembershipEntryKey(ordinal))
		if err != nil {
			return nil, err
		}
		if !marker || !bytes.Equal(held, token) {
			return nil, ErrInvalidRegistryDelta
		}
		if err = s.settledMember(account, token, ordinal); err != nil {
			return nil, err
		}
		return acknowledged(input), nil
	}
	if marker || ordinal > recorded {
		return nil, ErrInvalidRegistryDelta
	}
	// A redelivery while still pending is a paid non-ACK. The original
	// candidate and origin are immutable, even under a different native delivery.
	if ordinal < recorded {
		held, err := s.pendingMember(account, ordinal)
		if err != nil || !bytes.Equal(held, token) {
			return nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
		}
		return pendingRegistryOutcome(input, limit), nil
	}
	if !fresh {
		final, _, err := f.records.final(key)
		if err != nil || len(final) != 0 {
			return nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
		}
		pendingKey, err := f.records.key("pending", key)
		if err != nil {
			return nil, err
		}
		pending, err := f.records.read(pendingKey)
		if err != nil || len(pending) != 0 {
			return nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
		}
	}
	body := binary.BigEndian.AppendUint64(nil, ordinal)
	body = binary.BigEndian.AppendUint64(body, originNonce)
	body = append(body, originHash...)
	body = append(body, input.CurrentTxHash...)
	s.permitKey, s.permitBody, s.permitGas = key, body, limit
	defer func() { s.permitKey, s.permitBody, s.permitGas = nil, nil, 0 }()
	charged := uint64(0)
	f.charge = func(gas uint64) error {
		if charged != 0 || gas != limit {
			return ErrInvalidRegistryDelta
		}
		charged = gas
		return nil
	}
	defer func() { f.charge = nil }()
	stage, err := f.records.prepareStage(pendingFinalCandidate{key: key, version: 0, body: body, origin: bytes.Clone(f.executing)})
	if err != nil {
		return nil, err
	}
	err = f.records.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		if fresh {
			if err := r.accounts.SaveAccount(account); err != nil {
				return nil, err
			}
		}
		out, err := stage()
		if err != nil {
			return nil, err
		}
		if charged != limit {
			return nil, ErrInvalidRegistryDelta
		}
		// Reload after Stage, which saves the same native account.
		u, err := r.systemAccount()
		if err != nil || u == nil {
			return nil, keepNodeLocalFault(err, ErrInvalidRegistryDelta)
		}
		if err = u.AccountDataHandler().SaveKeyValue(registryPendingOrdinalKey(ordinal), bytes.Clone(token)); err != nil {
			return nil, err
		}
		if err = u.AccountDataHandler().SaveKeyValue([]byte(registryRecordedCountKey), binary.BigEndian.AppendUint64(nil, recorded+1)); err != nil {
			return nil, err
		}
		if err = s.advanceRetentionAnchor(u, 0, token, body, f.executing); err != nil {
			return nil, err
		}
		r.mut.RLock()
		defer r.mut.RUnlock()
		if err = r.accounts.SaveAccountWithJournalEffect(u, r.local.effect(string(token))); err != nil {
			return nil, err
		}
		return out, nil
	})
	if err != nil {
		return nil, vm.NewDRWAPublicError(ErrInvalidRegistryDelta.Error(), err)
	}
	return pendingRegistryOutcome(input, limit), nil
}

func pendingRegistryOutcome(input *vmcommon.ContractCallInput, paid uint64) *vmcommon.VMOutput {
	// Native success records the staged write, but its empty return data
	// cannot satisfy ParseRegistryAcknowledgment. No ACK bit can be set.
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - paid}
}

// applyPromotion executes only inside the original finality owner's
// authenticated promotion journal. The settled ordinal advances once.
func (s *registrySettlement) applyPromotion(key, body, origin []byte) error {
	f, r := s.importer, s.registry
	if len(f.canonical) != f.args.Hasher.Size() || len(f.evidence) != f.args.Hasher.Size() ||
		!bytes.HasPrefix(key, []byte(registryFinalityClass)) || !bytes.Equal(origin, f.canonical) {
		return ErrInvalidRegistryDelta
	}
	token := key[len(registryFinalityClass):]
	ordinal, _, metaHash, err := s.decodeBody(body)
	if err != nil {
		return err
	}
	if err = s.requireReady(); err != nil {
		return err
	}
	source, err := f.fetch(r.shard, origin)
	if err != nil {
		return err
	}
	shardHeader, ok := source.header.(interface{ GetMetaBlockHashes() [][]byte })
	if !ok {
		return ErrInvalidRegistryDelta
	}
	found := false
	for _, ref := range shardHeader.GetMetaBlockHashes() {
		if bytes.Equal(ref, metaHash) {
			found = true
			break
		}
	}
	if !found {
		return ErrInvalidRegistryDelta
	}
	account, err := r.systemAccount()
	if err != nil || account == nil {
		return keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	}
	applied, err := shardRegistryCount(account)
	if err != nil || applied != ordinal {
		return keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	}
	pending, err := s.pendingMember(account, ordinal)
	if err != nil || !bytes.Equal(pending, token) {
		return keepNodeLocalFault(err, ErrInvalidRegistryDelta)
	}
	if err = account.AccountDataHandler().SaveKeyValue(registryPendingOrdinalKey(ordinal), nil); err != nil {
		return err
	}
	if err = s.advanceRetentionAnchor(account, 1, token, body, origin); err != nil {
		return err
	}
	return r.applyRegistryMember(account, token, ordinal, true)
}
