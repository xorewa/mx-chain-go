package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Experimental driver names. The route stays absent until an exact selected
// source, complete quote and replica/ACK carrier producer are installed.
const (
	RootGasStartFunctionName   = "DRWAStartGasFundedRoot"
	RootGasAdvanceFunctionName = "DRWAAdvanceGasFundedRoot"
	RootGasRetryFunctionName   = "DRWARetryGasFundedRoot"
	rootGasPhaseTag            = "DRWA/ROOT_GAS_PHASE/candidate1"
	rootGasPhasePrefix         = core.ProtectedKeyPrefix + "DRWA@rootGasPhase@"
	rootGasPhaseTotalKey       = core.ProtectedKeyPrefix + "DRWA@rootGasPhaseTotal"
)

// RootGasPhaseQuote pins the source, destination, mutually exclusive outcome
// and completion partitions of one paying original. Phase four is terminal
// source work after the fourth exact all-shard receipt.
type RootGasPhaseQuote struct {
	Source, Destination, Success, Refund, Completion uint64
}

type RootGasQuote struct {
	PriceIdentity []byte
	Phases        [5]RootGasPhaseQuote
}

type RootGasQuoteSource interface {
	RootGasQuote(RootSelectedRecord) (RootGasQuote, error)
	// Verify the exact paying original under the retained price identity.
	// A quote alone neither authorizes its trigger nor selects a payer.
	VerifyPayingRootOriginal(selected RootSelectedRecord, function string, phase RootFencePhase,
		priceIdentity, originalHash, payer []byte) error
	IsInterfaceNil() bool
}

// RootGasRetrySource reads the exact retained schedule identity for later
// paying originals and authenticates their canonical source result before a
// retry callback can consume its gas. There is no default implementation.
type RootGasRetryBudget struct {
	Source, AckSource uint64
}

type RootGasRetrySource interface {
	PinnedRootRetryBudget(RootSelectedRecord, []byte, RootFencePhase) (RootGasRetryBudget, error)
	VerifyPaidRootRetry(RootSelectedRecord, RootFencePhase, uint32, []byte, []byte) error
	IsInterfaceNil() bool
}

// RootPhaseGasEmitter is the separately selected native carrier producer.
// It must bind the selected transition, phase and shard routes in its bytes.
// No default producer or wire format is supplied by this owner.
type RootPhaseGasEmitter interface {
	BuildRootPhase(RootSelectedRecord, RootFencePhase, uint64) (*vmcommon.VMOutput, error)
	IsInterfaceNil() bool
}

type RootGasPhaseState struct {
	PriceIdentity []byte
	Phases        [5]RootGasPhaseQuote
	Paid          uint8
	Payers        [5][]byte
	Originals     [5][]byte
}

type RootGasPhaseOwner struct {
	writer   *RootNativeWriter
	quotes   RootGasQuoteSource
	emitter  RootPhaseGasEmitter
	retry    RootGasRetrySource
	maxBytes uint64
}

func NewRootGasPhaseOwner(writer *RootNativeWriter, quotes RootGasQuoteSource,
	emitter RootPhaseGasEmitter, maxBytes uint64) (*RootGasPhaseOwner, error) {
	if writer == nil || writer.codec == nil || writer.boundary == nil || writer.gas != nil ||
		check.IfNil(quotes) || check.IfNil(emitter) || maxBytes == 0 {
		return nil, ErrCarrierFunding
	}
	o := &RootGasPhaseOwner{writer: writer, quotes: quotes, emitter: emitter, maxBytes: maxBytes}
	writer.gas = o
	return o, nil
}

func (o *RootGasPhaseOwner) IsInterfaceNil() bool { return o == nil }

func (o *RootGasPhaseOwner) BindRetrySource(source RootGasRetrySource) error {
	if o == nil || o.retry != nil || check.IfNil(source) {
		return ErrCarrierFunding
	}
	o.retry = source
	return nil
}

func InstallRootGasPhaseOwner(classification *MetaClassification, owner *RootGasPhaseOwner) error {
	if classification == nil || owner == nil || owner.retry == nil || owner.writer == nil || owner.writer.gas != owner ||
		len(classification.stores) == 0 || classification.stores[0] != owner.writer.codec.state.accounts {
		return ErrInvalidRegistryRegistration
	}
	if classification.extensions != nil && (classification.extensions.drivers[RootGasStartFunctionName] != nil ||
		classification.extensions.drivers[RootGasAdvanceFunctionName] != nil ||
		classification.extensions.drivers[RootGasRetryFunctionName] != nil) {
		return ErrInvalidRegistryRegistration
	}
	selectedTransition := func(transition []byte) (bool, error) {
		selected, err := owner.writer.source.ReadSelectedRoot()
		return err == nil && bytes.Equal(selected.TransitionID, transition), err
	}
	if err := classification.SetSelectedTransitionDriverOperation(RootGasStartFunctionName, owner.Drive, selectedTransition); err != nil {
		return err
	}
	if err := classification.SetSelectedTransitionDriverOperation(RootGasAdvanceFunctionName, owner.Drive, selectedTransition); err != nil {
		return err
	}
	return classification.SetSelectedTransitionDriverOperation(RootGasRetryFunctionName, owner.Drive, selectedTransition)
}

func (o *RootGasPhaseOwner) key(b rootNativeBuilt) []byte {
	return append([]byte(rootGasPhasePrefix), b.selected.TransitionID...)
}

func rootGasQuoteValid(q RootGasQuote) bool {
	if len(q.PriceIdentity) != common.HashSize {
		return false
	}
	for i, phase := range q.Phases {
		if phase.Source == 0 || (i < 4 && (phase.Destination == 0 || phase.Success == 0 ||
			phase.Refund == 0 || phase.Completion == 0)) ||
			(i == 4 && (phase.Destination != 0 || phase.Success != 0 || phase.Refund != 0 || phase.Completion != 0)) {
			return false
		}
	}
	return true
}

func rootGasTotal(q RootGasPhaseQuote, shards uint32, available uint64) (leg, total uint64, err error) {
	if shards == 0 {
		if q.Source > available {
			return 0, 0, ErrCarrierUnderfunded
		}
		return 0, q.Source, nil
	}
	leg, total, _, err = carrierReserve(available, q.Source, shards, CarrierPrice{
		Destination: q.Destination, Success: q.Success, Refund: q.Refund, Completion: q.Completion})
	return leg, total, err
}

func (o *RootGasPhaseOwner) encode(b rootNativeBuilt, s RootGasPhaseState) ([]byte, error) {
	budgets := make([]byte, 0, 200)
	for _, phase := range s.Phases {
		for _, entry := range [...]uint64{phase.Source, phase.Destination, phase.Success, phase.Refund, phase.Completion} {
			budgets = binary.BigEndian.AppendUint64(budgets, entry)
		}
	}
	fields := [][]byte{[]byte(rootGasPhaseTag), b.selected.TransitionID, b.digest, s.PriceIdentity,
		budgets, {s.Paid}}
	for _, payer := range s.Payers {
		if len(payer) == 0 {
			payer = make([]byte, len(core.ESDTSCAddress))
		}
		fields = append(fields, payer)
	}
	for _, original := range s.Originals {
		if len(original) == 0 {
			original = make([]byte, common.HashSize)
		}
		fields = append(fields, original)
	}
	return o.writer.codec.frameBatch(true, fields...)
}

func (o *RootGasPhaseOwner) decode(b rootNativeBuilt, raw []byte) (RootGasPhaseState, error) {
	var s RootGasPhaseState
	fields, err := o.writer.codec.unframeBatch(true, raw, 16)
	if err != nil || !bytes.Equal(fields[0], []byte(rootGasPhaseTag)) ||
		!bytes.Equal(fields[1], b.selected.TransitionID) || !bytes.Equal(fields[2], b.digest) ||
		len(fields[3]) != common.HashSize || len(fields[4]) != 200 || len(fields[5]) != 1 ||
		fields[5][0] == 0 || fields[5][0] > 5 {
		return s, ErrCarrierFunding
	}
	s.PriceIdentity, s.Paid = bytes.Clone(fields[3]), fields[5][0]
	for i := range s.Phases {
		prices := fields[4][i*40:]
		s.Phases[i] = RootGasPhaseQuote{Source: binary.BigEndian.Uint64(prices),
			Destination: binary.BigEndian.Uint64(prices[8:]), Success: binary.BigEndian.Uint64(prices[16:]),
			Refund: binary.BigEndian.Uint64(prices[24:]), Completion: binary.BigEndian.Uint64(prices[32:])}
		if len(fields[6+i]) != len(core.ESDTSCAddress) || len(fields[11+i]) != common.HashSize {
			return RootGasPhaseState{}, ErrCarrierFunding
		}
		if i < int(s.Paid) {
			s.Payers[i], s.Originals[i] = bytes.Clone(fields[6+i]), bytes.Clone(fields[11+i])
		} else if !bytes.Equal(fields[6+i], make([]byte, len(core.ESDTSCAddress))) ||
			!bytes.Equal(fields[11+i], make([]byte, common.HashSize)) {
			return RootGasPhaseState{}, ErrCarrierFunding
		}
	}
	if !rootGasQuoteValid(RootGasQuote{PriceIdentity: s.PriceIdentity, Phases: s.Phases}) {
		return RootGasPhaseState{}, ErrCarrierFunding
	}
	canonical, err := o.encode(b, s)
	if err != nil || !bytes.Equal(canonical, raw) {
		return RootGasPhaseState{}, ErrCarrierFunding
	}
	return s, nil
}

type rootGasLedger struct {
	count uint32
	bytes uint64
}

func (o *RootGasPhaseOwner) encodeLedger(l rootGasLedger) ([]byte, error) {
	return o.writer.codec.frameBatch(true, []byte(rootGasPhaseTag),
		binary.BigEndian.AppendUint32(nil, l.count), binary.BigEndian.AppendUint64(nil, l.bytes))
}

func (o *RootGasPhaseOwner) readLedger(account state.UserAccountHandler) (rootGasLedger, []byte, error) {
	var empty rootGasLedger
	raw, _, err := account.RetrieveValue([]byte(rootGasPhaseTotalKey))
	if err != nil {
		return empty, nil, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	if len(raw) == 0 {
		return empty, nil, nil
	}
	fields, err := o.writer.codec.unframeBatch(true, raw, 3)
	if err != nil || !bytes.Equal(fields[0], []byte(rootGasPhaseTag)) || len(fields[1]) != 4 || len(fields[2]) != 8 {
		return empty, nil, ErrCarrierFunding
	}
	l := rootGasLedger{count: binary.BigEndian.Uint32(fields[1]), bytes: binary.BigEndian.Uint64(fields[2])}
	if l.count == 0 || l.bytes < uint64(len(raw)) || l.bytes > o.maxBytes {
		return empty, nil, ErrCarrierFunding
	}
	canonical, err := o.encodeLedger(l)
	if err != nil || !bytes.Equal(canonical, raw) {
		return empty, nil, ErrCarrierFunding
	}
	return l, raw, nil
}

// Read uses the retained exact quote. A successor active schedule cannot
// reprice or make an already accepted phase unavailable after restart.
func (o *RootGasPhaseOwner) Read(selected RootSelectedRecord) (RootGasPhaseState, error) {
	var empty RootGasPhaseState
	if o == nil || o.writer == nil || o.writer.gas != o {
		return empty, ErrCarrierFunding
	}
	b, err := o.writer.selected()
	if err != nil || !reflect.DeepEqual(rootSelectedCopy(selected), b.selected) {
		return empty, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	account, err := o.writer.account()
	if err != nil {
		return empty, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	raw, _, err := account.RetrieveValue(o.key(b))
	if err != nil {
		return empty, keepNodeLocalFault(err, ErrCarrierFunding)
	} else if len(raw) == 0 {
		return empty, ErrCarrierFunding
	}
	s, err := o.decode(b, raw)
	if err != nil {
		return empty, err
	}
	ledger, totalRaw, err := o.readLedger(account)
	if err != nil || ledger.count == 0 || ledger.bytes < uint64(len(raw))+uint64(len(totalRaw)) {
		return empty, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	progress, err := o.writer.ReadProgress()
	if err != nil || progress.Phase != RootFencePhase(uint8(RootFenceDisseminating)+s.Paid-1) {
		return empty, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	return s, nil
}

func (o *RootGasPhaseOwner) emit(b rootNativeBuilt, index uint8, perShard uint64) (*vmcommon.VMOutput, error) {
	if index == 4 {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	}
	phase := RootFencePhase(uint8(RootFenceDisseminating) + index)
	out, err := o.emitter.BuildRootPhase(rootSelectedCopy(b.selected), phase, perShard)
	if err != nil || out == nil || out.ReturnCode != vmcommon.Ok || out.GasRemaining != 0 ||
		len(out.OutputAccounts) != len(b.selected.Shards) || len(out.DeletedAccounts) != 0 || len(out.TouchedAccounts) != 0 ||
		len(out.Logs) != 0 || len(out.ReturnData) != 0 {
		return nil, ErrCarrierFunding
	}
	for _, shard := range b.selected.Shards {
		address := registryDeltaSystemAddress(shard)
		account := out.OutputAccounts[string(address)]
		if account == nil || !bytes.Equal(account.Address, address) || account.BalanceDelta == nil || account.GasUsed != 0 ||
			account.BalanceDelta.Sign() != 0 || len(account.OutputTransfers) != 1 ||
			len(account.StorageUpdates) != 0 || len(account.Code) != 0 {
			return nil, ErrCarrierFunding
		}
		transfer := account.OutputTransfers[0]
		if transfer.Index != shard+1 || transfer.CallType != vmData.AsynchronousCall ||
			transfer.Value == nil || transfer.Value.Sign() != 0 || transfer.GasLocked != 0 ||
			transfer.GasLimit != perShard || !bytes.Equal(transfer.SenderAddress, core.ESDTSCAddress) ||
			!bytes.Equal(transfer.Data, rootNativeReplicaData(b.selected.TransitionID, phase, shard)) ||
			!bytes.Equal(transfer.AsyncData, rootNativeReplicaAsyncData(b.selected.TransitionID, phase, shard)) {
			return nil, ErrCarrierFunding
		}
	}
	return out, nil
}

func (o *RootGasPhaseOwner) Drive(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	if o == nil || o.writer == nil || o.writer.gas != o || input == nil ||
		input.CallType != vmData.DirectCall || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) || len(input.CallerAddr) != len(core.ESDTSCAddress) ||
		len(input.CurrentTxHash) != common.HashSize || len(input.ESDTTransfers) != 0 || available > input.GasProvided ||
		len(input.RelayerAddr) != 0 || input.GasLocked != 0 || input.ReturnCallAfterError || input.AllowInitFunction ||
		(len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, input.CallerAddr)) ||
		(len(input.OriginalTxHash) != 0 && !bytes.Equal(input.OriginalTxHash, input.CurrentTxHash)) ||
		(len(input.PrevTxHash) != 0 && !bytes.Equal(input.PrevTxHash, input.CurrentTxHash)) {
		return nil, 0, ErrCarrierFunding
	}
	b, err := o.writer.selected()
	if err != nil || len(input.Arguments) == 0 || !bytes.Equal(input.Arguments[0], b.selected.TransitionID) {
		return nil, 0, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	if input.Function == RootGasStartFunctionName && len(input.Arguments) == 1 {
		q, e := o.quotes.RootGasQuote(rootSelectedCopy(b.selected))
		if e != nil || !rootGasQuoteValid(q) {
			return nil, 0, ErrCarrierFunding
		}
		if o.quotes.VerifyPayingRootOriginal(rootSelectedCopy(b.selected), input.Function,
			RootFenceDisseminating, bytes.Clone(q.PriceIdentity), bytes.Clone(input.CurrentTxHash),
			bytes.Clone(input.CallerAddr)) != nil {
			return nil, 0, ErrCarrierFunding
		}
		leg, total, e := rootGasTotal(q.Phases[0], uint32(len(b.selected.Shards)), available)
		if e != nil {
			return nil, 0, e
		}
		out, e := o.emit(b, 0, leg)
		if e != nil {
			return nil, 0, e
		}
		s := RootGasPhaseState{PriceIdentity: bytes.Clone(q.PriceIdentity), Phases: q.Phases, Paid: 1}
		s.Payers[0], s.Originals[0] = bytes.Clone(input.CallerAddr), bytes.Clone(input.CurrentTxHash)
		encoded, e := o.encode(b, s)
		if e != nil || uint64(len(encoded)) > o.maxBytes {
			return nil, 0, ErrCarrierFunding
		}
		e = o.writer.startWithFunding(b.digest, func(account state.UserAccountHandler) error {
			prior, _, readErr := account.RetrieveValue(o.key(b))
			if readErr != nil {
				return keepNodeLocalFault(readErr, ErrCarrierFunding)
			} else if len(prior) != 0 {
				return ErrCarrierFunding
			}
			ledger, oldRaw, readErr := o.readLedger(account)
			if readErr != nil || ledger.count == ^uint32(0) {
				return keepNodeLocalFault(readErr, ErrCarrierFunding)
			}
			ledger.count++
			ledger.bytes, readErr = core.SafeAddUint64(ledger.bytes, uint64(len(encoded)))
			if readErr != nil {
				return ErrCarrierFunding
			}
			if len(oldRaw) == 0 {
				preview, previewErr := o.encodeLedger(ledger)
				if previewErr != nil {
					return ErrCarrierFunding
				}
				ledger.bytes, readErr = core.SafeAddUint64(ledger.bytes, uint64(len(preview)))
				if readErr != nil {
					return ErrCarrierFunding
				}
			}
			if ledger.bytes > o.maxBytes {
				return ErrCarrierFunding
			}
			encodedLedger, encodeErr := o.encodeLedger(ledger)
			if encodeErr != nil {
				return keepNodeLocalFault(encodeErr, ErrCarrierFunding)
			}
			if len(oldRaw) > 0 && len(encodedLedger) != len(oldRaw) {
				return ErrCarrierFunding
			}
			if saveErr := account.SaveKeyValue(o.key(b), encoded); saveErr != nil {
				return keepNodeLocalFault(saveErr, ErrCarrierFunding)
			}
			if saveErr := account.SaveKeyValue([]byte(rootGasPhaseTotalKey), encodedLedger); saveErr != nil {
				return keepNodeLocalFault(saveErr, ErrCarrierFunding)
			}
			return nil
		})
		if e != nil {
			return nil, 0, errors.Join(ErrRootEffectivity, e)
		}
		return out, available - total, nil
	}
	if input.Function == RootGasRetryFunctionName {
		return o.driveRetry(input, available, b)
	}
	if input.Function != RootGasAdvanceFunctionName || len(input.Arguments) != 2 || len(input.Arguments[1]) != 1 {
		return nil, 0, ErrCarrierFunding
	}
	s, err := o.Read(b.selected)
	if err != nil || s.Paid >= 5 || input.Arguments[1][0] != byte(s.Paid-1) {
		return nil, 0, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	index := s.Paid
	phase := RootFencePhase(uint8(RootFenceDisseminating) + index)
	if index == 4 {
		phase = RootFenceTerminal
	}
	if o.quotes.VerifyPayingRootOriginal(rootSelectedCopy(b.selected), input.Function,
		phase, bytes.Clone(s.PriceIdentity), bytes.Clone(input.CurrentTxHash), bytes.Clone(input.CallerAddr)) != nil {
		return nil, 0, ErrCarrierFunding
	}
	shards := uint32(len(b.selected.Shards))
	if index == 4 {
		shards = 0
	}
	leg, total, err := rootGasTotal(s.Phases[index], shards, available)
	if err != nil {
		return nil, 0, err
	}
	out, err := o.emit(b, index, leg)
	if err != nil {
		return nil, 0, err
	}
	prior, err := o.encode(b, s)
	if err != nil {
		return nil, 0, ErrCarrierFunding
	}
	s.Paid++
	s.Payers[index], s.Originals[index] = bytes.Clone(input.CallerAddr), bytes.Clone(input.CurrentTxHash)
	next, err := o.encode(b, s)
	if err != nil || len(next) != len(prior) || uint64(len(next)) > o.maxBytes {
		return nil, 0, ErrCarrierFunding
	}
	err = o.writer.advanceWithFunding(func(account state.UserAccountHandler) error {
		current, _, readErr := account.RetrieveValue(o.key(b))
		if readErr != nil {
			return keepNodeLocalFault(readErr, ErrCarrierFunding)
		} else if !bytes.Equal(current, prior) {
			return ErrCarrierFunding
		}
		return account.SaveKeyValue(o.key(b), next)
	})
	if err != nil {
		return nil, 0, errors.Join(ErrRootEffectivity, err)
	}
	return out, available - total, nil
}

func (o *RootGasPhaseOwner) driveRetry(input *vmcommon.ContractCallInput, available uint64, b rootNativeBuilt) (*vmcommon.VMOutput, uint64, error) {
	if o.retry == nil || len(input.Arguments) != 3 || len(input.Arguments[1]) != 1 ||
		len(input.Arguments[2]) != 4 {
		return nil, 0, ErrCarrierFunding
	}
	phase := RootFencePhase(input.Arguments[1][0])
	shard := binary.BigEndian.Uint32(input.Arguments[2])
	if phase < RootFenceDisseminating || phase > RootFenceClearConvergence ||
		shard >= uint32(len(b.selected.Shards)) || b.selected.Shards[shard] != shard {
		return nil, 0, ErrCarrierFunding
	}
	s, err := o.Read(b.selected)
	if err != nil || s.Paid != uint8(phase-RootFenceDisseminating)+1 {
		return nil, 0, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	if bytes.Equal(input.CurrentTxHash, s.Originals[phase-RootFenceDisseminating]) {
		return nil, 0, ErrCarrierFunding
	}
	if o.retry.VerifyPaidRootRetry(rootSelectedCopy(b.selected), phase, shard,
		bytes.Clone(input.CurrentTxHash), bytes.Clone(input.CallerAddr)) != nil {
		return nil, 0, ErrCarrierFunding
	}
	source, ok := o.writer.source.(*RootCanonicalAckSource)
	if !ok || source.credits == nil {
		return nil, 0, ErrCarrierFunding
	}
	_, origins, _, err := source.credits.read(b, phase)
	if err != nil || len(origins[shard]) != 0 {
		return nil, 0, keepNodeLocalFault(err, ErrCarrierFunding)
	}
	budget, err := o.retry.PinnedRootRetryBudget(rootSelectedCopy(b.selected), bytes.Clone(s.PriceIdentity), phase)
	if err != nil || budget.Source == 0 || budget.AckSource == 0 {
		return nil, 0, ErrCarrierFunding
	}
	price := s.Phases[phase-RootFenceDisseminating]
	price.Source = budget.Source
	leg, total, err := rootGasTotal(price, 1, available)
	if err != nil {
		return nil, 0, err
	}
	out, err := o.emit(b, uint8(phase-RootFenceDisseminating), leg)
	if err != nil {
		return nil, 0, err
	}
	address := registryDeltaSystemAddress(shard)
	out.OutputAccounts = map[string]*vmcommon.OutputAccount{string(address): out.OutputAccounts[string(address)]}
	return out, available - total, nil
}
