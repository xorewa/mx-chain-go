package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/vm"
)

const sourceReceiptPrefix = core.ProtectedKeyPrefix + "DRWA@sourceReceipt@"
const sourceReceiptTag = "DRWA/SOURCE_RECEIPT/candidate1"

var (
	ErrSourceReceiptInvalid = errors.New("invalid DRWA source receipt")
	// ErrSourceReceiptNotFound denotes an absent record, not non-execution.
	// In canonical reads it requires a verified native absence witness.
	ErrSourceReceiptNotFound = errors.New("DRWA source receipt not found")
)

type SourceReceiptOutcome uint8

const (
	SourceReceiptPending SourceReceiptOutcome = iota
	SourceReceiptSettled
	SourceReceiptReturned
	SourceReceiptRefused
)

// SourceReceiptCoordinates are coordinates of an executed source-shard
// block. A block hash cannot be inferred from them or from pre-commit state.
type SourceReceiptCoordinates struct {
	Shard, Epoch uint32
	Nonce, Round uint64
}

// SourceReceipt is retained under the original transaction hash. Gas values
// are actual gas units, never reserved carrier prices or inferred fee values.
// Presence is explicit: unknown is not zero final gas or zero refund.
type SourceReceipt struct {
	OriginalHash, Payer, RefundBeneficiary, TerminalHash, EnvelopeHash []byte
	ChargedGas, RefundedGas                                            uint64
	GasFinal, RefundKnown, Completed, TerminalSlotReserved             bool
	// SourceFeeKnown is set only by the native original fee owner after it
	// has withheld the protected continuation leg from both fee and refund.
	// EnvelopeHash occupies its own pre-debit reserved slot and remains bound
	// when the terminal identity later fills the other reserved slot.
	SourceFeeKnown          bool
	Outcome                 SourceReceiptOutcome
	Source, Updated, Target SourceReceiptCoordinates
}

type sourceReceiptRecords struct {
	codec    *registrationRecords
	budget   *scopedAdmissionRecords
	boundary *RollbackContainment
}

// newSourceReceiptRecords is private to the native DRWA execution owner. It
// neither classifies transactions nor creates another journal. Callers must
// authenticate the original hash, payer, each native accounting result and
// its actual execution coordinates before recording it.
func newSourceReceiptRecords(codec *registrationRecords, limits RegistrationResourceLimits, boundary *RollbackContainment) (*sourceReceiptRecords, error) {
	if codec == nil || boundary == nil || limits.Records == 0 ||
		limits.RetainedBytes == 0 || limits.NewRecordsPerEpoch == 0 {
		return nil, ErrSourceReceiptInvalid
	}
	return &sourceReceiptRecords{codec: codec, boundary: boundary, budget: &scopedAdmissionRecords{codec: codec,
		limits: scopedAdmissionLimits{recordBytes: codec.maxBytes, records: limits.Records,
			retainedBytes: limits.RetainedBytes, newRecordsPerEpoch: limits.NewRecordsPerEpoch}}}, nil
}

func sourceReceiptKey(codec *registrationRecords, original []byte) ([]byte, error) {
	if codec == nil || check.IfNil(codec.hasher) || len(original) != codec.hasher.Size() {
		return nil, ErrSourceReceiptInvalid
	}
	return append([]byte(sourceReceiptPrefix), original...), nil
}

func (c SourceReceiptCoordinates) appendTo(raw []byte) []byte {
	raw = binary.BigEndian.AppendUint32(raw, c.Shard)
	raw = binary.BigEndian.AppendUint32(raw, c.Epoch)
	raw = binary.BigEndian.AppendUint64(raw, c.Nonce)
	return binary.BigEndian.AppendUint64(raw, c.Round)
}

func sourceReceiptCoordinates(raw []byte) SourceReceiptCoordinates {
	return SourceReceiptCoordinates{binary.BigEndian.Uint32(raw), binary.BigEndian.Uint32(raw[4:]),
		binary.BigEndian.Uint64(raw[8:]), binary.BigEndian.Uint64(raw[16:])}
}

func (c SourceReceiptCoordinates) atOrAfter(previous SourceReceiptCoordinates) bool {
	return c.Shard == previous.Shard && c.Epoch >= previous.Epoch && c.Nonce >= previous.Nonce && c.Round >= previous.Round &&
		(c.Nonce != previous.Nonce || c == previous)
}

func sourceReceiptValid(codec *registrationRecords, r SourceReceipt) bool {
	hasTerminal := len(r.TerminalHash) != 0
	return len(r.OriginalHash) == codec.hasher.Size() && len(r.Payer) == len(core.SystemAccountAddress) &&
		(!r.SourceFeeKnown && len(r.EnvelopeHash) == 0 ||
			r.SourceFeeKnown && r.TerminalSlotReserved && len(r.EnvelopeHash) == codec.hasher.Size()) &&
		len(r.RefundBeneficiary) == len(core.SystemAccountAddress) &&
		(!hasTerminal && r.Target == (SourceReceiptCoordinates{}) ||
			hasTerminal && len(r.TerminalHash) == codec.hasher.Size() && r.Completed &&
				(r.Outcome == SourceReceiptSettled || r.Outcome == SourceReceiptReturned) &&
				r.Target.Shard != r.Source.Shard) &&
		r.Outcome <= SourceReceiptRefused && r.Updated.atOrAfter(r.Source) &&
		(r.GasFinal || r.ChargedGas == 0) && (r.RefundKnown || r.RefundedGas == 0) &&
		(!r.Completed || r.Outcome != SourceReceiptPending) &&
		(r.RefundedGas != 0 || bytes.Equal(r.RefundBeneficiary, make([]byte, len(core.SystemAccountAddress)))) &&
		(r.RefundedGas == 0 || !bytes.Equal(r.RefundBeneficiary, make([]byte, len(core.SystemAccountAddress))))
}

func encodeSourceReceipt(codec *registrationRecords, r SourceReceipt) ([]byte, error) {
	if !sourceReceiptValid(codec, r) {
		return nil, ErrSourceReceiptInvalid
	}
	flags := byte(0)
	if r.GasFinal {
		flags |= 1
	}
	if r.RefundKnown {
		flags |= 2
	}
	if r.Completed {
		flags |= 4
	}
	if r.SourceFeeKnown {
		flags |= 8
	}
	if len(r.TerminalHash) != 0 {
		flags |= 16
	}
	if r.TerminalSlotReserved {
		flags |= 32
	}
	number := binary.BigEndian.AppendUint64(nil, r.ChargedGas)
	number = binary.BigEndian.AppendUint64(number, r.RefundedGas)
	coordinates := r.Source.appendTo(nil)
	coordinates = r.Updated.appendTo(coordinates)
	if flags&16 != 0 {
		coordinates = r.Target.appendTo(coordinates)
		coordinates = append(coordinates, r.TerminalHash...)
	} else if r.TerminalSlotReserved {
		// The direct-FT original pays for its future terminal identity now.
		// The pending receipt and terminal receipt have identical byte length.
		coordinates = append(coordinates, make([]byte, 24+codec.hasher.Size())...)
	}
	if r.TerminalSlotReserved {
		if len(r.EnvelopeHash) == 0 {
			coordinates = append(coordinates, make([]byte, codec.hasher.Size())...)
		} else {
			coordinates = append(coordinates, r.EnvelopeHash...)
		}
	}
	return codec.frameBatch(true, []byte(sourceReceiptTag), r.OriginalHash, r.Payer, r.RefundBeneficiary,
		number, []byte{byte(r.Outcome), flags}, coordinates)
}

func decodeSourceReceipt(codec *registrationRecords, original, raw []byte) (*SourceReceipt, error) {
	fields, err := codec.unframeBatch(true, raw, 7)
	if err != nil {
		return nil, vm.DRWAKeepClass(err, errors.Join(ErrSourceReceiptInvalid, err))
	}
	if len(fields[4]) != 16 || len(fields[5]) != 2 ||
		!bytes.Equal(fields[0], []byte(sourceReceiptTag)) || !bytes.Equal(fields[1], original) || fields[5][1]&^63 != 0 {
		return nil, ErrSourceReceiptInvalid
	}
	flags := fields[5][1]
	if flags&16 == 0 && flags&32 == 0 && len(fields[6]) != 48 ||
		flags&32 != 0 && len(fields[6]) != 48+24+2*codec.hasher.Size() ||
		flags&32 == 0 && flags&16 != 0 && len(fields[6]) != 48+24+codec.hasher.Size() ||
		flags&16 == 0 && flags&32 != 0 && !bytes.Equal(fields[6][48:48+24+codec.hasher.Size()], make([]byte, 24+codec.hasher.Size())) {
		return nil, ErrSourceReceiptInvalid
	}
	r := SourceReceipt{OriginalHash: bytes.Clone(fields[1]), Payer: bytes.Clone(fields[2]), RefundBeneficiary: bytes.Clone(fields[3]),
		ChargedGas: binary.BigEndian.Uint64(fields[4]), RefundedGas: binary.BigEndian.Uint64(fields[4][8:]),
		Outcome: SourceReceiptOutcome(fields[5][0]), GasFinal: flags&1 != 0, RefundKnown: flags&2 != 0, Completed: flags&4 != 0,
		SourceFeeKnown: flags&8 != 0, TerminalSlotReserved: flags&32 != 0,
		Source: sourceReceiptCoordinates(fields[6]), Updated: sourceReceiptCoordinates(fields[6][24:])}
	if flags&16 != 0 {
		r.Target = sourceReceiptCoordinates(fields[6][48:])
		r.TerminalHash = bytes.Clone(fields[6][72 : 72+codec.hasher.Size()])
	}
	if flags&32 != 0 {
		envelope := fields[6][len(fields[6])-codec.hasher.Size():]
		if flags&8 != 0 {
			r.EnvelopeHash = bytes.Clone(envelope)
		} else if !bytes.Equal(envelope, make([]byte, len(envelope))) {
			return nil, ErrSourceReceiptInvalid
		}
	}
	if !sourceReceiptValid(codec, r) {
		return nil, ErrSourceReceiptInvalid
	}
	return &r, nil
}

// sourceReceiptNext refuses regression or conflicting definitive observations.
// A duplicate is a no-op. Outcome, gas, refund and completion are independent
// facts; observing one does not manufacture the others.
func sourceReceiptNext(previous, next SourceReceipt) bool {
	return bytes.Equal(previous.Payer, next.Payer) && previous.Source == next.Source &&
		previous.TerminalSlotReserved == next.TerminalSlotReserved &&
		next.Updated.atOrAfter(previous.Updated) &&
		(previous.Outcome == SourceReceiptPending || next.Outcome == previous.Outcome) &&
		(!previous.GasFinal || next.GasFinal && next.ChargedGas == previous.ChargedGas) &&
		(!previous.RefundKnown || next.RefundKnown && next.RefundedGas == previous.RefundedGas &&
			bytes.Equal(next.RefundBeneficiary, previous.RefundBeneficiary)) &&
		(!previous.Completed || next.Completed) && (!previous.SourceFeeKnown || next.SourceFeeKnown) &&
		(len(previous.EnvelopeHash) == 0 || bytes.Equal(previous.EnvelopeHash, next.EnvelopeHash)) &&
		(len(previous.TerminalHash) == 0 ||
			bytes.Equal(previous.TerminalHash, next.TerminalHash) && previous.Target == next.Target)
}

// write joins the exact supplied accounting snapshot to the original native
// journal. A failed save or rejected transition fails the owning operation.
// There is no public raw-key writer or ordinary-flow hook.
func (s *sourceReceiptRecords) write(operation *rollbackOperation, next SourceReceipt) error {
	return operation.withWrite(s.boundary, s.codec.state.accounts, func() error {
		key, err := sourceReceiptKey(s.codec, next.OriginalHash)
		if err != nil {
			return err
		}
		encoded, err := encodeSourceReceipt(s.codec, next)
		if err != nil {
			return err
		}
		account, err := s.codec.state.systemAccount()
		if err != nil {
			return err
		}
		previous, _, err := account.RetrieveValue(key)
		if err != nil {
			return err
		}
		if len(previous) == 0 {
			if next.Source != next.Updated || (next.Outcome != SourceReceiptPending && next.Outcome != SourceReceiptRefused) {
				return ErrSourceReceiptInvalid
			}
		} else {
			old, err := decodeSourceReceipt(s.codec, next.OriginalHash, previous)
			if err != nil || !sourceReceiptNext(*old, next) {
				return ErrSourceReceiptInvalid
			}
			if bytes.Equal(previous, encoded) {
				return nil
			}
			if old.Outcome == next.Outcome && old.GasFinal == next.GasFinal && old.RefundKnown == next.RefundKnown &&
				old.Completed == next.Completed && old.SourceFeeKnown == next.SourceFeeKnown && bytes.Equal(old.EnvelopeHash, next.EnvelopeHash) {
				return ErrSourceReceiptInvalid
			}
		}
		return s.budget.retain(account, next.Updated.Epoch, scopedAdmissionWrite{key, encoded})
	})
}

// readLocal is only a diagnostic/journal read, never canonical evidence.
func (s *sourceReceiptRecords) readLocal(original []byte) (*SourceReceipt, error) {
	key, err := sourceReceiptKey(s.codec, original)
	if err != nil {
		return nil, err
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, ErrSourceReceiptNotFound
	}
	return decodeSourceReceipt(s.codec, original, raw)
}

func receiptCoordinatesOf(header data.HeaderHandler) SourceReceiptCoordinates {
	return SourceReceiptCoordinates{Shard: header.GetShardID(), Epoch: header.GetEpoch(), Nonce: header.GetNonce(), Round: header.GetRound()}
}

// CanonicalSourceReceipt has no accepting constructor. It binds the retained
// source record to a verified canonical item proof; it does not imply all its
// facts are present or permit a retry.
type CanonicalSourceReceipt struct {
	record *SourceReceipt
	origin []byte
	asOf   SourceReceiptCoordinates
}

// Snapshot returns detached state, the authenticated executed-header hash
// containing it, and that header's exact coordinates.
func (r *CanonicalSourceReceipt) Snapshot() (SourceReceipt, []byte, SourceReceiptCoordinates) {
	if r == nil || r.record == nil {
		return SourceReceipt{}, nil, SourceReceiptCoordinates{}
	}
	copy := *r.record
	copy.OriginalHash, copy.Payer, copy.RefundBeneficiary, copy.TerminalHash =
		bytes.Clone(copy.OriginalHash), bytes.Clone(copy.Payer), bytes.Clone(copy.RefundBeneficiary), bytes.Clone(copy.TerminalHash)
	copy.EnvelopeHash = bytes.Clone(copy.EnvelopeHash)
	return copy, bytes.Clone(r.origin), r.asOf
}

// ReadCanonicalSourceReceipt reads a source-shard item against the same native
// S/H/M/B proof boundary used by convergence. Absence must be authenticated;
// missing storage, unavailable proofs or corruption cannot stand for absence.
// The convergence host's actual context/profile and paid-history admission
// remain prerequisites. No ordinary transaction API or fee handler is changed.
func (h *ConvergenceHost) ReadCanonicalSourceReceipt(shard uint32, original, evidence []byte) (*CanonicalSourceReceipt, error) {
	if h == nil || shard == core.MetachainShardId {
		return nil, ErrSourceReceiptInvalid
	}
	codec := h.args.Records
	key, err := sourceReceiptKey(codec, original)
	if err != nil {
		return nil, err
	}
	w, err := h.witness(evidence)
	if err != nil {
		return nil, err
	}
	committed, consumer, _, err := h.args.Block.ExecutingBlock()
	if err != nil {
		return nil, err
	}
	w.Consumer = consumer
	origin := codec.hasher.Compute(string(w.Account.ExecutedHeader))
	if h.cache != nil {
		h.cache.nodes = make(map[string][]byte)
	}
	projection, err := h.args.Reader.readContext(committed, core.MetachainShardId, shard, origin, w, h.args.EvidenceBytes)
	if err != nil {
		return nil, err
	}
	reader := h.args.Reader.accounts
	source := reader.fromAuthenticated(shard, projection.carryingHeader, projection.executedHeader, origin)
	raw, err := reader.readFrom(source, core.SystemAccountAddress, key, w.Account, h.args.EvidenceBytes)
	if err != nil {
		if reader.readAbsentFrom(source, core.SystemAccountAddress, key, w.Account, h.args.EvidenceBytes) == nil {
			return nil, keepNodeLocalFault(err, ErrSourceReceiptNotFound)
		}
		return nil, err
	}
	record, err := decodeSourceReceipt(codec, original, raw)
	if err != nil {
		return nil, err
	}
	asOf := receiptCoordinatesOf(projection.executedHeader)
	if !asOf.atOrAfter(record.Updated) {
		return nil, ErrSourceReceiptInvalid
	}
	return &CanonicalSourceReceipt{record: record, origin: bytes.Clone(origin), asOf: asOf}, nil
}
