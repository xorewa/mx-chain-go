package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/multiversx/mx-chain-go/state"
)

// ErrPhaseAcknowledgement refuses the presentation of a shard's
// acknowledgement that is not the exact canonically final acknowledgement of
// a phase this node holds.
var ErrPhaseAcknowledgement = errors.New("DRWA phase acknowledgement refused")

// PhaseTransitionSource gives, from this node's own state, the one phase
// instance of a family's phase for a token. The owner of the family on the
// convergence host is its natural implementation.
type PhaseTransitionSource interface {
	phaseTransition(token []byte) (convergenceTransition, error)
}

// PhaseFinalItems reads items of the acknowledging shard as canonically
// final, each proven by its own evidence, and returns with each the hash of
// the executed shard header that holds it.
type PhaseFinalItems func(key, evidence []byte) (origin, value []byte, err error)

// PhaseAcknowledgementCheck is a family's own additional condition for
// crediting a shard: checked after the phase's acknowledgement item was read
// as canonically final in the executed header whose hash is origin, and
// before anything is credited. extra is what the presenter carried for it.
// What it returns as attachment — the further authenticated part of the
// shard's acknowledgement — becomes part of the shard's entry in the phase
// record, and so of the phase's completed commitment.
type PhaseAcknowledgementCheck interface {
	verifyPhaseAcknowledgement(token, binding []byte, shard uint32, origin []byte, items PhaseFinalItems, extra [][]byte) (attachment []byte, err error)
}

// ArgsPhaseAcknowledgements holds the native dependencies of the metachain's
// presenter of phase acknowledgements. No value has a default.
type ArgsPhaseAcknowledgements struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
	Shards      uint32
	// Host is the node's convergence host: it authenticates the phase, reads
	// the acknowledgement item as canonically final and reads further items.
	Host *ConvergenceHost
}

type phaseAcknowledgementEntry struct {
	source PhaseTransitionSource
	check  PhaseAcknowledgementCheck
}

// PhaseAcknowledgements is the one presenter of shard acknowledgements on the
// metachain, for every family: given a token, a shard and the evidence, it
// credits that shard in the phase record the node already holds, in the
// journal of the native call that carries the presentation. It neither
// creates a phase nor completes one, and neither commits nor reverts.
type PhaseAcknowledgements struct {
	args     ArgsPhaseAcknowledgements
	codec    *registrationRecords
	boundary *RollbackContainment
	phases   map[string]phaseAcknowledgementEntry
}

// NewPhaseAcknowledgements creates the presenter at node construction, over
// a store without uncommitted changes. It reads no state.
func NewPhaseAcknowledgements(args ArgsPhaseAcknowledgements) (*PhaseAcknowledgements, error) {
	if check.IfNil(args.Accounts) || args.Host == nil || args.Shards == 0 || args.Shards > maxCarrierLegs ||
		int(args.Shards) > args.RecordBytes/6 {
		return nil, ErrPhaseAcknowledgement
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, errors.Join(ErrPhaseAcknowledgement, err)
	}
	boundary, err := NewRollbackContainment(args.Accounts)
	if err != nil {
		return nil, errors.Join(ErrPhaseAcknowledgement, err)
	}
	return &PhaseAcknowledgements{args: args, codec: codec, boundary: boundary, phases: make(map[string]phaseAcknowledgementEntry)}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (a *PhaseAcknowledgements) IsInterfaceNil() bool { return a == nil }

func phaseAcknowledgementKey(family, phase string) string { return family + "\x00" + phase }

// SetPhase installs, once, the source of one family's phase and its
// additional check (nil when the family has none). Only a phase the family
// table defines can be installed.
func (a *PhaseAcknowledgements) SetPhase(family, phase string, source PhaseTransitionSource, verify PhaseAcknowledgementCheck) error {
	defined, known := convergenceFamilies[family]
	if !known || source == nil {
		return ErrPhaseAcknowledgement
	}
	if _, admitted := defined.phases[phase]; !admitted {
		return ErrPhaseAcknowledgement
	}
	key := phaseAcknowledgementKey(family, phase)
	if _, installed := a.phases[key]; installed {
		return ErrPhaseAcknowledgement
	}
	a.phases[key] = phaseAcknowledgementEntry{source: source, check: verify}
	return nil
}

// phaseAcknowledgementHost is the convergence host of one presentation: the
// node's host, with the family's additional check bound into VerifyAck so
// that nothing is credited before it passed.
type phaseAcknowledgementHost struct {
	*ConvergenceHost
	check PhaseAcknowledgementCheck
	token []byte
	extra [][]byte
	// attachment is what the family's check returned in VerifyAck.
	attachment []byte
}

// ackAttachment is convergenceAckAttachment.
func (h *phaseAcknowledgementHost) ackAttachment() []byte { return h.attachment }

func (h *phaseAcknowledgementHost) IsInterfaceNil() bool { return h == nil }

func (h *phaseAcknowledgementHost) VerifyAck(binding, ack, evidence []byte) (uint32, error) {
	h.attachment = nil
	shard, err := h.ConvergenceHost.VerifyAck(binding, ack, evidence)
	if err != nil || h.check == nil {
		return shard, err
	}
	// The acknowledgement names the executed header's hash as its third field
	// and the host has just required the evidence's executed header to hash
	// to it.
	fields, err := h.args.Records.unframe(ack, 3)
	if err != nil {
		return 0, ErrPhaseAcknowledgement
	}
	items := func(key, proof []byte) ([]byte, []byte, error) {
		return h.ConvergenceHost.ReadFinalItem(shard, key, proof)
	}
	attachment, err := h.check.verifyPhaseAcknowledgement(bytes.Clone(h.token), bytes.Clone(binding), shard, bytes.Clone(fields[2]), items, h.extra)
	if err != nil {
		return 0, errors.Join(ErrPhaseAcknowledgement, err)
	}
	h.attachment = bytes.Clone(attachment)
	return shard, nil
}

// Acknowledge credits shard in the phase of token. localExecution is the hash
// of the executed shard header in which the shard's acknowledgement item is
// final, and evidence proves that item. extra is carried to the family's
// additional check. A shard already credited with the same acknowledgement
// changes nothing; anything else that is not exact is refused.
func (a *PhaseAcknowledgements) Acknowledge(family, phase string, token []byte, shard uint32, localExecution, evidence []byte, extra [][]byte) error {
	entry, installed := a.phases[phaseAcknowledgementKey(family, phase)]
	if !installed {
		return ErrPhaseAcknowledgement
	}
	t, err := entry.source.phaseTransition(bytes.Clone(token))
	if err != nil {
		return errors.Join(ErrPhaseAcknowledgement, err)
	}
	if t.context == nil || string(t.context.family) != family || string(t.context.phase) != phase || !bytes.Equal(t.token, token) {
		return ErrPhaseAcknowledgement
	}
	records := &convergenceRecords{codec: a.codec, boundary: a.boundary, maxShards: int(a.args.Shards),
		host: &phaseAcknowledgementHost{ConvergenceHost: a.args.Host, check: entry.check, token: bytes.Clone(token), extra: extra}}
	credit, err := records.prepareAcknowledgement(t, shard, localExecution, evidence)
	if err != nil {
		return errors.Join(ErrPhaseAcknowledgement, err)
	}
	if _, err = credit(); err != nil {
		return errors.Join(ErrPhaseAcknowledgement, err)
	}
	return nil
}
