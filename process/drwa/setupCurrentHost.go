package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// setupCurrentHost is the currentLifecycleHost of a node (SP2-38): the one CEB
// decoder for the body, its dependencies and the lifecycle fields, and this
// node's own check of the activation and lifecycle bytes a reader hands it.
//
// VerifyLifecycle accepts the bytes only as the exact records this node's own
// account store holds under the protected keys, in the block in execution on
// this node:
//   - the context is the evaluated header of this node's own shard, the one
//     the node's time source holds now;
//   - the activation record under the token's key is exactly these bytes, of
//     this token, Active or WindDownDeny in the stored form;
//   - the lifecycle record under the token's key is exactly these bytes, of
//     this token and this CEB epoch;
//   - the token's current CEB pointer names this epoch and this hash, and the
//     body stored for that epoch hashes to it;
//   - on the metachain, the activation record names the intent the token's
//     association names, and that intent is CONSUMED for this token.
//
// It reads; it writes nothing and admits no operation. What it does not
// establish is recorded in the notes of the row: that the metachain's Active
// record commits the completed bootstrap readiness phase's durable parent,
// and, on a shard, that the records were applied by the activation
// replication (which leaves no item of its own yet).
type setupCurrentHost struct {
	*cebDecoder
	source      HeaderTimeSource
	coordinator vmcommon.Coordinator
}

func newSetupCurrentHost(codec *registrationRecords, source HeaderTimeSource, coordinator vmcommon.Coordinator) (*setupCurrentHost, error) {
	decoder, err := newCEBDecoder(codec)
	if err != nil {
		return nil, err
	}
	if codec.state == nil || check.IfNil(source) || check.IfNil(coordinator) || coordinator.NumberOfShards() == 0 ||
		source.GetAccountsAdapter() != codec.state.accounts {
		return nil, errCurrentLifecycle
	}
	return &setupCurrentHost{cebDecoder: decoder, source: source, coordinator: coordinator}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (h *setupCurrentHost) IsInterfaceNil() bool { return h == nil }

// Dependencies is currentLocalHost's: the decoder's complete reference list.
func (h *setupCurrentHost) Dependencies(body []byte) ([]currentLocalReference, error) {
	references, err := h.cebDecoder.Dependencies(body)
	if err != nil {
		return nil, err
	}
	out := make([]currentLocalReference, len(references))
	for i, r := range references {
		out[i] = currentLocalReference{r.Kind, r.ID, r.Version, r.Hash}
	}
	return out, nil
}

// VerifyDependency is currentLocalHost's.
func (h *setupCurrentHost) VerifyDependency(r currentLocalReference, material []byte) error {
	return h.cebDecoder.VerifyDependency(LocalDependencyReference{r.kind, r.id, r.version, r.hash}, material)
}

// DependencyCommitment is the one definition (SP2-26), whatever the body.
func (h *setupCurrentHost) DependencyCommitment(_ []byte, references []currentLocalReference) ([]byte, error) {
	out := make([]LocalDependencyReference, len(references))
	for i, r := range references {
		out[i] = LocalDependencyReference{r.kind, r.id, r.version, r.hash}
	}
	return LocalDependencyCommitment(h.codec.hasher, out)
}

// VerifyLifecycle is currentLifecycleHost's.
func (h *setupCurrentHost) VerifyLifecycle(token []byte, epoch uint64, hash, activation, lifecycle []byte, context *HeaderTimeContext) error {
	c := h.codec
	if context == nil || epoch == 0 || !vmcommon.ValidateToken(token) || len(token) > c.maxBytes || len(hash) != c.hasher.Size() {
		return errCurrentLifecycle
	}
	current, err := h.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	if _, shard := context.HeaderIdentity(); current != context || shard != h.coordinator.SelfId() {
		return errCurrentLifecycle
	}
	account, err := c.state.systemAccount()
	if err != nil {
		return err
	}
	held := func(key []byte) ([]byte, error) {
		value, _, e := account.RetrieveValue(key)
		if e != nil {
			return nil, e
		}
		if len(value) == 0 || len(value) > c.maxBytes {
			return nil, errCurrentLifecycle
		}
		return value, nil
	}
	tokenKey, err := c.frame(token)
	if err != nil {
		return err
	}
	epochBytes := binary.BigEndian.AppendUint64(nil, epoch)

	stored, err := held(append([]byte(registrationActivationPrefix), token...))
	if err != nil {
		return err
	}
	parent, err := c.decodeActivationParent(stored, token)
	if err != nil || !bytes.Equal(stored, activation) || len(parent) != 4 {
		return keepNodeLocalFault(err, errCurrentLifecycle)
	}
	state := string(parent[2])
	if state != "Active" && state != "WindDownDeny" {
		return errCurrentLifecycle
	}

	stored, err = held(append([]byte(lifecycleRecordPrefix), tokenKey...))
	if err != nil {
		return err
	}
	phase, err := c.unframe(stored, 3)
	if err != nil || !bytes.Equal(stored, lifecycle) || !bytes.Equal(phase[0], token) || !bytes.Equal(phase[1], epochBytes) ||
		!validCurrentLifecyclePair(state, string(phase[2])) {
		return keepNodeLocalFault(err, errCurrentLifecycle)
	}

	pointer, err := held(append([]byte(currentLocalPointerPrefix), tokenKey...))
	if err != nil {
		return err
	}
	named, err := c.unframe(pointer, 2)
	if err != nil || !bytes.Equal(named[0], epochBytes) || !bytes.Equal(named[1], hash) {
		return keepNodeLocalFault(err, errCurrentLifecycle)
	}
	identity, err := c.frame(token, epochBytes)
	if err != nil {
		return err
	}
	body, err := held(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return err
	}
	if !bytes.Equal(c.hasher.Compute(string(body)), hash) {
		return errCurrentLifecycle
	}

	if h.coordinator.SelfId() != core.MetachainShardId {
		return nil
	}
	// The metachain holds the registration lineage itself.
	intent, _, err := c.registeredToken(token)
	if err != nil {
		return err
	}
	_, _, intentID, err := c.identity(intent.body)
	if err != nil {
		return err
	}
	if !bytes.Equal(parent[1], intentID) || intent.status != "CONSUMED" || !bytes.Equal(intent.tokenID, token) {
		return errCurrentLifecycle
	}
	return nil
}
