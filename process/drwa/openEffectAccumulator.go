package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
)

// ErrOpenEffects refuses an operation on a token's open-effect accumulator.
var ErrOpenEffects = errors.New("invalid DRWA open-effect accumulator operation")

// EXPERIMENTAL record forms of the per-token open-effect accumulator
// (Part A L4426-4438: "Each execution shard and the metachain (for
// metachain-origin admin effects) maintains: open_effect_count,
// open_effect_root"; L3541-3542: "open_effect_count/root are derived from
// the keyed set"). The documents fix no byte form; Part B freezes one.
//
//   - accumulator: openEffectsPrefix + frame(token) ->
//     frame(openEffectsTag, token, count (8 bytes), set value (hash width));
//   - member: openEffectsMemberPrefix + H(frame(token, effect id)) ->
//     the effect's immutable identity commitment (L3532-3536);
//   - set value: the XOR, over the members, of
//     H(frame(openEffectMemberTag, token, effect id, commitment)); all zero
//     for the empty set;
//   - root: the node's empty trie root for the empty set (this row's choice:
//     the documents give the open-effect set no empty-root encoding). A
//     non-empty set HAS NO ROOT here: none is computed, returned or stored.
//
// WHAT THE ROOT IS AND IS NOT (owner decision entry 77, point 1, option D:
// "keep it and make the accumulator refuse to return a root for a non-empty
// set, the compliant root and the per-token bound of open effects recorded as
// an obligation of the first row that compares non-empty sets"). The count,
// kept with one member item per effect, is what establishes that a set is
// empty: an effect is counted when its member item is written and uncounted
// only when that exact item is removed. The set value is an XOR of member
// hashes and is NOT a collision-resistant commitment to a non-empty set: a
// party able to choose many effect identifiers can find different sets with
// the same value far below the cost of a hash collision (the
// generalized-birthday method). So the owner hands out a root only for the
// empty set: Read returns the count and no root for a non-empty set, and
// OpenEffects, the quiescence source, refuses a non-empty set. OBLIGATION of
// the first row that compares non-empty sets: a root that binds the set (a
// trie over the member records, or a hash of the sorted bounded set) and the
// per-token bound of open effects. For the same reason a non-empty set whose
// value happens to be all zero is not treated as damage: only the empty
// set's value is fixed.
const (
	openEffectsPrefix       = core.ProtectedKeyPrefix + "DRWA@openEffects@"
	openEffectsMemberPrefix = core.ProtectedKeyPrefix + "DRWA@openEffects@member@"
	openEffectsTag          = "DRWA/OPEN_EFFECTS/experimental1"
	openEffectMemberTag     = "DRWA/OPEN_EFFECT_MEMBER/experimental1"
)

// ArgsOpenEffects holds the native dependencies of one node's accumulator.
type ArgsOpenEffects struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
}

// OpenEffects is the one owner of the per-token open-effect accumulators of
// a node, metachain or execution shard (owner decision entry 69: "Assign the
// common accumulator engineering now and coordinate integration with every
// effect-owning row. No missing-record-means-zero convention."). An effect
// owner adds an effect in the journal that opens it and removes it in the
// journal that makes it terminal. A token without an accumulator on this
// node has no count: every operation on it but Initialize is refused.
//
// It writes inside the journal of the native call in execution and neither
// commits nor reverts. It authorizes nothing: whether an effect may open or
// close is its owner's decision.
type OpenEffects struct {
	codec         *registrationRecords
	preSealOrigin *SetupOrigin
	adminHistory  *AdminEffects
}

// NewOpenEffects creates the owner. It reads no state.
func NewOpenEffects(args ArgsOpenEffects) (*OpenEffects, error) {
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, errors.Join(ErrOpenEffects, err)
	}
	if codec.hasher.Size() != len(common.EmptyTrieHash) {
		return nil, ErrOpenEffects
	}
	return &OpenEffects{codec: codec}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (o *OpenEffects) IsInterfaceNil() bool { return o == nil }

type openEffectSet struct {
	count uint64
	value []byte
}

func (o *OpenEffects) key(token []byte) ([]byte, error) {
	if !vmcommon.ValidateToken(token) || len(token) > o.codec.maxBytes {
		return nil, ErrOpenEffects
	}
	identity, err := o.codec.frame(token)
	if err != nil {
		return nil, err
	}
	return append([]byte(openEffectsPrefix), identity...), nil
}

// load returns the token's accumulator; a token without one is an error.
func (o *OpenEffects) load(token []byte) (state.UserAccountHandler, []byte, *openEffectSet, error) {
	key, err := o.key(token)
	if err != nil {
		return nil, nil, nil, err
	}
	account, err := o.codec.state.systemAccount()
	if err != nil {
		return nil, nil, nil, err
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(raw) == 0 {
		return account, key, nil, ErrOpenEffects
	}
	fields, err := o.codec.unframe(raw, 4)
	if err != nil || string(fields[0]) != openEffectsTag || !bytes.Equal(fields[1], token) || len(fields[2]) != 8 ||
		len(fields[3]) != o.codec.hasher.Size() {
		return nil, nil, nil, ErrOpenEffects
	}
	set := &openEffectSet{count: binary.BigEndian.Uint64(fields[2]), value: fields[3]}
	// A damaged record is no count: the empty set has the zero value. The
	// converse is not required (see the note on the root above).
	if set.count == 0 && !bytes.Equal(set.value, make([]byte, len(set.value))) {
		return nil, nil, nil, ErrOpenEffects
	}
	return account, key, set, nil
}

func (o *OpenEffects) save(account state.UserAccountHandler, key, token []byte, set *openEffectSet) error {
	value, err := o.codec.frame([]byte(openEffectsTag), token, binary.BigEndian.AppendUint64(nil, set.count), set.value)
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(key, value); err != nil {
		return err
	}
	return o.codec.state.accounts.SaveAccount(account)
}

// member returns the key of one effect's member item and the effect's
// contribution to the set value.
func (o *OpenEffects) member(token, effectID, commitment []byte) (key, contribution []byte, err error) {
	if len(effectID) == 0 || len(effectID) > o.codec.maxBytes || len(commitment) != o.codec.hasher.Size() {
		return nil, nil, ErrOpenEffects
	}
	identity, err := o.codec.frame(token, effectID)
	if err != nil {
		return nil, nil, err
	}
	body, err := o.codec.frame([]byte(openEffectMemberTag), token, effectID, commitment)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(openEffectsMemberPrefix), o.codec.hasher.Compute(string(identity))...), o.codec.hasher.Compute(string(body)), nil
}

// Initialize creates the token's accumulator on this node with the empty
// set. A token that already has one is refused: an accumulator is never
// reset.
func (o *OpenEffects) Initialize(token []byte) error {
	account, key, _, err := o.load(token)
	if err == nil || account == nil {
		// A record exists, or it could not be read.
		if err == nil {
			err = ErrOpenEffects
		}
		return err
	}
	if err = o.save(account, key, token, &openEffectSet{value: make([]byte, o.codec.hasher.Size())}); err != nil {
		return err
	}
	if o.adminHistory != nil {
		return o.adminHistory.initializeHistory(token)
	}
	return nil
}

// Add records one open effect of the token whose origin is this node, in the
// journal that opens the effect. Refused: no accumulator of the token on this
// node; an effect identifier already in the set (L3541: "Duplicate effect_id
// denies"); and a token whose lifecycle record on this node is SETUP_SEALED,
// the setup fence behind which no effect starts (L2489), so that a zero the
// node attested for that seal cannot be invalidated by a later effect.
func (o *OpenEffects) Add(token, effectID, commitment []byte) error {
	account, key, set, err := o.load(token)
	if err != nil {
		return err
	}
	memberKey, contribution, err := o.member(token, effectID, commitment)
	if err != nil {
		return err
	}
	_, phase, _, err := lifecycleSealRead(o.codec, account, token)
	if err != nil {
		return err
	}
	held, _, err := account.RetrieveValue(memberKey)
	if err != nil {
		return err
	}
	if phase == "SETUP_SEALED" || len(held) != 0 || set.count == ^uint64(0) {
		return ErrOpenEffects
	}
	if phase == "SETUP" && o.preSealOrigin != nil {
		locked, e := o.preSealOrigin.preSealLocked(token)
		if e != nil || locked {
			return keepNodeLocalFault(e, ErrOpenEffects)
		}
	}
	if err = account.SaveKeyValue(memberKey, commitment); err != nil {
		return err
	}
	set.count++
	set.value = openEffectXor(set.value, contribution)
	return o.save(account, key, token, set)
}

// Remove takes one effect out of the set, in the journal that makes it
// terminal. Refused: no accumulator; an identifier that is not in the set; a
// commitment other than the one the effect was added with.
func (o *OpenEffects) Remove(token, effectID, commitment []byte) error {
	account, key, set, err := o.load(token)
	if err != nil {
		return err
	}
	memberKey, contribution, err := o.member(token, effectID, commitment)
	if err != nil {
		return err
	}
	held, _, err := account.RetrieveValue(memberKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(held, commitment) || set.count == 0 {
		return ErrOpenEffects
	}
	if err = account.SaveKeyValue(memberKey, nil); err != nil {
		return err
	}
	set.count--
	set.value = openEffectXor(set.value, contribution)
	// The last member's contribution must leave the empty value: anything
	// else is a set that was not maintained by this owner alone.
	if set.count == 0 && !bytes.Equal(set.value, make([]byte, len(set.value))) {
		return ErrOpenEffects
	}
	return o.save(account, key, token, set)
}

func openEffectXor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// Read returns the token's open-effect count on this node and, only for the
// empty set, its root (the node's empty trie root). For a non-empty set the
// root is nil: this owner has none to give (entry 77, D). A token without an
// accumulator is an error, never zero.
func (o *OpenEffects) Read(token []byte) (count uint64, root []byte, err error) {
	_, _, set, err := o.load(token)
	if err != nil {
		return 0, nil, err
	}
	if set.count == 0 {
		return 0, bytes.Clone(common.EmptyTrieHash), nil
	}
	return set.count, nil, nil
}

// OpenEffects is SetupQuiescenceSource: the accumulator as a node's
// quiescence producer and the open's check read it, for a commitment of
// count and root. A non-empty set is refused: it has no root to commit.
func (o *OpenEffects) OpenEffects(token []byte) (uint64, []byte, error) {
	count, root, err := o.Read(token)
	if err != nil {
		return 0, nil, err
	}
	if count != 0 || root == nil {
		return 0, nil, ErrOpenEffects
	}
	return 0, root, nil
}
