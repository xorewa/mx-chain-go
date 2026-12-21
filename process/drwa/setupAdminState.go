package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// ErrSetupAdminState refuses a setup seal whose token-admin precondition is
// not established (Part A L2480-2487, L2497).
var ErrSetupAdminState = errors.New("DRWA setup token-admin state not established")

// EXPERIMENTAL byte forms. The approved documents say what the genesis CEB's
// token_admin_role_bindings and expected_token_admin_state_hash commit to
// (Part A L2576-2578, L2652-2661), not their bytes; Lane H's CEB format
// carries both fields uninterpreted. These forms are this row's proposal for
// the format review, with second-implementation vectors
// (testdata/sp2_38_admin_state_vectors.*). They are not approved formats.
//
// Role bindings (CEB field 16):
//
//	frame(tag, entries)          entries = frame(entry...), at least one
//	entry = frame(role, holders) holders = frame(address...), at least one
//
// roles strictly ascending bytewise and each a native special role other
// than the excluded ones; addresses 32 bytes, strictly ascending.
//
// Expected token-admin state hash (CEB field 18):
//
//	H(frame(tag, token, epoch(8), manager, token type, profile, flags(12),
//	        role bindings bytes, execution shards(4)))
//
// profile is the literal "TERMINAL_SAFE_V1"; flags are the record's twelve
// manager-property and stop-state bits, one byte each, in the record's order
// (Mintable, Burnable, CanPause, CanFreeze, CanWipe, Upgradable,
// CanChangeOwner, IsPaused, CanAddSpecialRoles, NFTCreateStopped,
// CanTransferNFTCreateRole, CanCreateMultiShard). The shard facts the hash
// binds (L2656-2658) are functions of these fields: a holder's local role
// item is its entry of the bindings on the shard of its address, the type
// item is the token type, and the shard burn-for-all flag is false.
const (
	tokenAdminRoleBindingsTag = "DRWA/TOKEN_ADMIN_ROLE_BINDINGS/experimental1"
	tokenAdminStateTag        = "DRWA/TOKEN_ADMIN_STATE/experimental1"
	tokenAdminProfile         = "TERMINAL_SAFE_V1"
)

// tokenAdminSupplyRoles are the roles of the protected supply path: held only
// by the CEB's supply origin (L2482-2483).
var tokenAdminSupplyRoles = map[string]struct{}{
	core.ESDTRoleLocalMint: {}, core.ESDTRoleLocalBurn: {}, core.ESDTRoleNFTCreate: {}, core.ESDTRoleNFTAddQuantity: {},
	core.ESDTRoleNFTBurn: {},
}

// tokenAdminExcludedRoles are never assigned for a regulated token in v1
// (L2484-2487): the limited-transfer role and the global burn role.
var tokenAdminExcludedRoles = map[string]struct{}{core.ESDTRoleTransfer: {}, vmcommon.ESDTRoleBurnForAll: {}}

// TokenAdminRecordReader reads a token's management record from the
// metachain's ESDT system contract.
type TokenAdminRecordReader interface {
	TokenAdminRecord(token []byte) (vm.DRWATokenAdminRecord, error)
	IsInterfaceNil() bool
}

// nativeTokenAdminData is the detached token identity and management record
// delivered by the native reader. It is observation only: it establishes
// neither registration, expected role bindings, nor any setup admission.
type nativeTokenAdminData struct {
	token  []byte
	record vm.DRWATokenAdminRecord
}

// readNativeTokenAdminData uses the existing native record contract (whose
// slices are copies). Both activation and seal consume this same projection
// after their respective existing authority/current-state checks.
func readNativeTokenAdminData(reader TokenAdminRecordReader, token []byte) (nativeTokenAdminData, error) {
	identity := bytes.Clone(token)
	record, err := reader.TokenAdminRecord(bytes.Clone(identity))
	if err != nil {
		return nativeTokenAdminData{}, err
	}
	return nativeTokenAdminData{token: identity, record: record}, nil
}

// ShardAdminStateEvidence gives, for one execution shard, whether that
// shard's authenticated and current evidence establishes its local
// token-admin facts for the token's current CEB (L2497 "all-shard token-admin
// state"; owner decision 74: complete, authenticated and current). No
// implementation is installed by this row's metachain half: without one the
// verifier refuses every seal.
type ShardAdminStateEvidence interface {
	VerifyShardAdminState(token []byte, epoch uint64, cebHash []byte, shard uint32, expected []byte) error
	IsInterfaceNil() bool
}

// ArgsSetupAdminState are the dependencies of the verifier.
type ArgsSetupAdminState struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
	// Shards is the number of execution shards.
	Shards uint32
	// Reader reads the token's record on the metachain.
	Reader TokenAdminRecordReader
	// OpenEffects reads the token's open-effect accumulator of the metachain:
	// a seal is refused while any admin effect of the token is open (owner
	// decision 74, direction C).
	OpenEffects func(token []byte) (uint64, []byte, error)
	// Evidence establishes each shard's local facts; nil refuses every seal.
	Evidence   ShardAdminStateEvidence
	newDecoder func(*registrationRecords) (*cebDecoder, error)
}

// SetupAdminState is the SetupAdminStateVerifier of the metachain.
type SetupAdminState struct {
	args                    ArgsSetupAdminState
	codec                   *registrationRecords
	ceb                     *cebDecoder
	requireOriginFTRolePair bool
}

// NewSetupAdminState creates the verifier over the metachain's store.
func NewSetupAdminState(args ArgsSetupAdminState) (*SetupAdminState, error) {
	if check.IfNil(args.Reader) || args.OpenEffects == nil || args.Shards == 0 || args.Shards > maxCarrierLegs {
		return nil, ErrSetupAdminState
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, errors.Join(ErrSetupAdminState, err)
	}
	decode := newCEBDecoder
	if args.newDecoder != nil {
		decode = args.newDecoder
	}
	ceb, err := decode(codec)
	if err != nil {
		return nil, errors.Join(ErrSetupAdminState, err)
	}
	return &SetupAdminState{args: args, codec: codec, ceb: ceb}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (s *SetupAdminState) IsInterfaceNil() bool { return s == nil }

// tokenAdminBinding is one decoded entry of the role bindings.
type tokenAdminBinding struct {
	role    []byte
	holders [][]byte
}

// tokenAdminList decodes a frame of any number of fields, in its one canonical form.
func (s *registrationRecords) tokenAdminList(encoded []byte) ([][]byte, error) {
	if len(encoded) == 0 || len(encoded) > s.maxBytes {
		return nil, ErrSetupAdminState
	}
	value := &batch.Batch{}
	if err := s.marshaller.Unmarshal(value, encoded); err != nil || len(value.Data) == 0 {
		return nil, ErrSetupAdminState
	}
	canonical, err := s.frame(value.Data...)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return nil, ErrSetupAdminState
	}
	return value.Data, nil
}

// decodeRoleBindings reads the role bindings in their one canonical form.
func (s *registrationRecords) decodeRoleBindings(encoded []byte) ([]tokenAdminBinding, error) {
	outer, err := s.unframe(encoded, 2)
	if err != nil || string(outer[0]) != tokenAdminRoleBindingsTag {
		return nil, ErrSetupAdminState
	}
	entries, err := s.tokenAdminList(outer[1])
	if err != nil {
		return nil, err
	}
	bindings := make([]tokenAdminBinding, 0, len(entries))
	for i, raw := range entries {
		entry, e := s.unframe(raw, 2)
		if e != nil || len(entry[0]) == 0 {
			return nil, ErrSetupAdminState
		}
		if _, excluded := tokenAdminExcludedRoles[string(entry[0])]; excluded {
			return nil, ErrSetupAdminState
		}
		if i > 0 && bytes.Compare(bindings[i-1].role, entry[0]) >= 0 {
			return nil, ErrSetupAdminState
		}
		holders, e := s.tokenAdminList(entry[1])
		if e != nil {
			return nil, e
		}
		for j, holder := range holders {
			if len(holder) != len(core.SystemAccountAddress) || j > 0 && bytes.Compare(holders[j-1], holder) >= 0 {
				return nil, ErrSetupAdminState
			}
		}
		bindings = append(bindings, tokenAdminBinding{role: entry[0], holders: holders})
	}
	return bindings, nil
}

// tokenAdminFlags are the record's twelve property and stop-state bits.
func tokenAdminFlags(r vm.DRWATokenAdminRecord) []byte {
	flags := make([]byte, 0, 12)
	for _, set := range []bool{r.Mintable, r.Burnable, r.CanPause, r.CanFreeze, r.CanWipe, r.Upgradable, r.CanChangeOwner, r.IsPaused,
		r.CanAddSpecialRoles, r.NFTCreateStopped, r.CanTransferNFTCreateRole, r.CanCreateMultiShard} {
		if set {
			flags = append(flags, 1)
		} else {
			flags = append(flags, 0)
		}
	}
	return flags
}

// setupManagerPropertiesMatch enforces the fixed manager-property profile
// independently of the supplied expected hash (A2279-2286, A2660-2661).
// D98 selects canTransferNFTCreateRole=true for the six creator families,
// not for fungible. The type-admin stop state remains bound by stateHash.
func setupManagerPropertiesMatch(record vm.DRWATokenAdminRecord, family string) bool {
	return record.CanAddSpecialRoles && !record.Mintable && !record.Burnable &&
		!record.CanPause && !record.CanFreeze && !record.CanWipe && !record.Upgradable &&
		!record.CanChangeOwner && !record.IsPaused && !record.CanCreateMultiShard &&
		record.CanTransferNFTCreateRole == (family != core.FungibleESDT)
}

// stateHash is the expected token-admin state hash of a record with these
// role bindings.
func (s *SetupAdminState) stateHash(token []byte, epoch uint64, record vm.DRWATokenAdminRecord, bindings []byte) ([]byte, error) {
	return s.codec.tokenAdminStateHash(token, epoch, record, bindings, s.args.Shards)
}

// tokenAdminStatePreimage constructs the installed D1 byte form. Keeping the
// preimage visible to the native producer makes the CEB value reproducible;
// it does not add an acknowledgement, live shard read or execution credit.
func (s *registrationRecords) tokenAdminStatePreimage(token []byte, epoch uint64, record vm.DRWATokenAdminRecord, bindings []byte, shards uint32) ([]byte, error) {
	raw, err := s.frame([]byte(tokenAdminStateTag), token, binary.BigEndian.AppendUint64(nil, epoch), record.Owner, record.TokenType,
		[]byte(tokenAdminProfile), tokenAdminFlags(record), bindings, binary.BigEndian.AppendUint32(nil, shards))
	if err != nil {
		return nil, ErrSetupAdminState
	}
	return raw, nil
}

func (s *registrationRecords) tokenAdminStateHash(token []byte, epoch uint64, record vm.DRWATokenAdminRecord, bindings []byte, shards uint32) ([]byte, error) {
	raw, err := s.tokenAdminStatePreimage(token, epoch, record, bindings, shards)
	if err != nil {
		return nil, err
	}
	return s.hasher.Compute(string(raw)), nil
}

// currentAdminBody reads the exact current CEB, not a historical body that
// happens to remain under the supplied epoch/hash.
func (s *registrationRecords) currentAdminBody(account state.UserAccountHandler, token []byte, epoch uint64, cebHash []byte) ([]byte, error) {
	key, err := s.frame(token)
	if err != nil {
		return nil, err
	}
	pointer, _, err := account.RetrieveValue(append([]byte(currentLocalPointerPrefix), key...))
	if err != nil {
		return nil, err
	}
	epochBytes := binary.BigEndian.AppendUint64(nil, epoch)
	named, err := s.unframe(pointer, 2)
	if err != nil || !bytes.Equal(named[0], epochBytes) || !bytes.Equal(named[1], cebHash) {
		return nil, ErrSetupAdminState
	}
	identity, err := s.frame(token, epochBytes)
	if err != nil {
		return nil, err
	}
	body, _, err := account.RetrieveValue(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrSetupAdminState)
	} else if len(body) == 0 || len(body) > s.maxBytes || !bytes.Equal(s.hasher.Compute(string(body)), cebHash) {
		return nil, ErrSetupAdminState
	}
	return body, nil
}

// VerifySetupAdminState is SetupAdminStateVerifier. From the metachain's own
// state it establishes, for the token's CEB of this epoch and hash:
//
//   - the current pointer and CEB body name that exact token, epoch and hash;
//   - the meta accumulator explicitly has count zero and the empty root;
//   - the native record names the current CEB's supported token family and
//     matches the immutable manager-property profile;
//   - the token's base owner is the reserved manager the genesis committed
//     (L2481-2482);
//   - the record's special-role assignments are exactly the CEB's role
//     bindings: every holder with every role, and no other (L2480-2481);
//   - no holder is a contract address (L2482; the absence of code on the
//     holder's own shard is that shard's fact);
//   - every supply role is held only by the CEB's supply origin (L2482-2483);
//   - neither the transfer role nor the global burn role is assigned
//     (L2484-2487);
//   - the hash of the record's facts with those bindings is the CEB's
//     expected_token_admin_state_hash (L2652-2661);
//   - every execution shard's evidence establishes its local facts (L2497).
//
// It reads only.
func (s *SetupAdminState) verifyMetaSetupAdminState(token []byte, epoch uint64, cebHash []byte) ([]byte, error) {
	refuse := func(err error) error {
		if err == nil {
			return ErrSetupAdminState
		}
		return errors.Join(ErrSetupAdminState, err)
	}
	if s == nil || !vmcommon.ValidateToken(token) || len(cebHash) != s.codec.hasher.Size() {
		return nil, ErrSetupAdminState
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return nil, refuse(err)
	}
	body, err := s.codec.currentAdminBody(account, token, epoch, cebHash)
	if err != nil {
		return nil, refuse(err)
	}
	expected, err := s.ceb.AdminState(body)
	if err != nil || !bytes.Equal(expected.token, token) || expected.epoch != epoch ||
		len(expected.supplyOrigin) != len(core.SystemAccountAddress) {
		return nil, refuse(err)
	}
	count, root, err := s.args.OpenEffects(bytes.Clone(token))
	if err != nil || count != 0 || !bytes.Equal(root, common.EmptyTrieHash) {
		return nil, refuse(err)
	}
	manager, err := CommittedReservedManager(s.args.Accounts)
	if err != nil {
		return nil, refuse(err)
	}
	data, err := readNativeTokenAdminData(s.args.Reader, token)
	record := data.record
	family := core.ESDTType(expected.tokenType).String()
	_, supported := burnReadinessTypeByte[family]
	if err != nil || !bytes.Equal(record.Owner, manager) || !supported || string(record.TokenType) != family ||
		!setupManagerPropertiesMatch(record, family) {
		return nil, refuse(err)
	}
	bindings, err := s.codec.decodeRoleBindings(expected.roleBindings)
	if err != nil {
		return nil, refuse(err)
	}
	// The bound assignments, as (holder, role) pairs.
	bound := map[string]struct{}{}
	for _, binding := range bindings {
		_, supply := tokenAdminSupplyRoles[string(binding.role)]
		for _, holder := range binding.holders {
			if core.IsSmartContractAddress(holder) || supply && !bytes.Equal(holder, expected.supplyOrigin) {
				return nil, ErrSetupAdminState
			}
			bound[string(holder)+string(binding.role)] = struct{}{}
		}
	}
	// A classified native FT SETUP must provision both origin-local
	// primitives (Part A L2927–2931). Matching an incomplete CEB role
	// list to an incomplete native record is not enough. This does not
	// authorize either supply operation or change any native role.
	if s.requireOriginFTRolePair && family == core.FungibleESDT {
		_, mint := bound[string(expected.supplyOrigin)+core.ESDTRoleLocalMint]
		_, burn := bound[string(expected.supplyOrigin)+core.ESDTRoleLocalBurn]
		if !mint || !burn {
			return nil, ErrSetupAdminState
		}
	}
	// The record's assignments: each bound, none twice, none missing.
	seen := map[string]struct{}{}
	for _, holder := range record.Roles {
		if len(holder.Address) != len(core.SystemAccountAddress) {
			return nil, ErrSetupAdminState
		}
		for _, role := range holder.Roles {
			pair := string(holder.Address) + string(role)
			_, isBound := bound[pair]
			_, repeated := seen[pair]
			_, excluded := tokenAdminExcludedRoles[string(role)]
			if !isBound || repeated || excluded {
				return nil, ErrSetupAdminState
			}
			seen[pair] = struct{}{}
		}
	}
	if len(seen) != len(bound) {
		return nil, ErrSetupAdminState
	}
	actual, err := s.stateHash(data.token, epoch, record, expected.roleBindings)
	if err != nil || !bytes.Equal(actual, expected.expectedStateHash) {
		return nil, refuse(err)
	}
	return actual, nil
}

// VerifySetupAdminState requires both the current authoritative metachain
// record and the independently confirmed shard state.
func (s *SetupAdminState) VerifySetupAdminState(token []byte, epoch uint64, cebHash []byte) error {
	actual, err := s.verifyMetaSetupAdminState(token, epoch, cebHash)
	if err != nil {
		return err
	}
	if check.IfNil(s.args.Evidence) {
		return ErrSetupAdminState
	}
	// The native owner establishes one complete all-shard phase, not a
	// separate metachain proof for each shard. Keep the per-shard contract
	// for any independent evidence implementation; only the actual native
	// origin over this store and exact geometry can use the shared check.
	if origin, ok := s.args.Evidence.(*SetupOrigin); ok && origin.codec.state.accounts == s.codec.state.accounts &&
		origin.args.Seal.args.Shards == s.args.Shards {
		if err = origin.verifyAllShardAdminState(bytes.Clone(token), epoch, bytes.Clone(cebHash), bytes.Clone(actual), s.args.Shards); err != nil {
			return errors.Join(ErrSetupAdminState, err)
		}
		return nil
	}
	for shard := uint32(0); shard < s.args.Shards; shard++ {
		if err = s.args.Evidence.VerifyShardAdminState(bytes.Clone(token), epoch, bytes.Clone(cebHash), shard, bytes.Clone(actual)); err != nil {
			return errors.Join(ErrSetupAdminState, err)
		}
	}
	return nil
}
