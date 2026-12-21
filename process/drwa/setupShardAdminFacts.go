package drwa

import (
	"bytes"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/state"
)

// VerifyLocalSetupAdminFacts checks the native facts at this execution shard:
// explicit current membership and type, no paused/limited-transfer/global-burn
// flags, and exactly the listed role assignments at each listed local holder,
// which must be an account without code. Supply roles must name the supply
// origin. Resolve the complete exact-current CEB bundle before reading these
// facts. This is a read-only component of the pre-seal evidence producer
// (A2480-2487, A2652-2661).
//
// It does NOT attest the absence of unlisted holders, canonical finality,
// complete effect accounting or the matching all-shard commitment. In
// particular it cannot implement ShardAdminStateEvidence on the metachain.
// D74 and D80 retain those independent requirements.
func (s *SetupShard) VerifyLocalSetupAdminFacts(token []byte, epoch uint64, cebHash []byte) error {
	if s == nil || !vmcommon.ValidateToken(token) || len(cebHash) != s.codec.hasher.Size() {
		return ErrSetupAdminState
	}
	current, _, err := s.args.Dependencies.VerifyCurrentEpoch(token, epoch)
	if err != nil || !bytes.Equal(current, cebHash) {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	raw, err := s.codec.currentAdminBody(account, token, epoch, cebHash)
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	body, err := decodeCEB(s.codec, raw)
	if err != nil || !bytes.Equal(body.token, token) || body.epoch != epoch ||
		s.args.Coordinator.ComputeId(body.supplyOrigin) != body.supplyOriginShard {
		return ErrSetupAdminState
	}
	member, err := readMembership(account, shardMemberKey(token))
	if err != nil || !member {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	typeByte, supported := burnReadinessTypeByte[core.ESDTType(body.tokenType).String()]
	global, _, err := account.RetrieveValue(append([]byte(adminTokenKeyPrefix), token...))
	// Native global metadata has a two-byte form. The explicit false flags
	// and materialized family must be present; absence proves neither.
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	} else if !supported || !bytes.Equal(global, []byte{0, typeByte}) {
		return ErrSetupAdminState
	}
	bindings, err := s.codec.decodeRoleBindings(body.tokenAdminRoleBindings)
	if err != nil {
		return ErrSetupAdminState
	}
	local := make(map[string]map[string]struct{})
	for _, binding := range bindings {
		_, supply := tokenAdminSupplyRoles[string(binding.role)]
		for _, holder := range binding.holders {
			if core.IsSmartContractAddress(holder) || supply && !bytes.Equal(holder, body.supplyOrigin) {
				return ErrSetupAdminState
			}
			if s.args.Coordinator.ComputeId(holder) != s.args.Coordinator.SelfId() {
				continue
			}
			roles := local[string(holder)]
			if roles == nil {
				roles = make(map[string]struct{})
				local[string(holder)] = roles
			}
			roles[string(binding.role)] = struct{}{}
		}
	}
	holders := make([]string, 0, len(local))
	for holder := range local {
		holders = append(holders, holder)
	}
	sort.Strings(holders)
	for _, holder := range holders {
		if err = s.verifyLocalAdminRoles([]byte(holder), token, local[holder]); err != nil {
			return err
		}
	}
	return nil
}

func (s *SetupShard) verifyLocalAdminRoles(holder, token []byte, expected map[string]struct{}) error {
	loaded, err := s.args.Accounts.GetExistingAccount(holder)
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	}
	account, ok := loaded.(state.UserAccountHandler)
	if !ok || check.IfNil(account) || !bytes.Equal(account.AddressBytes(), holder) || len(account.GetCodeHash()) != 0 {
		return ErrSetupAdminState
	}
	codeAccount, hasNativeCode := account.(interface{ GetCode() []byte })
	if !hasNativeCode || len(codeAccount.GetCode()) != 0 {
		return ErrSetupAdminState
	}
	raw, _, err := account.RetrieveValue(append([]byte(adminRolesKeyPrefix), token...))
	if err != nil {
		return keepNodeLocalFault(err, ErrSetupAdminState)
	} else if len(raw) == 0 || len(raw) > s.codec.maxBytes {
		return ErrSetupAdminState
	}
	roles := &esdt.ESDTRoles{}
	if err = s.codec.marshaller.Unmarshal(roles, raw); err != nil || len(roles.Roles) != len(expected) {
		return ErrSetupAdminState
	}
	seen := make(map[string]struct{}, len(expected))
	for _, role := range roles.Roles {
		_, bound := expected[string(role)]
		_, repeated := seen[string(role)]
		if !bound || repeated {
			return ErrSetupAdminState
		}
		seen[string(role)] = struct{}{}
	}
	return nil
}
