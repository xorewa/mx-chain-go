package drwa

import (
	"bytes"
	"errors"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ErrD1AdminPreimage refuses a D1 derivation whose original registration,
// admitted CEB selection, privileged consent or native baseline is absent or
// inconsistent. It grants no setup, ACK, role or execution authority.
var ErrD1AdminPreimage = errors.New("DRWA D1 admin preimage not established")

// d1AdminConsentScope is a semantic input, not a new wire encoding. Roles are
// the exact decoded roles for Address, in canonical CEB order. The consent
// owner remains responsible for its installed proof/record encoding.
type d1AdminConsentScope struct {
	domain, token, program, target, address []byte
	roles                                   [][]byte
}

// d1AdminConsentVerifier establishes the original privileged-account consent
// for one exact semantic binding. It must read its admitted native evidence;
// a caller-supplied boolean is not authority.
type d1AdminConsentVerifier interface {
	VerifyD1AdminConsent(d1AdminConsentScope) error
	IsInterfaceNil() bool
}

// d1AdminSelection carries inputs selected outside this producer. In
// particular target remains a parameter while the canonical INITIAL target is
// pending; this type installs no class/head fixture or production default.
type d1AdminSelection struct {
	networkDomain                      []byte
	target                             []byte
	supplyOrigin                       []byte
	supplyOriginShard, executionShards uint32
	supplyAuthority                    cebAuthority
}

type d1AdminPreimage struct {
	bytes, digest []byte
}

func d1AdminRefuse(err error) error {
	if err == nil || errors.Is(err, ErrD1AdminPreimage) {
		return ErrD1AdminPreimage
	}
	return errors.Join(ErrD1AdminPreimage, err)
}

func d1SupplyAuthorityMatches(body *cebBody, selected cebAuthority) bool {
	if len(selected.setID) == 0 || len(selected.hash) == 0 || string(selected.purpose) != scopedSA ||
		!bytes.Equal(body.supplyAuthoritySetID, selected.setID) {
		return false
	}
	matches := 0
	for _, authority := range body.authorities {
		if string(authority.purpose) == scopedSA {
			matches++
			if !bytes.Equal(authority.setID, selected.setID) || authority.version != selected.version ||
				!bytes.Equal(authority.hash, selected.hash) {
				return false
			}
		}
	}
	return matches == 1
}

func d1ConsentScopes(domain, target []byte, body *cebBody, bindings []tokenAdminBinding) []d1AdminConsentScope {
	rolesByAddress := make(map[string][][]byte)
	addresses := make(map[string][]byte)
	for _, binding := range bindings {
		for _, holder := range binding.holders {
			key := string(holder)
			addresses[key] = bytes.Clone(holder)
			rolesByAddress[key] = append(rolesByAddress[key], bytes.Clone(binding.role))
		}
	}
	ordered := make([]string, 0, len(addresses))
	for address := range addresses {
		ordered = append(ordered, address)
	}
	sort.Strings(ordered)
	out := make([]d1AdminConsentScope, 0, len(ordered))
	for _, key := range ordered {
		out = append(out, d1AdminConsentScope{domain: bytes.Clone(domain), token: bytes.Clone(body.token),
			program: bytes.Clone(body.programID), target: bytes.Clone(target), address: addresses[key], roles: rolesByAddress[key]})
	}
	return out
}

// produceNativeD1AdminPreimage derives expected_token_admin_state_hash from
// the original registered association, the selected canonical CEB fields and
// the actual native token baseline. The installed Round 45 codec is reused
// byte-for-byte. Association and consent are prerequisites, not extra digest
// fields. This read-only producer neither verifies nor manufactures D2,
// all-shard ACKs, setup sealing, role effects or execution.
func (s *registrationRecords) produceNativeD1AdminPreimage(reader TokenAdminRecordReader, consent d1AdminConsentVerifier,
	body *cebBody, selected d1AdminSelection) (d1AdminPreimage, error) {
	var none d1AdminPreimage
	if s == nil || check.IfNil(reader) || check.IfNil(consent) || body == nil || body.epoch == 0 ||
		len(selected.networkDomain) == 0 || len(selected.target) != s.hasher.Size() || selected.executionShards == 0 ||
		selected.supplyOriginShard >= selected.executionShards || len(selected.supplyOrigin) != len(core.SystemAccountAddress) ||
		len(selected.supplyAuthority.hash) != s.hasher.Size() || body.tokenType != uint32(core.Fungible) ||
		!vmcommon.ValidateToken(body.token) || len(body.programID) == 0 ||
		!bytes.Equal(body.supplyOrigin, selected.supplyOrigin) || body.supplyOriginShard != selected.supplyOriginShard ||
		!d1SupplyAuthorityMatches(body, selected.supplyAuthority) {
		return none, ErrD1AdminPreimage
	}
	intent, manager, err := s.registeredToken(body.token)
	if err != nil || intent == nil || intent.status != "CONSUMED" || !bytes.Equal(intent.tokenID, body.token) ||
		!bytes.Equal(manager, ReservedManagerAddress()) || !bytes.Equal(intent.body.networkDomain, selected.networkDomain) ||
		!bytes.Equal(intent.body.programID, body.programID) || string(intent.body.requestedTokenFamily) != core.FungibleESDT ||
		!bytes.Equal(intent.body.closurePlan, body.closurePlan) {
		return none, d1AdminRefuse(err)
	}
	data, err := readNativeTokenAdminData(reader, body.token)
	if err != nil {
		return none, d1AdminRefuse(err)
	}
	record := data.record
	if !bytes.Equal(record.Owner, manager) || string(record.TokenType) != core.FungibleESDT ||
		!setupManagerPropertiesMatch(record, core.FungibleESDT) || len(record.Roles) != 0 {
		return none, ErrD1AdminPreimage
	}
	bindings, err := s.decodeRoleBindings(body.tokenAdminRoleBindings)
	if err != nil {
		return none, d1AdminRefuse(err)
	}
	mint, burn := false, false
	for _, binding := range bindings {
		_, supply := tokenAdminSupplyRoles[string(binding.role)]
		for _, holder := range binding.holders {
			if core.IsSmartContractAddress(holder) || supply && !bytes.Equal(holder, body.supplyOrigin) {
				return none, ErrD1AdminPreimage
			}
			mint = mint || string(binding.role) == core.ESDTRoleLocalMint
			burn = burn || string(binding.role) == core.ESDTRoleLocalBurn
		}
	}
	if !mint || !burn {
		return none, ErrD1AdminPreimage
	}
	for _, scope := range d1ConsentScopes(selected.networkDomain, selected.target, body, bindings) {
		if err = consent.VerifyD1AdminConsent(scope); err != nil {
			return none, d1AdminRefuse(err)
		}
	}
	preimage, err := s.tokenAdminStatePreimage(data.token, body.epoch, record, body.tokenAdminRoleBindings, selected.executionShards)
	if err != nil {
		return none, d1AdminRefuse(err)
	}
	digest := s.hasher.Compute(string(preimage))
	if len(body.expectedTokenAdminStateHash) != 0 && !bytes.Equal(body.expectedTokenAdminStateHash, digest) {
		return none, ErrD1AdminPreimage
	}
	return d1AdminPreimage{bytes: bytes.Clone(preimage), digest: bytes.Clone(digest)}, nil
}
