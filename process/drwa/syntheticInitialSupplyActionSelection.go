package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// Entry 280, PS-1: the independent competent selection holder supplies a
// current retained record, not a reference inferred from the incoming CEB.
// This private interface is solely for synthetic engineering. No operational
// reader, appointment, runtime-digest acceptance or ingress attachment exists.
// The reader independently verifies the record provenance and currentness,
// including the coherent ownership snapshot; the ballot number alone is
// not proof of authority. A missing or unavailable record must return error.
type syntheticInitialSupplySelectionReader interface {
	ReadCurrentSyntheticInitialSupplySelection(*HeaderTimeContext, syntheticInitialSupplySelectionKey) (syntheticInitialSupplySelectionRecord, error)
	IsInterfaceNil() bool
}

type syntheticInitialSupplySelectionKey struct {
	scope, token, cebHash, digest []byte
	epoch                         uint64
}

type syntheticInitialSupplySelectionRecord struct {
	key           syntheticInitialSupplySelectionKey
	ownerDecision uint64 // independently retained synthetic owner ballot
	profile       LocalDependencyReference
	certificate   certificateLimits
	capAvailable  bool
	capBytes      []byte
	leafVersion   core.TrieNodeVersion
	assessment    syntheticInitialSupplyOwnership
}

// PS-5: the external programme authority supplies one coherent, current,
// reconciled assessment of ALL beneficial interests, across wallets and
// custody, with pending operations included. Pre is canonical; post is a
// prospective calculation, NOT evidence of a completed effect. The versions
// identify the common policy, rights/attribution and canonical supply snapshot.
type syntheticInitialSupplyOwnership struct {
	headerHash, origin                          []byte
	policyVersion, recordVersion, supplyVersion uint64
	quantity, beforeSupply, afterSupply         *big.Int
	beforeInvestorUnits, afterInvestorUnits     *big.Int
	reconciled, pendingInbound                  bool
}

type syntheticInitialSupplyActionSelection struct {
	records syntheticInitialSupplySelectionReader
}

var _ nativeInitialSupplyActionSelection = (*syntheticInitialSupplyActionSelection)(nil)

func (s *syntheticInitialSupplyActionSelection) IsInterfaceNil() bool { return s == nil }

func (s *syntheticInitialSupplyActionSelection) read(header *HeaderTimeContext, b nativeInitialSupplyProfileBinding) (syntheticInitialSupplySelectionRecord, error) {
	var none syntheticInitialSupplySelectionRecord
	if s == nil || check.IfNil(s.records) || len(b.scope) == 0 || len(b.view.token) == 0 ||
		b.view.cebEpoch == 0 || len(b.view.cebHash) == 0 || len(b.digest) == 0 {
		return none, errInitialSupplyActionSelectionUnavailable
	}
	if _, err := governedTimeAt(header, b.view.supplyOriginShard); err != nil {
		return none, err
	}
	key := syntheticInitialSupplySelectionKey{scope: bytes.Clone(b.scope), token: bytes.Clone(b.view.token),
		cebHash: bytes.Clone(b.view.cebHash), digest: bytes.Clone(b.digest), epoch: b.view.cebEpoch}
	r, err := s.records.ReadCurrentSyntheticInitialSupplySelection(header, key)
	if err != nil {
		return none, err
	}
	// Entry 280 option A, validity is exactly the current configuration epoch.
	ref := b.manifestProfile.reference
	if r.ownerDecision != 280 || r.key.epoch != b.view.cebEpoch || !bytes.Equal(r.key.scope, b.scope) ||
		!bytes.Equal(r.key.token, b.view.token) || !bytes.Equal(r.key.cebHash, b.view.cebHash) || !bytes.Equal(r.key.digest, b.digest) ||
		string(r.profile.Kind) != cebManifestKind || !bytes.Equal(r.profile.Kind, ref.Kind) ||
		!bytes.Equal(r.profile.ID, ref.ID) || !bytes.Equal(r.profile.Version, ref.Version) || !bytes.Equal(r.profile.Hash, ref.Hash) {
		return none, errInitialSupplyActionSelectionUnavailable
	}
	if _, err = governedTimeAt(header, b.view.supplyOriginShard); err != nil {
		return none, err
	}
	return r, nil
}

func (s *syntheticInitialSupplyActionSelection) SelectedInitialSupplyProfile(header *HeaderTimeContext, b nativeInitialSupplyProfileBinding) (LocalDependencyReference, error) {
	r, err := s.read(header, b)
	if err != nil {
		return LocalDependencyReference{}, err
	}
	return LocalDependencyReference{Kind: bytes.Clone(r.profile.Kind), ID: bytes.Clone(r.profile.ID), Version: bytes.Clone(r.profile.Version), Hash: bytes.Clone(r.profile.Hash)}, nil
}

func (s *syntheticInitialSupplyActionSelection) SelectedInitialSupplyAction(header *HeaderTimeContext, b nativeInitialSupplyProfileBinding, raw []byte, quantity *big.Int, width int) (nativeInitialSupplyActionSelected, error) {
	var none nativeInitialSupplyActionSelected
	r, err := s.read(header, b)
	if err != nil {
		return none, err
	}
	// PS-2: TEST ONLY fixture bounds, NOT measured values or production defaults.
	// PS-4: the selected synthetic issuance position version.
	if r.certificate != (certificateLimits{members: 10, bytes: 2048, lifetime: 596000}) ||
		r.leafVersion != core.AutoBalanceEnabled || !bytes.Equal(raw, r.capBytes) {
		return none, errSupplyAccounting
	}
	cap, err := decodeSyntheticInitialSupplyCap(r.capBytes, r.capAvailable, width)
	if err != nil {
		return none, err
	}
	if err = assessSyntheticInitialSupplyOwnership(header, b.view, r.assessment, quantity, width); err != nil {
		return none, err
	}
	return nativeInitialSupplyActionSelected{certificate: r.certificate, capped: cap != nil, cap: cap,
		leafVersion: r.leafVersion, ownershipClear: true}, nil
}

// PS-3: an independently available empty field is unconfigured; unavailable
// is not empty. Zero is one byte, all other values have no leading zero.
func decodeSyntheticInitialSupplyCap(raw []byte, available bool, width int) (*big.Int, error) {
	if !available || width <= 0 || len(raw) > width || (len(raw) > 1 && raw[0] == 0) {
		return nil, errSupplyAccounting
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return new(big.Int).SetBytes(raw), nil
}

func assessSyntheticInitialSupplyOwnership(header *HeaderTimeContext, view lifecycleReadView, r syntheticInitialSupplyOwnership, quantity *big.Int, width int) error {
	identity, _ := header.HeaderIdentity()
	if !bytes.Equal(r.headerHash, identity) || !bytes.Equal(r.origin, view.supplyOrigin) ||
		r.policyVersion == 0 || r.recordVersion == 0 || r.supplyVersion == 0 ||
		!r.reconciled || r.pendingInbound || !supplyIntegerFits(quantity, width) || quantity.Sign() == 0 ||
		!supplyIntegerFits(r.quantity, width) || r.quantity.Cmp(quantity) != 0 ||
		!supplyIntegerFits(r.beforeSupply, width) || r.beforeSupply.Sign() != 0 ||
		!supplyIntegerFits(r.afterSupply, width) || r.afterSupply.Cmp(quantity) != 0 ||
		!supplyIntegerFits(r.beforeInvestorUnits, width) || !supplyIntegerFits(r.afterInvestorUnits, width) {
		return errSupplyAccounting
	}
	// With canonical pre-supply zero no settled beneficial units can exist.
	// No fraction is evaluated at zero. The positive prospective denominator
	// must equal the issuance quantity; both totals must be zero, which
	// satisfies the 100-unit and 20% bounds with no acquisition or release.
	if r.beforeInvestorUnits.Sign() != 0 || r.afterInvestorUnits.Sign() != 0 {
		return errSupplyAccounting
	}
	return nil
}
