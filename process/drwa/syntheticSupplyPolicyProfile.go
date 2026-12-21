package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
)

// SP2-48 S01/S02 experimental candidate only. The generic CEB dependency
// framing does not admit this inner format. Nothing here installs a native
// producer, authorizes execution or changes the existing C01 interpretation.
const syntheticSupplyPolicyKind = "synthetic-supply-policy"
const syntheticSupplyPolicyTag = "DRWA/SUPPLY_POLICY/experimental1"
const syntheticReceipt = "RECEIPT_MAY_RECEIVE_UNLOCKED_AND_CLEAR"
const syntheticP09Receipt = "RECEIPT_P09_FIRST_FT_ELSE_DISTINCT"
const syntheticDisposal = "DESTRUCTION_HOLD_CLEAR_AND_CLAIM_DETERMINED"

func encodeSyntheticSupplyProfile(codec *registrationRecords, programme string, version uint64) ([]byte, LocalDependencyReference, error) {
	if _, err := syntheticTerminalDesignFor(programme); err != nil || codec == nil || version == 0 {
		return nil, LocalDependencyReference{}, keepNodeLocalFault(err, errSupplyAccounting)
	}
	receipt := syntheticReceipt
	if programme == "synthetic-sp2-03-programme-2" {
		receipt = syntheticP09Receipt
	}
	row := func(direction, scope, receive, dispose string) ([]byte, error) {
		return codec.frameBatch(true, []byte(direction), []byte{1}, []byte{1}, []byte{0}, []byte{0},
			[]byte{1}, []byte{1}, []byte{1}, []byte(scope), []byte(receive), []byte(dispose))
	}
	increase, err := row("INCREASE", "TOKEN_SUPPLY_INCREASE", receipt, "NONE")
	if err != nil {
		return nil, LocalDependencyReference{}, err
	}
	decrease, err := row("DECREASE", "TOKEN_SUPPLY_DECREASE", "NONE", syntheticDisposal)
	if err != nil {
		return nil, LocalDependencyReference{}, err
	}
	v := binary.BigEndian.AppendUint64(nil, version)
	raw, err := codec.frameBatch(true, []byte(syntheticSupplyPolicyTag), []byte(programme), v, increase, decrease)
	if err != nil {
		return nil, LocalDependencyReference{}, err
	}
	return raw, LocalDependencyReference{Kind: []byte(syntheticSupplyPolicyKind), ID: []byte(programme), Version: v, Hash: codec.hasher.Compute(string(raw))}, nil
}

// Verify the exact selected canonical bytes against an independently supplied
// current programme/version and its single dependency reference. Byte equality
// to canonical construction rejects unknown fields, alternate selectors and
// noncanonical inner and outer framing. The caller must prove that the
// reference belongs to the current CEB; this is not an authority reader.
func verifySyntheticSupplyProfile(codec *registrationRecords, programme string, version uint64, references []LocalDependencyReference, raw []byte) error {
	canonical, ref, err := encodeSyntheticSupplyProfile(codec, programme, version)
	if err != nil || !bytes.Equal(canonical, raw) {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	seen := false
	for _, r := range references {
		if string(r.Kind) != syntheticSupplyPolicyKind {
			continue
		}
		if seen || !bytes.Equal(r.ID, ref.ID) || !bytes.Equal(r.Version, ref.Version) || !bytes.Equal(r.Hash, ref.Hash) {
			return errSupplyAccounting
		}
		seen = true
	}
	if !seen {
		return errSupplyAccounting
	}
	return nil
}

// These facts must be independently current at the exact origin and action;
// false includes unknown/stale. Forward C2/C3 and transfer_locked are not inputs.
// receiptLocusKnown must be affirmative for increases. firstP09 then denotes
// the immutable selected first-locus observation, not inferred
// from a zero balance or caller label. This is only logical assessment.
type syntheticSupplyDirectionFacts struct {
	factors                                                             supplyFactor
	tokenRestrictionClear                                               bool
	mayReceive, receiveUnlocked, supplyReceiptClear, holderReceiveClear bool
	receiptLocusKnown, firstP09, destructionClear, claimDetermined      bool
}

func assessSyntheticSupplyDirection(programme string, class supplyAccountingClass, family core.ESDTType, function, lifecycle string, f syntheticSupplyDirectionFacts) error {
	required := supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1
	if syntheticOrdinarySupplyDesign(programme, class, family, function, lifecycle) != syntheticSupplyDesignHeld ||
		!f.tokenRestrictionClear || checkOrdinarySupplyFactors(class, ordinarySupplyFactorTable{required, supplyAllFactors &^ required}, f.factors) != nil {
		return errSupplyAccounting
	}
	if f.firstP09 {
		if programme != "synthetic-sp2-03-programme-2" || family != core.Fungible || class != supplyOrdinaryIncrease {
			return errSupplyAccounting
		}
	}
	if class == supplyOrdinaryIncrease {
		if !f.receiptLocusKnown || !f.mayReceive || !f.receiveUnlocked || (f.firstP09 && !f.holderReceiveClear) || (!f.firstP09 && !f.supplyReceiptClear) {
			return errSupplyAccounting
		}
	} else if !f.destructionClear || !f.claimDetermined {
		return errSupplyAccounting
	}
	return nil
}

// Read the selected experimental material through the existing exact-current
// native CEB dependency owner. This supplies content identity only; it does
// not install a policy producer, current receipt/disposal assessment or
// supported operational interpretation. The owning consumer must retain its
// existing rollback/currentness and independent authority checks.
func readCurrentSyntheticSupplyProfile(r *currentLocalDependencies, token []byte, epoch uint64, hash []byte, programme string, version uint64) ([]byte, error) {
	return readCurrentSyntheticSupplyProfileAtView(r, token, epoch, hash, programme, version, nil)
}

func readCurrentSyntheticSupplyProfileAtView(r *currentLocalDependencies, token []byte, epoch uint64, hash []byte, programme string, version uint64, view *lifecycleReadView) ([]byte, error) {
	if r == nil {
		return nil, errSupplyAccounting
	}
	current, err := r.resolve(token, epoch, hash)
	if err != nil {
		return nil, err
	}
	body, err := decodeCEB(r.codec, current.body)
	if err != nil || string(body.programID) != programme {
		return nil, keepNodeLocalFault(err, errSupplyAccounting)
	}
	if view != nil && (body.tokenType != view.tokenType || body.supplyOriginShard != view.supplyOriginShard ||
		!bytes.Equal(body.supplyOrigin, view.supplyOrigin) || !bytes.Equal(body.closurePlan, view.closurePlan)) {
		return nil, errSupplyAccounting
	}
	for i, ref := range current.references {
		if string(ref.kind) != syntheticSupplyPolicyKind {
			continue
		}
		material := current.materials[i+2]
		if err = verifySyntheticSupplyProfile(r.codec, programme, version, body.references(), material); err != nil {
			return nil, err
		}
		if err = r.revalidate(current); err != nil {
			return nil, err
		}
		return bytes.Clone(material), nil
	}
	return nil, errSupplyAccounting
}
