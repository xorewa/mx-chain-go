package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Experimental private P05 body, not a wire form or a public native entry.
// Its exact encoding, authoritative readers and resource profile require
// review before native admission (49-Q1, 49-Q2, 49-Q4 and 49-Q5).
type supplyActionBody struct {
	class                                                              supplyAccountingClass
	function                                                           string
	token, cebHash, origin, evidence, schema, construction, retirement []byte
	epoch, actionNonce, nonce, previousNonce                           uint64
	family                                                             uint32
	quantity                                                           *big.Int
	validFrom, validUntil                                              HeaderMilliseconds
}

// The owner must supply an authenticated current observation for exactly the
// action and evaluated context. In particular these fields are NOT decoded
// from transaction arguments. No production reader is installed.
type supplyActionPolicy struct {
	domain, scope, digest   []byte
	pa, sa                  scopedAuthoritySet
	limits                  certificateLimits
	cumulativeCap, nonceCap *big.Int
	leafVersion             *core.TrieNodeVersion
	// Explicit observations, no permissive default.
	profileResolved, capability, nativeOriginSigned, normalPlane                      bool
	tokenSupplyIncreaseClear, tokenSupplyDecreaseClear, ownershipClear, metadataClear bool
	ordinaryLifecycleAllowed                                                          bool
	factors                                                                           ordinarySupplyFactorTable
	positive                                                                          supplyFactor
	disposal                                                                          ordinaryDisposalPolicy
	disposalObservation                                                               ordinaryDisposalObservation
	fulfilmentBound, redemptionRequirementsMet                                        bool
	terminalFlag, retireProgramInProgress                                             bool
	retirement                                                                        []byte
}

type supplyActionPolicyReader interface {
	ReadSupplyAction(*HeaderTimeContext, lifecycleReadView, []byte) (supplyActionPolicy, error)
	IsInterfaceNil() bool
}

type supplyActionCertificate struct {
	raw        []byte
	indices    []uint64
	signatures [][]byte
}

// exactSupplyBody binds full native arguments, including the complete create
// metadata, expected creator predecessor, class, evidence and current CEB.
// It rejects non-direct, value-carrying and delegated execution contexts.
func exactSupplyBody(codec *registrationRecords, b supplyActionBody, input *vmcommon.ContractCallInput, maxAmountBytes int) ([]byte, error) {
	raw, err := encodeExactSupplyBody(codec, b, input, maxAmountBytes)
	if err != nil {
		return nil, err
	}
	return certificateDigest(codec, raw)
}

// encodeExactSupplyBody is the single existing P05 preimage, now also used
// by the owner204 first-FT structural ingress. Its digest is unchanged.
func encodeExactSupplyBody(codec *registrationRecords, b supplyActionBody, input *vmcommon.ContractCallInput, maxAmountBytes int) ([]byte, error) {
	if codec == nil || input == nil || b.function != input.Function || !bytes.Equal(input.CallerAddr, b.origin) ||
		!bytes.Equal(input.RecipientAddr, b.origin) || len(b.origin) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(b.origin) ||
		core.IsSystemAccountAddress(b.origin) || input.CallType != vm.DirectCall || input.CallValue == nil ||
		input.CallValue.Sign() != 0 || input.AsyncArguments != nil || len(input.ESDTTransfers) != 0 ||
		input.AllowInitFunction || input.ReturnCallAfterError || input.GasLocked != 0 ||
		(len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, b.origin)) ||
		len(b.cebHash) != codec.hasher.Size() || len(b.evidence) != codec.hasher.Size() || b.epoch == 0 || b.validUntil < b.validFrom ||
		!supplyIntegerFits(b.quantity, maxAmountBytes) || b.quantity.Sign() == 0 ||
		len(input.Arguments) == 0 || !bytes.Equal(input.Arguments[0], b.token) {
		return nil, errSupplyAccounting
	}
	if _, err := supplyAccountingDirection(b.class, b.function); err != nil {
		return nil, err
	}
	if b.function == core.BuiltInFunctionESDTNFTCreate {
		next, err := core.SafeAddUint64(b.previousNonce, 1)
		if err != nil || next != b.nonce || len(b.schema) == 0 || len(b.construction) != codec.hasher.Size() {
			return nil, keepNodeLocalFault(err, errSupplyAccounting)
		}
	} else if b.previousNonce != 0 || len(b.schema) != 0 || len(b.construction) != 0 {
		return nil, errSupplyAccounting
	}
	if (b.class == supplyTerminalDecrease) != (len(b.retirement) != 0) {
		return nil, errSupplyAccounting
	}
	args, err := codec.frameBatch(true, input.Arguments...)
	if err != nil {
		return nil, err
	}
	raw, err := codec.frameBatch(true, []byte("DRWA/SUPPLY_ACTION/experimental1"), []byte{byte(b.class)}, []byte(b.function),
		b.token, b.cebHash, b.origin, certificateNumber(b.epoch), certificateNumber(b.actionNonce),
		certificateNumber(uint64(b.family)), certificateNumber(b.nonce), certificateNumber(b.previousNonce), b.quantity.Bytes(),
		certificateNumber(uint64(b.validFrom)), certificateNumber(uint64(b.validUntil)),
		b.evidence, b.schema, b.construction, b.retirement, args)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func checkSupplyActionPolicy(b supplyActionBody, view lifecycleReadView, p supplyActionPolicy) error {
	if !p.profileResolved || !p.capability || !p.normalPlane ||
		!bytes.Equal(b.token, view.token) || !bytes.Equal(b.cebHash, view.cebHash) || b.epoch != view.cebEpoch ||
		!bytes.Equal(b.origin, view.supplyOrigin) || b.family != view.tokenType {
		return errSupplyAccounting
	}
	if b.function == core.BuiltInFunctionESDTNFTCreate && !p.metadataClear {
		return errSupplyAccounting
	}
	switch b.class {
	case supplyOrdinaryIncrease:
		if !p.nativeOriginSigned || !p.ordinaryLifecycleAllowed || !p.tokenSupplyIncreaseClear || !p.ownershipClear ||
			view.activation != "Active" || (view.lifecycle != "SETUP" && view.lifecycle != "OPEN") {
			return errSupplyAccounting
		}
	case supplyOrdinaryDecrease:
		if !p.nativeOriginSigned || !p.ordinaryLifecycleAllowed || !p.tokenSupplyDecreaseClear || !p.ownershipClear ||
			!p.fulfilmentBound || !p.redemptionRequirementsMet ||
			view.activation != "Active" || (view.lifecycle != "SETUP" && view.lifecycle != "OPEN") {
			return errSupplyAccounting
		}
		if err := checkOrdinaryBurnDisposal(b.class, p.disposal, p.disposalObservation); err != nil {
			return err
		}
	case supplyTerminalDecrease:
		// No ordinary factor check and no signature-presence classification.
		// The signed local carrier below is only one possible terminal carrier.
		if !p.tokenSupplyDecreaseClear || !p.fulfilmentBound || !p.terminalFlag || !p.retireProgramInProgress ||
			!bytes.Equal(b.retirement, p.retirement) || len(b.retirement) == 0 ||
			view.activation != "WindDownDeny" || view.lifecycle != "WIND_DOWN" ||
			!bytes.Equal(view.closurePlan, []byte("burn-and-retire")) {
			return errSupplyAccounting
		}
		return nil
	default:
		return errSupplyAccounting
	}
	return checkOrdinarySupplyFactors(b.class, p.factors, p.positive)
}

func supplyActionCertificateBody(b supplyActionBody, p supplyActionPolicy, role string, set scopedAuthoritySet) certificateBody {
	return certificateBody{
		network: p.domain, operation: []byte("DRWA/SUPPLY_CERTIFICATE/experimental1"), version: 1,
		purpose: []byte(role), scope: p.scope, subjects: [][]byte{b.token},
		kind: []byte{byte(b.class)}, payload: p.digest, setID: set.id, setHash: set.hash,
		setVersion: set.version, predecessor: set.predecessor, predecessorVersion: set.predecessorVersion,
		nonce: certificateNumber(b.actionNonce),
	}
}

func verifySupplyActionCertificates(codec *registrationRecords, source HeaderTimeSource, b supplyActionBody, p supplyActionPolicy,
	pa, sa supplyActionCertificate) error {
	if uint64(len(p.pa.members)) > p.limits.members || uint64(len(p.sa.members)) > p.limits.members ||
		validateProgrammeAuthorityIndependentPair(p.pa.id, p.sa.id, p.pa.members, p.sa.members) != nil {
		return errInvalidAuthoritySignatures
	}
	if err := verifyCertificate(codec, source, supplyActionCertificateBody(b, p, scopedPA, p.pa),
		pa.raw, p.pa, pa.indices, pa.signatures, p.limits); err != nil {
		return err
	}
	return verifyCertificate(codec, source, supplyActionCertificateBody(b, p, scopedSA, p.sa),
		sa.raw, p.sa, sa.indices, sa.signatures, p.limits)
}

type verifiedSupplyEffectGate struct {
	body           supplyActionBody
	digest         []byte
	codec          *registrationRecords
	maxAmountBytes int
}

func (g *verifiedSupplyEffectGate) ClassifySupply(function string, token []byte) (bool, error) {
	if function != g.body.function || !bytes.Equal(token, g.body.token) {
		return false, errSupplyAccounting
	}
	return true, nil
}

func (g *verifiedSupplyEffectGate) CheckSupply(function string, effect vmcommon.DRWASupplyEffect, input *vmcommon.ContractCallInput) error {
	b := g.body
	if function != b.function || !bytes.Equal(effect.TokenIdentifier, b.token) ||
		!bytes.Equal(effect.RoleAddress, b.origin) || effect.TokenType != b.family ||
		effect.Nonce != b.nonce || effect.PreviousNonce != b.previousNonce ||
		effect.Quantity == nil || effect.Quantity.Cmp(b.quantity) != 0 {
		return errSupplyAccounting
	}
	digest, err := exactSupplyBody(g.codec, b, input, g.maxAmountBytes)
	if err != nil || !bytes.Equal(digest, g.digest) {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	return nil
}

func (g *verifiedSupplyEffectGate) IsInterfaceNil() bool { return g == nil }

// executeVerifiedSupply uses the actual native writer with a verified exact
// body and current policy, inside its original journal. No unsigned terminal
// adapter or public native caller is installed. Until Q3 is reviewed even the
// terminal native execution candidate requires an authenticated origin-signed
// carrier; the class predicate above does not require or forbid that signature.
func (o *supplyNativeOperation) executeVerifiedSupply(operation *rollbackOperation, reader *setupLocalStateReader,
	header *HeaderTimeContext, input *vmcommon.ContractCallInput, b supplyActionBody, policies supplyActionPolicyReader,
	pa, sa supplyActionCertificate, resolve routeNativeResolver) (*vmcommon.VMOutput, error) {
	if o == nil || reader == nil || reader.current == nil || check.IfNil(policies) {
		return nil, errSupplyAccounting
	}
	codec := reader.current.current.codec
	maxAmountBytes := reader.records.maxAmountBytes
	digest, err := exactSupplyBody(codec, b, input, maxAmountBytes)
	if err != nil {
		return nil, err
	}
	gate := &verifiedSupplyEffectGate{b, digest, codec, maxAmountBytes}
	binding := supplyWriteBinding{token: b.token, cebHash: b.cebHash, epoch: b.epoch, actionNonce: b.actionNonce}
	return o.executeOwnedBound(operation, reader, header, input, gate, resolve, binding, b.class == supplyTerminalDecrease,
		func(view lifecycleReadView, local localSetupState, binding *supplyWriteBinding) error {
			if local.supply.accounting.nextSupplyNonce != b.actionNonce {
				return errSupplyAccounting
			}
			p, err := policies.ReadSupplyAction(header, cloneLifecycleReadView(view), bytes.Clone(digest))
			if err != nil {
				return err
			}
			if !bytes.Equal(p.digest, digest) || !p.nativeOriginSigned {
				return errSupplyAccounting
			}
			at, timeErr := header.Milliseconds()
			if timeErr != nil || certificateWindow(at, b.validFrom, b.validUntil, p.limits.lifetime) != nil {
				return keepNodeLocalFault(timeErr, errSupplyAccounting)
			}
			if err = checkSupplyActionPolicy(b, view, p); err != nil {
				return err
			}
			if err = verifySupplyActionCertificates(codec, reader.current.source, b, p, pa, sa); err != nil {
				return err
			}
			binding.cumulativeCap, binding.nonceCap, binding.leafVersion = p.cumulativeCap, p.nonceCap, p.leafVersion
			return nil
		})
}
