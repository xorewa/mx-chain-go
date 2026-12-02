package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// privilegedStageCurrentReader is the missing stage-owner binding, not a
// witness parser. The owner must read the persisted action and independently
// selected canonical result at the executing native context. The selection
// cannot be derived from the submitted account proof.
type privilegedStageCurrentReader interface {
	ReadPrivilegedStageCurrent(PrivilegedStage, *HeaderTimeContext) (privilegedStageCurrent, error)
	IsInterfaceNil() bool
}

type privilegedStageCurrent struct {
	stage           PrivilegedStage
	context         *HeaderTimeContext
	instant         privilegedAdmissionSelection
	fixed, selected privilegedFixedTargetIdentity
}

// privilegedStageCurrentDriver is the independent native authorization
// producer. Its owner must establish the admitted action, purpose and delay
// (using verifyScopedAuthorityAt for adopted scoped actions), at the exact
// context and fixed identity read above. Account evidence is not a driver.
type privilegedStageCurrentDriver interface {
	AuthorizePrivilegedStageCurrent(privilegedStageCurrent) error
	IsInterfaceNil() bool
}

func samePrivilegedScope(a, b PrivilegedConsentScope) bool {
	return bytes.Equal(a.Domain, b.Domain) && bytes.Equal(a.Token, b.Token) &&
		bytes.Equal(a.Program, b.Program) && bytes.Equal(a.Target, b.Target) &&
		bytes.Equal(a.Roles, b.Roles) && bytes.Equal(a.Address, b.Address)
}

// privilegedStageEvidence contains only the claimed scope and proof material.
// Neither a canonical selection nor a persisted action can be supplied here.
type privilegedStageEvidence struct {
	scope     PrivilegedConsentScope
	keyProof  []byte
	witness   canonicalResultWitness
	eoaProof  [][]byte
	byteLimit int
}

// admitCurrent is the read-only stage-owner integration boundary. The caller
// must hold its original native transition/rollback boundary through the
// actual effect. No receipt is cached and no temporal window is invented
// here. Until the named producer rows supply their native readers this is
// not a production installation or cross-shard simultaneity proof.
func (g *privilegedStageGate) admitCurrent(stage PrivilegedStage, source HeaderTimeSource,
	context *HeaderTimeContext, reader privilegedStageCurrentReader, driver privilegedStageCurrentDriver,
	evidence privilegedStageEvidence) error {
	if stage == PrivilegedStageTerminalException {
		return ErrPrivilegedTerminalException
	}
	if _, ok := privilegedStageMatrix[stage]; !ok {
		return ErrPrivilegedStageUnknown
	}
	if _, ok := g.producers[stage]; !ok || check.IfNil(reader) || check.IfNil(driver) {
		return ErrPrivilegedStageNotInstalled
	}
	_, err := withHeaderTime(source, context, func() (*vmcommon.VMOutput, error) {
		current, err := reader.ReadPrivilegedStageCurrent(stage, context)
		if err != nil {
			return nil, err
		}
		_, locus := context.HeaderIdentity()
		if current.stage != stage || current.context != context ||
			current.instant.consumer != locus || !samePrivilegedScope(current.instant.scope, evidence.scope) {
			return nil, ErrPrivilegedConsent
		}
		if privilegedStageMatrix[stage].required&predFixedTarget != 0 {
			if err = checkPrivilegedFixedTarget(current.fixed, current.selected, current.instant.scope); err != nil {
				return nil, err
			}
		}
		if err = driver.AuthorizePrivilegedStageCurrent(current); err != nil {
			return nil, err
		}
		// Only the owner's readback chooses the result and fixed identity.
		return nil, g.admit(stage, privilegedStageRequest{instant: current.instant, fixed: current.fixed,
			selected: current.selected, keyProof: evidence.keyProof, witness: evidence.witness,
			eoaProof: evidence.eoaProof, byteLimit: evidence.byteLimit})
	})
	return err
}
