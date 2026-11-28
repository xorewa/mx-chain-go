package drwa

import (
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// PrivilegedStage names one E.14.3 stage or account case at which privileged
// account facts are consumed. The values are internal identifiers, not a wire
// or storage encoding.
type PrivilegedStage uint8

const (
	// PrivilegedStageGenesisAdmission is genesis CEB admission of a privileged binding.
	PrivilegedStageGenesisAdmission PrivilegedStage = iota + 1
	// PrivilegedStageRequalificationPreparation accepts a prepared configuration.
	PrivilegedStageRequalificationPreparation
	// PrivilegedStageCurrentization promotes the target configuration.
	PrivilegedStageCurrentization
	// PrivilegedStageSetupSealing is readiness evidence before sealing.
	PrivilegedStageSetupSealing
	// PrivilegedStageRoleEffect is a protected role grant or revoke effect.
	PrivilegedStageRoleEffect
	// PrivilegedStageRoleConsumingExecution is ordinary supply and other role-consuming operations.
	PrivilegedStageRoleConsumingExecution
	// PrivilegedStageTerminalException is an exact terminal exception route.
	PrivilegedStageTerminalException
)

// privilegedPredicate is one independently established fact of E.14.2/E.14.4.
type privilegedPredicate uint8

const (
	// predKeyControl: proof of control of the bound key, separate from account state.
	predKeyControl privilegedPredicate = 1 << iota
	// predAccountSuitability: no contract code and the exact consent record,
	// authenticated together at one independently selected canonical result.
	predAccountSuitability
	// predGovernance: the governance authorization required for the action.
	predGovernance
	// predFixedTarget: the persisted action/target/plan equals the stage context.
	predFixedTarget
)

// privilegedStageRule is one row of the E.14.5 predicate-to-stage matrix.
// consumer names the row that owns the stage and must call the gate at its
// actual locus; until that row installs it, the stage is refused.
type privilegedStageRule struct {
	required privilegedPredicate
	consumer string
}

// privilegedStageMatrix is the E.14.5 predicate-to-stage matrix for the
// E.14.3 stages. Guardian state is never a predicate (GU-01, E.14.3 last row).
// Account suitability is always read again at the stage's own selected
// canonical result; a success at one stage is not reused at another (E.14.6,
// "a later ACK cannot satisfy an earlier unmet prerequisite"). The exact
// terminal exceptions keep their own route conditions and are not admitted
// through this gate (E.14.3 "Exact terminal exceptions").
var privilegedStageMatrix = map[PrivilegedStage]privilegedStageRule{
	PrivilegedStageGenesisAdmission:           {predKeyControl | predAccountSuitability | predGovernance, "SP2-38"},
	PrivilegedStageRequalificationPreparation: {predKeyControl | predAccountSuitability | predGovernance | predFixedTarget, "SP2-52"},
	PrivilegedStageCurrentization:             {predKeyControl | predAccountSuitability | predGovernance | predFixedTarget, "SP2-52"},
	PrivilegedStageSetupSealing:               {predAccountSuitability | predGovernance, "SP2-37"},
	PrivilegedStageRoleEffect:                 {predAccountSuitability | predGovernance, "SP2-32"},
	PrivilegedStageRoleConsumingExecution:     {predAccountSuitability | predGovernance, "SP2-49"},
}

var (
	// ErrPrivilegedStageUnknown refuses a stage outside the matrix.
	ErrPrivilegedStageUnknown = errors.New("privileged stage is not in the predicate-to-stage matrix")
	// ErrPrivilegedStageNotInstalled refuses a stage whose consumer row has not
	// supplied its producers; no fact is read and no state changes.
	ErrPrivilegedStageNotInstalled = errors.New("privileged stage consumer is not installed")
	// ErrPrivilegedTerminalException refuses routing an exact terminal exception
	// through the ordinary privileged gate; the exception route decides it.
	ErrPrivilegedTerminalException = errors.New("terminal exception is decided by its own route, not the privileged gate")
)

// PrivilegedKeyControlVerifier is supplied by the consuming stage owner. It
// proves control of the key bound for the exact stage and scope, separately
// from account-state evidence. It must not accept account state as key proof.
type PrivilegedKeyControlVerifier interface {
	VerifyKeyControl(stage PrivilegedStage, scope PrivilegedConsentScope, proof []byte) error
	IsInterfaceNil() bool
}

// PrivilegedGovernanceAuthorizer is supplied by the consuming stage owner. It
// establishes the governance authorization for the action at that stage;
// neither a key proof nor account evidence substitutes for it (E.14.2).
type PrivilegedGovernanceAuthorizer interface {
	AuthorizePrivileged(stage PrivilegedStage, scope PrivilegedConsentScope) error
	IsInterfaceNil() bool
}

// PrivilegedStageProducers are the producers a consumer row installs for its
// stage. KeyControl is required only where the matrix requires predKeyControl.
type PrivilegedStageProducers struct {
	KeyControl PrivilegedKeyControlVerifier
	Governance PrivilegedGovernanceAuthorizer
}

// privilegedStageRequest carries the inputs of one admission instant. The
// selection and identities come from the consuming owner's admitted context,
// never from the witness (see privilegedAdmissionSelection).
type privilegedStageRequest struct {
	instant         privilegedAdmissionSelection
	fixed, selected privilegedFixedTargetIdentity
	keyProof        []byte
	witness         canonicalResultWitness
	eoaProof        [][]byte
	byteLimit       int
}

// privilegedStageGate is this row's implementation of the matrix. It reads
// and never writes: a refusal or success leaves no DRWA state.
type privilegedStageGate struct {
	consent   *PrivilegedConsentCandidate
	reader    *canonicalResultReader
	producers map[PrivilegedStage]PrivilegedStageProducers
}

func newPrivilegedStageGate(consent *PrivilegedConsentCandidate, reader *canonicalResultReader,
	producers map[PrivilegedStage]PrivilegedStageProducers) (*privilegedStageGate, error) {
	if consent == nil || reader == nil {
		return nil, ErrPrivilegedConsent
	}
	installed := make(map[PrivilegedStage]PrivilegedStageProducers, len(producers))
	for stage, p := range producers {
		rule, ok := privilegedStageMatrix[stage]
		if !ok {
			return nil, fmt.Errorf("%w: %d", ErrPrivilegedStageUnknown, stage)
		}
		if check.IfNil(p.Governance) || (rule.required&predKeyControl != 0 && check.IfNil(p.KeyControl)) {
			return nil, fmt.Errorf("%w: incomplete producers for %s", ErrPrivilegedStageNotInstalled, rule.consumer)
		}
		installed[stage] = p
	}
	return &privilegedStageGate{consent: consent, reader: reader, producers: installed}, nil
}

// admit establishes every predicate the matrix requires for stage at this
// instant. Each predicate is checked independently; none implies another.
func (g *privilegedStageGate) admit(stage PrivilegedStage, req privilegedStageRequest) error {
	if stage == PrivilegedStageTerminalException {
		return ErrPrivilegedTerminalException
	}
	rule, ok := privilegedStageMatrix[stage]
	if !ok {
		return fmt.Errorf("%w: %d", ErrPrivilegedStageUnknown, stage)
	}
	p, installed := g.producers[stage]
	if !installed {
		return fmt.Errorf("%w: %s", ErrPrivilegedStageNotInstalled, rule.consumer)
	}
	scope := req.instant.scope
	if err := p.Governance.AuthorizePrivileged(stage, scope); err != nil {
		return err
	}
	if rule.required&predKeyControl != 0 {
		if err := p.KeyControl.VerifyKeyControl(stage, scope, req.keyProof); err != nil {
			return err
		}
	}
	if rule.required&predFixedTarget != 0 {
		return g.consent.readFixedTargetCanonicalEvidence(g.reader, req.fixed, req.selected,
			req.instant, req.witness, req.eoaProof, req.byteLimit)
	}
	return g.consent.readCanonicalEvidence(g.reader, req.instant.committedB, req.instant.consumer,
		req.instant.producer, req.instant.origin, scope, req.witness, req.eoaProof, req.byteLimit)
}
