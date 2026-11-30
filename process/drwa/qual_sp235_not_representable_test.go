package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-35, prototype item 19: "an attempt to create nonce-local policy/lifecycle
// divergence is rejected/not representable". Every DRWA record of a token is
// keyed by the plain token identifier; the only way to address one nonce would
// be an identifier that carries the nonce. Each owner that writes or reads such
// a record refuses that identifier before any state changes. The places are
// named in the cases.

// sp235Qualified are the forms in which an identifier could carry a nonce: the
// collection-and-nonce form the native logs and the single-item freeze and wipe
// use, the public hexadecimal form, and plain concatenations.
func sp235Qualified(token []byte) map[string][]byte {
	return map[string][]byte{
		"identifier and one nonce byte":         append(bytes.Clone(token), 1),
		"identifier and an eight-byte nonce":    append(bytes.Clone(token), 0, 0, 0, 0, 0, 0, 0, 1),
		"identifier, dash and hexadecimal":      append(bytes.Clone(token), "-01"...),
		"identifier and a zero byte":            append(bytes.Clone(token), 0),
		"identifier, dash and the nonce byte":   append(bytes.Clone(token), '-', 1),
		"identifier with a longer random part":  append(bytes.Clone(token), "01"...),
		"identifier and a separator with nonce": append(bytes.Clone(token), "@01"...),
	}
}

func TestQualSP235NonceQualifiedIdentifierIsNotATokenIdentifier(t *testing.T) {
	require.True(t, vmcommon.ValidateToken([]byte("TOKEN-abcdef")))
	for name, id := range sp235Qualified([]byte("TOKEN-abcdef")) {
		require.False(t, vmcommon.ValidateToken(id), name)
	}
}

// The supply and position records and the current CEB and lifecycle of the
// protected supply and transfer routes.
func TestQualSP235NonceQualifiedBindingIsRefusedOnTheSupplyAndTransferRoutes(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			w.applied(w.create([]byte{1}))
			plain := bytes.Clone(w.token)
			for name, id := range sp235Qualified(plain) {
				for _, prefix := range []string{supplyStatePrefix, positionTrackingPrefix} {
					_, err := w.reader.records.outerKey(prefix, id)
					require.ErrorIs(t, err, errSupplyPositionRecord, name)
				}
				_, err := w.reader.records.nonceKey(id, family, 1)
				require.ErrorIs(t, err, errRootLeafRecord, name)
				_, err = w.reader.records.positionKey(id, family, 1, w.origin)
				require.ErrorIs(t, err, errRootLeafRecord, name)

				// The binding of the route names the qualified identifier: the
				// current-lifecycle reader refuses it before it reads any record.
				w.token = id
				burn := w.burn([]byte{1}, []byte{1})
				burn.Arguments[0] = plain
				move := w.transferInput(w.holder(), sp235Leg{1, 1})
				move.Arguments[2] = plain
				w.token = plain
				bound := func(invoke func() error) func() error {
					return func() error {
						w.token = id
						defer func() { w.token = plain }()
						return invoke()
					}
				}
				err = w.unchanged(name, bound(func() error { return w.supplyAt(burn) }))
				require.ErrorIs(t, err, errCurrentLifecycle, name)
				err = w.unchanged(name, bound(func() error { return w.move(move) }))
				require.ErrorIs(t, err, errCurrentLifecycle, name)

				// The native call names the qualified identifier under the plain
				// binding: the native probe finds no such token.
				qualified := w.burn([]byte{1}, []byte{1})
				qualified.Arguments[0] = id
				_ = w.unchanged(name, func() error { return w.supplyAt(qualified) })
				leg := w.transferInput(w.holder(), sp235Leg{1, 1})
				leg.Arguments[2] = id
				_ = w.unchanged(name, func() error { return w.move(leg) })
			}
			// The plain identifier is admitted with the same inputs.
			require.NoError(t, w.move(w.transferInput(w.holder(), sp235Leg{1, 1})))
		})
	}
}

// The origin owners of the metachain: admin effects (SP2-32), burn-for-all
// readiness (SP2-33), type materialization (SP2-34), and the convergence phase
// and its carried binding (SP2-23).
func TestQualSP235NonceQualifiedIdentifierIsRefusedByTheOriginOwners(t *testing.T) {
	w := sp233New(t, true)
	materialization, err := NewTypeMaterialization(w.effects, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag))
	require.NoError(t, err)
	convergence := qualConvergenceNew(t, 3)
	governed := qualGovernedActionNew(t)
	_, err = decodeConvergenceBinding(convergence.records.codec, convergence.binding)
	require.NoError(t, err, "the fixture's binding of the plain identifier decodes")
	_, _, err = convergence.records.encode(convergence.tr)
	require.NoError(t, err)

	consent := qualRegistrationStore(t, 0)
	marker, err := membershipKey([]byte(sp232Token))
	require.NoError(t, err)
	qualRecordPut(t, consent, marker, []byte{1})
	programmes := &sp235Programmes{}

	for name, id := range sp235Qualified([]byte(sp232Token)) {
		grant := w.grant(1, core.ESDTRoleNFTBurn)
		grant.TokenID = id
		w.denied(name+": admin effect", func() error { _, _, e := w.effects.Open(&vmcommon.VMOutput{}, grant, 100000); return e })

		readiness := w.request(core.SemiFungibleESDT)
		readiness.TokenID = id
		w.denied(name+": burn-for-all readiness", func() error {
			_, e := w.readiness.Open(&vmcommon.VMOutput{}, readiness, 100000)
			return e
		})
		w.denied(name+": type materialization", func() error {
			_, _, e := materialization.Open(&vmcommon.VMOutput{}, TypeMaterializationRequest{TokenID: id, Family: []byte(core.MetaESDT),
				Origin: w.hash("origin"), Binding: "CURRENT_CEB", Epoch: 2}, 100000)
			return e
		})

		transition := convergence.tr
		transition.token = id
		_, _, err = convergence.records.encode(transition)
		require.ErrorIs(t, err, errConvergence, name)
		carried := qualRecordFrame([]byte("CEB_CURRENTIZATION"), transition.action, transition.digest, []byte("CURRENT_ACK"), id,
			[]byte{0, 0, 0, 0, 0, 0, 0, 7}, transition.target, transition.dependencies, transition.requiredSet,
			qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2}))
		_, err = decodeConvergenceBinding(convergence.records.codec, carried)
		require.ErrorIs(t, err, errConvergence, name+": a binding carried by a leg")

		_, err = governed.g.prepareInitialization(governed.p.subject, governed.p.class, id)
		require.ErrorIs(t, err, errGovernedActionRecord, name)

		// Privileged consent takes its token from the call's arguments with a
		// length bound only; the membership marker, written for plain
		// identifiers alone, refuses the qualified one before the programme
		// reference is asked.
		asked := programmes.asked
		require.ErrorIs(t, checkPrivilegedConsentReference(consent, programmes, id, []byte("programme")), ErrPrivilegedConsent, name)
		require.Equal(t, asked, programmes.asked, name)
	}
	require.NoError(t, checkPrivilegedConsentReference(consent, programmes, []byte(sp232Token), []byte("programme")))
	require.Equal(t, 1, programmes.asked)
	_, err = governed.g.prepareInitialization(governed.p.subject, governed.p.class, governed.p.token)
	require.NoError(t, err)
}

type sp235Programmes struct{ asked int }

func (p *sp235Programmes) AdmittedProgram([]byte) ([]byte, error) {
	p.asked++
	return []byte("programme"), nil
}
func (p *sp235Programmes) IsInterfaceNil() bool { return p == nil }

// Further owners that take a token identifier: the registry delta and its marker, the registry carrier's redrive, the
// source grant, the lifecycle seal's origin, the
// readiness record and the transfer authorization. Each refuses before it reads or writes a record.
func TestQualSP235NonceQualifiedIdentifierIsRefusedByTheRecordOwners(t *testing.T) {
	grants := qualSourceGrantNew(t)
	seals := sp237New(t)
	w := sp233New(t, true)
	plain := []byte(sp232Token)
	account, err := w.shards[1].store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system := account.(vmcommon.UserAccountHandler)

	cases := func(token, seal []byte) map[string]func() error {
		return map[string]func() error{
			"registry: the delta to the shards": func() error { return emitRegistryDelta(&vmcommon.VMOutput{}, token, 1, 3, 100, 0) },
			"registry: the shard marker":        func() error { _, e := shardRegistryMarker(system, token); return e },
			"registry: the redrive of a delta": func() error {
				_, e := w.funding.RedriveRegistryDelta(&vmcommon.VMOutput{}, token, 1, 0, 3, 100000)
				return e
			},
			"source grant": func() error {
				projection := grants.p
				projection.token = token
				_, _, e := grants.records.encode(projection)
				return e
			},
			"lifecycle seal: the origin's record of the token": func() error {
				_, _, _, _, _, _, e := seals.origin.SetupPhaseCoordinates(seal, "SETUP_READY_ACK")
				return e
			},
			"burn-for-all readiness: the record": func() error { _, e := w.readiness.load(token); return e },
			"transfer authorization": func() error {
				authorization := qualSP278Transfer()
				authorization.token = token
				if !authorization.valid() {
					return errSupplyAccounting
				}
				return nil
			},
		}
	}
	// With the plain identifier no case returns one of the identifier
	// refusals: the validation is the only thing the qualified forms change.
	// (The seal world has its own token.)
	refusedForIdentifier := []error{ErrInvalidRegistryDelta, errSourceGrant, ErrLifecycleSeal,
		ErrInvalidBurnForAllReadiness, errSupplyAccounting}
	identifierRefusal := func(err error) bool {
		for _, sentinel := range refusedForIdentifier {
			if errors.Is(err, sentinel) {
				return true
			}
		}
		return false
	}
	for label, run := range cases(plain, []byte(sp237Token)) {
		require.False(t, identifierRefusal(run()), "plain identifier: %s: %v", label, run())
	}
	sealForms := sp235Qualified([]byte(sp237Token))
	for name, qualified := range sp235Qualified(plain) {
		for label, run := range cases(qualified, sealForms[name]) {
			err := run()
			require.True(t, identifierRefusal(err), "%s: %s: %v", name, label, err)
		}
	}
}
