package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

// Test-scoped class, admission, canonical local projection and physical effect
// suppliers, not authority, carrier or native regulated token admission.
type sp253AdmittingHost struct {
	*qualGovernedActionHost
	admitted int
}

func (h *sp253AdmittingHost) ProposalAdmitted(id, digest, envelope []byte, retained uint64, admission []byte) (HeaderMilliseconds, HeaderMilliseconds, bool, error) {
	h.admitted++
	return h.Proposal(envelope, retained)
}

type sp253AppliedArmReader struct {
	key, projection, record []byte
	err                     error
}

func (r *sp253AppliedArmReader) IsInterfaceNil() bool { return r == nil }

func (r *sp253AppliedArmReader) ReadAppliedAdministrativeArm(key, projection, evidence []byte) ([]byte, error) {
	if !bytes.Equal(key, r.key) || !bytes.Equal(projection, r.projection) || !bytes.Equal(evidence, []byte("synthetic-canonical-proof")) {
		return nil, errAdministrativeTransfer
	}
	return bytes.Clone(r.record), r.err
}

type sp253CurrentReader struct {
	projection []byte
	facts      administrativeTransferCurrentFacts
	err        error
}

func (r *sp253CurrentReader) IsInterfaceNil() bool { return r == nil }

func (r *sp253CurrentReader) ReadAdministrativeTransferCurrent(projection []byte) (administrativeTransferCurrentFacts, error) {
	if !bytes.Equal(projection, r.projection) {
		return administrativeTransferCurrentFacts{}, errAdministrativeTransfer
	}
	return r.facts, r.err
}

func TestSP253NativeHostComposition(t *testing.T) {
	for _, outcome := range []string{"OPEN", "CONSUMED", "CLOSED_UNUSED"} {
		t.Run(outcome, func(t *testing.T) {
			meta := qualGovernedActionNew(t)
			subject := governedClassSubject{kind: governedSubjectToken, tokenAffecting: true}
			meta.g.subjects = map[string]governedClassSubject{administrativeTransferClass: subject}
			var err error
			meta.p.subject, err = meta.g.governedSubject(subject.kind, meta.p.token)
			require.NoError(t, err)
			meta.p.class = []byte(administrativeTransferClass)
			meta.h.arm = true
			c := &sp253ArmHost{qualGovernedActionHost: meta.h,
				binding: administrativeTransferBinding{source: sp253Address(1), destination: sp253Address(2), shard: 1, purpose: "synthetic-reviewed-purpose", authorizationClass: "HOLDER_RECOVERY"},
				bounds:  projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}}
			mc, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
			require.NoError(t, err)
			sc, err := sharding.NewMultiShardCoordinator(3, 1)
			require.NoError(t, err)
			admitting := &sp253AdmittingHost{qualGovernedActionHost: meta.h}
			host, err := newAdministrativeTransferMetaHost(admitting, c, c, mc)
			require.NoError(t, err)
			require.False(t, host.IsInterfaceNil())
			_, err = host.EmitAdministrativeTransfer(sourceGrantProjection{}, 1)
			require.Error(t, err)
			require.Error(t, host.FinalizeAdministrativeTransferUnused(sourceGrantProjection{}, nil))
			earlier := HeaderMilliseconds(7)
			c.earlier = &earlier
			_, boundCopy, err := host.AdministrativeTransferLifetime(nil)
			require.NoError(t, err)
			require.Equal(t, earlier, *boundCopy)
			require.NotSame(t, c.earlier, boundCopy)
			c.earlier = nil
			var absentMeta *administrativeTransferMetaHost
			require.True(t, absentMeta.IsInterfaceNil())
			_, err = newAdministrativeTransferMetaHost(meta.h, c, c, mc)
			require.Error(t, err)
			_, err = newAdministrativeTransferMetaHost(admitting, c, c, sc)
			require.Error(t, err)
			meta.g.host = host
			meta.initialize(t)
			id := meta.propose(t)
			require.Equal(t, 1, admitting.admitted)
			meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, 105)
			require.NoError(t, meta.g.authorize(meta.x, id, []byte("synthetic-full-authorize")))
			require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))

			_, key, raw, err := meta.g.load(id)
			require.NoError(t, err)
			source := qualSourceGrantNew(t)
			source.p = c.projection
			source.key, source.body, err = source.records.encode(source.p)
			require.NoError(t, err)
			source.host.key, source.host.projection = source.key, source.body
			source.context = qualGovernedContext(t, source.clock, 1, uint64(source.p.expiry-1))
			reader := &sp253AppliedArmReader{key: key, projection: source.body, record: raw}
			current := &sp253CurrentReader{projection: source.body, facts: administrativeTransferCurrentFacts{
				bindings: meta.p.bindings, token: source.p.token, source: c.binding.source, destination: c.binding.destination,
				purpose: c.binding.purpose, authorizationClass: c.binding.authorizationClass, plane: "NORMAL", lifecycle: "OPEN",
				allowedLifecycle: []string{"OPEN"}, sourceValuePresent: true, atesAbsent: true, destinationAccepted: true, supplyOrigin: sp253Address(0),
			}}
			h, err := newAdministrativeTransferSourceHost(source.records, meta.g.domain, subject, reader, c, current, sc)
			require.NoError(t, err)
			require.False(t, h.IsInterfaceNil())
			var absentSource *administrativeTransferSourceHost
			require.True(t, absentSource.IsInterfaceNil())
			_, err = newAdministrativeTransferSourceHost(source.records, nil, subject, reader, c, current, sc)
			require.Error(t, err)
			_, err = newAdministrativeTransferSourceHost(source.records, meta.g.domain, subject, nil, c, current, sc)
			require.Error(t, err)
			require.Error(t, h.ValidateConsume(source.body), "absence is not an OPEN grant")
			require.Error(t, h.VerifyUnused(source.body, "EXPIRED", nil))
			require.Error(t, h.VerifyUnused(source.body, "UNKNOWN", nil))
			require.Error(t, h.VerifyProjection(nil, nil))
			require.Error(t, h.ValidateConsume(nil))
			// Decoder input bounds and configuration mismatches are rejected;
			// these are isolated record-validation checks, not native proof inputs.
			require.Error(t, h.VerifyProjection(qualRecordFrame(nil, nil, nil, nil, make([]byte, 8), nil), nil))
			_, incomplete, err := source.records.encode(sourceGrantProjection{token: source.p.token, source: source.p.source, action: source.p.action, digest: source.p.digest, expiry: source.p.expiry, body: []byte("incomplete envelope")})
			require.NoError(t, err)
			require.Error(t, h.VerifyProjection(incomplete, nil))
			identity := h.identity
			h.identity = &governedActionRecords{codec: identity.codec, domain: identity.domain, subjects: map[string]governedClassSubject{}}
			require.Error(t, h.VerifyProjection(source.body, nil))
			h.identity = identity
			require.Error(t, h.VerifyProjection(source.body, nil))
			reader.err = errAdministrativeTransfer
			require.Error(t, h.VerifyProjection(source.body, []byte("synthetic-canonical-proof")))
			reader.err = nil
			reader.record = nil
			require.Error(t, h.VerifyProjection(source.body, []byte("synthetic-canonical-proof")))
			reader.record = raw
			// The exact record must carry a nonempty armed window and the
			// retained start must be within the approved proposal interval.
			fields, err := source.records.codec.unframe(raw, 7)
			require.NoError(t, err)
			for _, start := range []uint64{104, uint64(source.p.expiry)} {
				fields[4] = binary.BigEndian.AppendUint64(nil, start)
				reader.record, err = source.records.codec.frame(fields...)
				require.NoError(t, err)
				require.Error(t, h.VerifyProjection(source.body, []byte("synthetic-canonical-proof")))
			}
			reader.record = raw
			c.resolveErr = errAdministrativeTransfer
			_, err = host.FrozenAdministrativeTransfer(c.projection.body)
			require.Error(t, err)
			require.Error(t, h.VerifyProjection(source.body, []byte("synthetic-canonical-proof")))
			c.resolveErr = nil
			c.binding.shard = core.MetachainShardId
			_, err = host.FrozenAdministrativeTransfer(c.projection.body)
			require.Error(t, err)
			c.binding.shard = 1
			source.records.host = h
			require.NoError(t, source.records.install(source.context, source.p, []byte("synthetic-canonical-proof")))
			// Require all current necessary facts without weakening the
			// preexisting source owner's independent full validation.
			valid := current.facts
			for _, change := range []func(*administrativeTransferCurrentFacts){
				func(f *administrativeTransferCurrentFacts) { f.bindings = nil },
				func(f *administrativeTransferCurrentFacts) { f.plane = "FAIL_SAFE" },
				func(f *administrativeTransferCurrentFacts) {
					f.lifecycle = "REQUALIFYING"
					f.allowedLifecycle = []string{"REQUALIFYING"}
				},
				func(f *administrativeTransferCurrentFacts) { f.allowedLifecycle = nil },
				func(f *administrativeTransferCurrentFacts) { f.sourceValuePresent = false },
				func(f *administrativeTransferCurrentFacts) { f.atesAbsent = false },
				func(f *administrativeTransferCurrentFacts) { f.tokenAdminRestricted = true },
				func(f *administrativeTransferCurrentFacts) { f.sourceAdminRestricted = true },
				func(f *administrativeTransferCurrentFacts) { f.destinationAccepted = false },
				func(f *administrativeTransferCurrentFacts) {
					f.lifecycle = "WIND_DOWN"
					f.allowedLifecycle = []string{"WIND_DOWN"}
					f.supplyOrigin = f.source
				},
			} {
				current.facts = valid
				change(&current.facts)
				sp253DeniedSource(t, source, source.consume)
			}
			current.facts = valid
			current.err = errAdministrativeTransfer
			sp253DeniedSource(t, source, source.consume)
			current.err = nil
			// Recreate the native owner after an actual commit of OPEN. The
			// same canonical historical arm and exact retained identity are
			// still required; neither funding nor effect is recreated by time.
			oldReader, oldProof := sp253Witness(t, meta, source, 1)
			source.reopen(t, source.store)
			restored, err := newAdministrativeTransferSourceHost(source.records, meta.g.domain, subject, reader, c, current, sc)
			require.NoError(t, err)
			source.records.host = restored
			journal := source.store.JournalLen()
			require.NoError(t, source.records.install(source.context, source.p, []byte("synthetic-canonical-proof")))
			require.Equal(t, journal, source.store.JournalLen())
			switch outcome {
			case "CONSUMED":
				require.NoError(t, source.records.submitAdministrativeTransfer(source.context, sc, sp253Address(0), source.p.source, source.p.body, source.p, []byte("synthetic-canonical-proof")))
			case "CLOSED_UNUSED":
				source.context = qualGovernedContext(t, source.clock, 1, uint64(source.p.expiry))
				require.NoError(t, source.close("EXPIRED"))
			}
			convergence, proof := sp253Witness(t, meta, source, 1)
			meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, 200)
			fact, err := meta.g.observeAdministrativeTransferSource(meta.x, convergence, id, proof)
			require.NoError(t, err)
			require.Equal(t, outcome, fact.status)
			if outcome == "CLOSED_UNUSED" {
				require.NoError(t, meta.g.reconcileAdministrativeTransferUnused(meta.x, convergence, id, proof))
				require.Equal(t, 1, c.finalizes)
				meta.denied(t, func() error {
					_, err := meta.g.observeAdministrativeTransferSource(meta.x, oldReader, id, oldProof)
					return err
				})
			}
		})
	}
}
