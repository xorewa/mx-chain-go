package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// The shared test-support builders for a REGISTRATION
// (testscommon/drwaBuilders/registration.go: plain data, the independent
// grammar, no product import) give, for the same inputs, exactly the bytes of
// this package's own fixtures - the creation profile and body with the
// property commitment, the two authority certificates, the independent
// approval, their signed envelopes and the certificate frame - and the
// registering call built from them alone is accepted by the world's real
// processor. They exist so that a test of another package (the factory's)
// can prepare a registration; a drift between the two grammars fails here.
//
// The fixtures compared with are those of the earlier rows, unchanged:
// qualR3Message, qualA38Message, qualA38Envelope and the world's creation
// body and profile.
func TestQualSP238RegistrationBuildersEqualThisPackagesFixtures(t *testing.T) {
	hash := drwaBuilders.Hash(qualA38Hash)
	r := sp238RegistrationNew(t, 1000, nil)
	ctx := r.ctx
	set := func(fixture registrationApprovalAuthority, purpose string) drwaBuilders.Set {
		return drwaBuilders.Set{Role: fixture.role, Scope: fixture.scope, ID: fixture.setID, Version: fixture.version, Body: fixture.body,
			BodyHash: fixture.bodyHash, Keys: r.keys[purpose]}
	}

	// The creation profile, the creation body, the property commitment.
	profile := qualA38Split(ctx.profile)
	require.Len(t, profile, 14)
	var flags [10]byte
	for i := range flags {
		require.Len(t, profile[4+i], 1)
		flags[i] = profile[4+i][0]
	}
	require.Equal(t, ctx.profile, drwaBuilders.CreationProfile(profile[1], profile[2], profile[3], flags))
	creation := qualA38Split(r.creation)
	require.Len(t, creation, 6)
	decimals := binary.BigEndian.Uint32(creation[5])
	require.Equal(t, creation[2], qualA38Hash(ctx.profile))
	require.Equal(t, r.creation, drwaBuilders.CreationBody(creation[1], qualA38Hash(ctx.profile), creation[3], creation[4], decimals))
	require.Equal(t, qualA38Split(ctx.intentBody)[8], drwaBuilders.CreationProperties(hash, creation[2], decimals))

	// The three messages, for the window the world signs.
	registration := drwaBuilders.Registration{Network: ctx.network, ScopeOwner: ctx.scopeOwner, Programme: ctx.programme, Issuer: ctx.issuer,
		IntentID: ctx.intentID, IntentDigest: ctx.intentHash, CreationDigest: qualA38Hash(r.creation),
		Admission: set(ctx.admission, "REGISTER_TOKEN_ADMISSION"), PA: set(ctx.pa, "PROGRAM_ADMINISTRATION"),
		Independent: set(ctx.independent, "REGISTER_TOKEN")}
	own := func(message []byte) []byte {
		// The world's signer puts its creation digest into the fixture
		// message (field 8 of both forms) before signing.
		fields := qualA38Split(message)
		fields[8] = qualA38Hash(r.creation)
		return qualRecordFrame(fields...)
	}
	admission := registration.AuthorityCertificate(hash, "REGISTER_TOKEN_ADMISSION", 950, 1040)
	possession := registration.AuthorityCertificate(hash, "PROGRAM_ADMINISTRATION", 950, 1040)
	approval := registration.Approval(hash, 950, 1040)
	require.Equal(t, own(qualR3Message(ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040)), admission)
	require.Equal(t, own(qualR3Message(ctx, "PROGRAM_ADMINISTRATION", 950, 1040)), possession)
	require.Equal(t, own(qualA38Message(t, ctx, 950, 1040)), approval)

	// The signed envelopes (ed25519 is deterministic) and the frame.
	signed := func(message []byte, purpose string) []byte {
		return drwaBuilders.Envelope(hash, message, r.keys[purpose], 0, 2, 4)
	}
	require.Equal(t, r.certificates.admission, signed(admission, "REGISTER_TOKEN_ADMISSION"))
	require.Equal(t, r.certificates.possession, signed(possession, "PROGRAM_ADMINISTRATION"))
	require.Equal(t, r.certificates.independent, signed(approval, "REGISTER_TOKEN"))
	frame := drwaBuilders.CertificateFrame(signed(admission, "REGISTER_TOKEN_ADMISSION"), signed(possession, "PROGRAM_ADMINISTRATION"),
		signed(approval, "REGISTER_TOKEN"))
	require.Equal(t, qualRecordFrame(r.certificates.admission, r.certificates.possession, r.certificates.independent), frame)
	require.Contains(t, string(r.w.tx.Data), hexEncode(frame), "the world's transaction carries exactly this frame")
}

// The same for the three proofs of a bootstrap intent's own transaction: the
// builders' admission certificate, possession proof and authority
// certificate, signed, equal the world's own (the earlier rows' literal
// messages rebound to the world's intent, and qualA126Message), and their
// frame is the bundle the world's accepted intent transaction carries.
func TestQualSP238IntentProofBuildersEqualThisPackagesFixtures(t *testing.T) {
	hash := drwaBuilders.Hash(qualA38Hash)
	r := sp238IntentNew(t, 0, nil)
	ctx := r.ctx
	set := func(fixture registrationApprovalAuthority, purpose string) drwaBuilders.Set {
		return drwaBuilders.Set{Role: fixture.role, Scope: fixture.scope, ID: fixture.setID, Version: fixture.version, Body: fixture.body,
			BodyHash: fixture.bodyHash, Keys: r.keys[purpose]}
	}
	intent := qualA38Split(ctx.intentBody)
	proofs := drwaBuilders.IntentProofs{Network: ctx.network, ScopeOwner: ctx.scopeOwner, Programme: ctx.programme, Issuer: ctx.issuer,
		IntentID: ctx.intentID, IntentDigest: ctx.intentHash, Decision: intent[10], SetHashes: qualA38Split(intent[12])}
	require.Equal(t, qualA38Hash(qualRecordFrame(intent[10], intent[12])), proofs.Commitment(hash))

	admission, possession, independent := r.intentProofs(950, 1040)
	sign := func(message []byte, purpose string) []byte {
		return drwaBuilders.Envelope(hash, message, r.keys[purpose], 0, 2, 4)
	}
	built := [][]byte{
		sign(proofs.AdmissionCertificate(hash, set(ctx.admission, "REGISTER_TOKEN_ADMISSION"), 950, 1040), "REGISTER_TOKEN_ADMISSION"),
		sign(proofs.Possession(hash, set(ctx.pa, "PROGRAM_ADMINISTRATION"), 950, 1040), "PROGRAM_ADMINISTRATION"),
		sign(proofs.AuthorityCertificate(hash, set(ctx.independent, "REGISTER_TOKEN"), 950, 1040), "REGISTER_TOKEN"),
	}
	require.Equal(t, qualA38Split(admission)[0], qualA38Split(built[0])[0], "the admission certificate's message")
	require.Equal(t, admission, built[0])
	require.Equal(t, qualA38Split(possession)[0], qualA38Split(built[1])[0], "the possession proof's message")
	require.Equal(t, possession, built[1])
	require.Equal(t, qualA126Message(t, ctx, 950, 1040), qualA38Split(built[2])[0], "the authority certificate's message")
	require.Equal(t, independent, built[2])
	require.Contains(t, string(r.w.tx.Data), hexEncode(drwaBuilders.Frame(built...)), "the world's intent transaction carries exactly this bundle")
}
