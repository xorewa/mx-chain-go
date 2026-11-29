package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// The shared test-support builders (testscommon/drwaBuilders: plain data, an
// independent grammar, no product import) give, for the same inputs, exactly
// the bytes of this package's own fixtures — field by field and byte for
// byte: the keys, the frame, the authority set bodies and their hashes, the
// bootstrap intent with its digest and identifier, the three activation
// certificates, the installation record, the dependency commitment, the
// scoped-admission head, version and decision records with their identities,
// and the genesis CEB body against the product's own encoder. A drift
// between the two grammars fails here, at its cause.
func TestQualSP238SharedBuildersEqualThisPackagesFixtures(t *testing.T) {
	hash := drwaBuilders.Hash(qualA38Hash)

	// The frame and the keys.
	for _, fields := range [][][]byte{nil, {nil}, {[]byte("a")}, {nil, []byte("b"), make([]byte, 300)}} {
		require.Equal(t, qualRecordFrame(fields...), drwaBuilders.Frame(fields...))
	}
	for kind := byte(0); kind < 3; kind++ {
		public, private := qualA38Keys(kind)
		sharedPublic, sharedPrivate := drwaBuilders.Keys(kind)
		require.Equal(t, public, sharedPublic)
		require.Equal(t, private, sharedPrivate)
	}

	// The world every later fixture is built on.
	a := sp238ActivationNew(t, nil)
	ctx := a.w.ctx

	// The authority set bodies and hashes.
	set := func(fixture *registrationApprovalAuthority, purpose string) drwaBuilders.Set {
		fields := qualA38Split(fixture.body)
		require.Len(t, fields, 9)
		require.Empty(t, fields[7])
		require.Empty(t, fields[8])
		scope := qualA38Split(fields[6])
		require.Len(t, scope, 3)
		body := drwaBuilders.SetBody(fields[1], binary.BigEndian.Uint64(fields[2]), binary.BigEndian.Uint64(fields[4]), qualA38Split(fields[5]),
			scope[0], scope[1], scope[2])
		require.Equal(t, fixture.body, body, purpose)
		require.Equal(t, fixture.bodyHash, drwaBuilders.SetHash(hash, body), purpose)
		return drwaBuilders.Set{Role: fixture.role, Scope: fixture.scope, ID: fixture.setID, Version: fixture.version, Body: body,
			BodyHash: fixture.bodyHash, Keys: a.w.keys[purpose]}
	}
	sets := [3]drwaBuilders.Set{set(&ctx.admission, "REGISTER_TOKEN_ADMISSION"), set(&ctx.pa, "PROGRAM_ADMINISTRATION"), set(&ctx.independent, "REGISTER_TOKEN")}

	// The bootstrap intent.
	f := qualA38Split(ctx.intentBody)
	require.Len(t, f, 16)
	intent := drwaBuilders.Intent{Network: f[0], Issuer: f[1], Programme: f[2], Nonce: f[3], Family: f[4], CreationProfile: f[5],
		NameCommitment: f[6], TickerCommitment: f[7], PropertyCommitment: f[8], PublicSchema: f[9], Decision: f[10],
		SetBodies: qualA38Split(f[11]), SetHashes: qualA38Split(f[12]), ClosurePlan: f[13], NetworkProfile: f[14],
		Expiry: binary.BigEndian.Uint64(f[15])}
	require.Equal(t, ctx.intentBody, intent.Body())
	digest := drwaBuilders.IntentDigest(hash, intent.Body())
	require.Equal(t, ctx.intentHash, digest)
	require.Equal(t, ctx.intentID, drwaBuilders.IntentID(hash, intent.Network, intent.Issuer, intent.Programme, intent.Nonce, digest))

	// The three activation certificates and their frame.
	s := a.signed()
	signed := drwaBuilders.Signed{Domain: s.domain, Scope: s.scope, Token: s.token, IntentID: s.intentID, Commitment: s.commitment,
		GenesisHash: s.genesisHash, NotBefore: s.notBefore, Until: s.until}
	var certificates [][]byte
	for slot := 0; slot < 3; slot++ {
		shared := drwaBuilders.ActivationCertificate(hash, slot, sets[slot], signed, a.predecessorVersion, a.predecessor)
		require.Equal(t, a.certificate(slot, s), shared, "slot %d", slot)
		require.Equal(t, a.certificate(slot, s, 1, 3), drwaBuilders.ActivationCertificate(hash, slot, sets[slot], signed, a.predecessorVersion, a.predecessor, 1, 3))
		certificates = append(certificates, shared)
	}
	require.Equal(t, a.frame(s), drwaBuilders.Frame(certificates...))
	// The product verifies the shared builders' certificates.
	_, err := a.verify(a.host(), a.token, a.w.x.id, a.ceb.raw, drwaBuilders.Frame(certificates...))
	require.NoError(t, err)

	// The signed envelope and the installation message of a set.
	message := []byte("a message")
	require.Equal(t, qualA38Envelope(message, a.w.keys["PROGRAM_ADMINISTRATION"], 0, 2, 4), drwaBuilders.Envelope(hash, message, sets[1].Keys, 0, 2, 4))
	installation := sp238InstallationNew(t)
	for i, purpose := range []string{"REGISTER_TOKEN_ADMISSION", "PROGRAM_ADMINISTRATION"} {
		fixture := installation.sets[i]
		plain := drwaBuilders.Set{Role: fixture.role, ID: fixture.setID, Version: fixture.version, BodyHash: fixture.bodyHash, Keys: installation.keys[i]}
		shared := drwaBuilders.InstallationMessage([]byte(sp238Domain), installation.token, installation.ctx.intentID, installation.ctx.intentHash, plain, 950, 1040)
		require.Equal(t, installation.message(i, installation.token, 950, 1040), shared, purpose)
		require.Equal(t, installation.proof(i), drwaBuilders.Envelope(hash, shared, plain.Keys, 0, 2, 4), purpose)
	}

	// The installation record and the dependency commitment.
	require.Equal(t, a.installation(&ctx.admission, &ctx.pa), drwaBuilders.Installation(hash, sets[0], sets[1]))
	references := a.ceb.body.references()
	shared := make([]drwaBuilders.Reference, len(references))
	for i, r := range references {
		shared[i] = drwaBuilders.Reference{Kind: r.Kind, ID: r.ID, Version: r.Version, Hash: r.Hash}
	}
	expected, err := LocalDependencyCommitment(a.w.x.codec.codec.hasher, references)
	require.NoError(t, err)
	require.Equal(t, expected, drwaBuilders.DependencyCommitment(hash, shared...))

	// The scoped-admission records the fixture plants: the admission head and
	// its version, the independent head and its version, the decision.
	x := a.w.x.state
	domain := x.records.domain
	require.Equal(t, x.scope, drwaBuilders.Scope(domain, x.d.owner, x.d.program))
	item := func(key []byte) []byte {
		account, loadErr := x.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		value, _, readErr := account.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, readErr)
		require.NotEmpty(t, value)
		return value
	}
	var admissionVersion []byte
	for purpose, body := range map[string][]byte{"REGISTER_TOKEN_ADMISSION": ctx.admission.body, "REGISTER_TOKEN": ctx.independent.body} {
		head, headRecord, version, versionRecord := drwaBuilders.PurposeHead(hash, domain, x.scope, purpose, nil, body)
		require.Equal(t, qualScopedHash("SCOPE", x.scope, []byte(purpose)), head, purpose)
		require.Equal(t, qualScopedHash("VERSION", x.scope, nil, body), version, purpose)
		require.Equal(t, item(x.records.key("current", head)), headRecord, purpose)
		require.Equal(t, item(x.records.key("version", version)), versionRecord, purpose)
		require.Equal(t, []byte(scopedAdmissionPrefix+"current@"+string(head)), x.records.key("current", head))
		if purpose == "REGISTER_TOKEN_ADMISSION" {
			admissionVersion = version
		}
	}
	identity, decision := drwaBuilders.Decision(hash, domain, x.scope, x.d.issuer, x.d.version, x.d.commitment, admissionVersion, uint64(x.d.validUntil))
	require.Equal(t, x.id(), identity)
	require.Equal(t, x.body(), decision)
	require.Equal(t, item(x.records.key("decision", identity)), decision)
	require.Equal(t, f[10], decision, "the intent embeds exactly that decision")

	// The genesis CEB body, against the product's encoder.
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		ceb := sp238NewCEB(t, "TOKEN-abcdef", 1, plan, nil)
		b := ceb.body
		plain := drwaBuilders.CEB{Epoch: b.epoch, Programme: b.programID, Token: b.token, TokenType: b.tokenType, SupplyOrigin: b.supplyOrigin,
			SupplyOriginShard: b.supplyOriginShard, SupplyAuthoritySetID: b.supplyAuthoritySetID, TerminalBurn: b.terminalBurnWithoutOriginSignature,
			ExpectedTokenAdminStateHash: b.expectedTokenAdminStateHash, ClosurePlan: b.closurePlan, TerminalSemanticsHash: b.terminalSemanticsHash,
			Manifest: drwaBuilders.Reference{ID: b.manifest.ID, Version: b.manifest.Version, Hash: b.manifest.Hash}}
		// Given in the reverse order: the builder orders them itself.
		for i := len(b.authorities) - 1; i >= 0; i-- {
			auth := b.authorities[i]
			plain.Authorities = append(plain.Authorities, drwaBuilders.Reference{Kind: auth.purpose, ID: auth.setID,
				Version: binary.BigEndian.AppendUint64(nil, auth.version), Hash: auth.hash})
		}
		for i := len(b.dependencies) - 1; i >= 0; i-- {
			d := b.dependencies[i]
			plain.Dependencies = append(plain.Dependencies, drwaBuilders.Reference{Kind: d.Kind, ID: d.ID, Version: d.Version, Hash: d.Hash})
		}
		require.Equal(t, ceb.raw, plain.Body(hash), plan)
	}
	// And the activation's own genesis CEB (the token's sets as authorities).
	b := a.ceb.body
	own := drwaBuilders.CEB{Epoch: b.epoch, Programme: b.programID, Token: b.token, TokenType: b.tokenType, SupplyOrigin: b.supplyOrigin,
		SupplyOriginShard: b.supplyOriginShard, SupplyAuthoritySetID: b.supplyAuthoritySetID, TerminalBurn: b.terminalBurnWithoutOriginSignature,
		ExpectedTokenAdminStateHash: b.expectedTokenAdminStateHash, ClosurePlan: b.closurePlan, TerminalSemanticsHash: b.terminalSemanticsHash,
		Manifest: drwaBuilders.Reference{ID: b.manifest.ID, Version: b.manifest.Version, Hash: b.manifest.Hash}}
	for _, auth := range b.authorities {
		own.Authorities = append(own.Authorities, drwaBuilders.Reference{Kind: auth.purpose, ID: auth.setID,
			Version: binary.BigEndian.AppendUint64(nil, auth.version), Hash: auth.hash})
	}
	for _, d := range b.dependencies {
		own.Dependencies = append(own.Dependencies, drwaBuilders.Reference{Kind: d.Kind, ID: d.ID, Version: d.Version, Hash: d.Hash})
	}
	require.Equal(t, a.ceb.raw, own.Body(hash))
	require.Equal(t, a.ceb.hash, qualA38Hash(own.Body(hash)))
}
