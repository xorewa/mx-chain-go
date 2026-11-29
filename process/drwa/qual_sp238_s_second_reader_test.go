package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Second reader of another lane's "no input reaches this statement" (Lane S,
// for the owner's coverage table). In the registration's request the proofs
// handed to the admission are the transaction's three certificates and five
// short purpose names, and their sum is bounded by the record bound; the
// certificate frame is bounded by the same bound as one argument. A frame of
// three certificates just under the bound therefore decodes, and its proofs
// together exceed it: the registration is refused as an ordinary denial at
// the admission's construction. The intent stays OPEN and nothing is created.
func TestQualSP238SSecondReaderThreeLargeCertificatesAreRefusedAtTheAdmission(t *testing.T) {
	for _, each := range []int{1300, 1340, 1355} {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, _ state.AccountsAdapter) {
			big := bytes.Repeat([]byte{7}, each)
			r.certificates.frame = qualRecordFrame(big, big, big)
			require.Less(t, len(r.certificates.frame), 4096)
		})
		r.install()
		before, count := r.stored(), r.count()
		code, err := r.run()
		require.NoError(t, err, "certificates of %d bytes", each)
		require.Equal(t, vmcommon.UserError, code, "certificates of %d bytes", each)
		require.Equal(t, before, r.stored())
		require.Equal(t, count, r.count())
	}
}

// The route inventory's answer for the protected calls, inside this package
// (the shard-hook tests that pass them through an installed hook are in
// factory/processing, and the coverage job counts a package's statements
// from its own tests only): each protected call names no identifier for the
// inventory — its function authenticates its caller and the token's
// membership itself — and a name the inventory does not know is the fatal
// class, whatever its arguments.
func TestQualSP238SSecondReaderRouteInventoryOfTheProtectedCalls(t *testing.T) {
	for _, name := range []string{RegistryDeltaFunctionName, AdminEffectFunctionName, LifecycleSealFunctionName, SetupPhaseFunctionName,
		ActivationStateFunctionName, BootstrapStateFunctionName} {
		for _, arguments := range [][][]byte{nil, {[]byte("TOKEN-abcdef")}, {[]byte("TOKEN-abcdef"), {1}, {2}, {3}}} {
			identifiers, err := builtInIdentifiers(nil, &vmcommon.ContractCallInput{Function: name, VMInput: vmcommon.VMInput{Arguments: arguments}})
			require.NoError(t, err, name)
			require.Nil(t, identifiers, name)
		}
	}
	for _, name := range []string{"DRWASomethingElse", "", "drwasetupphase", SetupPhaseFunctionName + " "} {
		identifiers, err := builtInIdentifiers(nil, &vmcommon.ContractCallInput{Function: name, VMInput: vmcommon.VMInput{Arguments: [][]byte{[]byte("TOKEN-abcdef")}}})
		require.ErrorIs(t, err, errUnknownBuiltIn, "%q", name)
		require.Nil(t, identifiers)
	}
}

// Lane E's second reading of Lane S's own reasons, its two disagreements,
// each written as the case it named.
//
// (1) The accumulator admits an effect identifier of any length up to the
// record bound, and the frame of (token, identifier) is longer than the
// identifier: an identifier within a few bytes of the bound passes the guard
// and is refused by the frame. Nothing is written, and the accumulator keeps
// working. The guard is left as it is: the interface gives the identifier as
// opaque bounded bytes, and narrowing it to the hasher's width would be a
// format rule no document states.
//
// (2) The metachain origin over a record bound a few bytes above the length
// of a phase's binding: the binding encodes and the frame of (tag, binding)
// does not. Swept over every bound from 1 to the binding's length plus 80:
// at each of them opening the phase fails with nothing written (the phase's
// own records need more than that), through the shard-set frame, the
// binding's encoding and the effect's frame in turn; under the node's own
// bound the phase opens.
func TestQualSP238SSecondReaderLengthsAtTheRecordBound(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	effects := sp238SEffects2(t, store)
	token := []byte(sp238SToken)
	require.NoError(t, effects.Initialize(token))
	commitment := sp226Hash([]byte("commitment"))
	refused, admitted := 0, 0
	for length := 4096 - 40; length <= 4097; length++ {
		id := bytes.Repeat([]byte{9}, length)
		snapshot := store.JournalLen()
		err := effects.Add(token, id, commitment)
		if err != nil {
			refused++
			require.NoError(t, store.RevertToSnapshot(snapshot))
			continue
		}
		admitted++
		require.NoError(t, effects.Remove(token, id, commitment))
	}
	require.NotZero(t, refused, "an identifier near the bound is refused by the frame")
	// The control: a long identifier that its frames can carry is admitted.
	long := bytes.Repeat([]byte{9}, 2000)
	require.NoError(t, effects.Add(token, long, commitment))
	require.NoError(t, effects.Remove(token, long, commitment))
	count, _, err := effects.Read(token)
	require.NoError(t, err)
	require.Zero(t, count, "nothing of a refused identifier stays")
	t.Logf("effect identifiers of 4056..4097 bytes under a bound of 4096: %d admitted, %d refused", admitted, refused)

	w := sp238SSetupMetaNew(t, "burn-and-retire")
	ample := w.origin.codec
	ready := sp238SReady(t, w.ceb)
	failed, opened := 0, 0
	for bound := 1; bound <= len(ready)+80; bound++ {
		small, codecErr := newRegistrationRecords(w.meta.store, ample.marshaller, ample.hasher, bound)
		require.NoError(t, codecErr)
		w.origin.codec = small
		root, journal := w.state()
		output := &vmcommon.VMOutput{}
		_, openErr := w.origin.OpenPhase(output, w.token(), "SETUP_READY_ACK", 1000)
		require.NoError(t, w.meta.store.RevertToSnapshot(journal))
		after, _ := w.state()
		require.Equal(t, root, after, "bound %d", bound)
		if openErr != nil {
			failed++
			continue
		}
		opened++
		for _, transfer := range sp232Transfers(output) {
			require.Contains(t, string(transfer.Data), hexEncode(ready), "bound %d: the whole binding is carried", bound)
		}
	}
	w.origin.codec = ample
	require.NotZero(t, failed)
	// The control: under the node's own bound the same phase opens.
	_, err = w.origin.OpenPhase(&vmcommon.VMOutput{}, w.token(), "SETUP_READY_ACK", 1000)
	require.NoError(t, err)
	t.Logf("record bounds 1..%d at the origin (binding %d bytes): %d refuse to open the phase, %d open it", len(ready)+80, len(ready), failed, opened)
}

// Second reading of Lane E's RegistrationBindingSource (its 4a0e98ad1e): what
// the source does NOT decide, written down as behaviour so that a change to
// it is seen. Two things a shard cannot establish from its own state before
// activation, and one it could:
//
//  1. The family. The shard holds no record of the family the token was
//     registered with, so a type leg of ANY supported family, consistent in
//     itself, is admitted. What catches a wrong one is later and elsewhere:
//     the metachain credits a shard's bootstrap state only if the type item
//     the shard committed to is the intent's family's.
//  2. Whether the leg was already applied. A second type leg (another effect)
//     for a token whose type item is already set is admitted by the source;
//     the same leg again is stopped by the destination's applied-leg item,
//     not by the source.
//  3. Anything else the shard holds of the token. The source reads the
//     lifecycle record and the current CEB pointer only: an Activation
//     record of the token on the shard, planted here in either state, does
//     not stop it. So between a shard's bootstrap acknowledgement and the
//     arrival of the activation replica (which writes the two items it
//     reads) a readiness-shaped leg is still admitted. Only the metachain's
//     registration drivers emit such legs, once per token; nothing on the
//     shard stops another. Whether the bootstrap state call leaves a
//     token-keyed item the source could read is Lane H's to say.
func TestQualSP238SSecondReaderWhatTheRegistrationBindingSourceDoesNotDecide(t *testing.T) {
	w := sp238DriversNew(t)
	s := w.shards[0]
	source, err := NewRegistrationBindingSource(s.store, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	token := []byte(sp232Token)
	leg := func(family string) AdminEffect {
		return AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token, TokenType: []byte(family),
			Function: core.ESDTSetTokenType, Arguments: [][]byte{token, []byte(family)}, Target: core.SystemAccountAddress}
	}
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.DynamicNFTESDT, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicSFTESDT, core.DynamicMetaESDT}
	// 1. Every family is admitted for the one registered token.
	for _, family := range families {
		require.NoError(t, source.VerifyAdminEffect(leg(family)), family)
	}
	// And a family name that is none of them, as long as the leg agrees with
	// itself: the source does not hold the list either.
	require.NoError(t, source.VerifyAdminEffect(leg("NotAFamily")))

	// 2. The token's type item already set on the shard: another type leg is
	// still admitted by the source.
	typeKey := append([]byte(adminTokenKeyPrefix), token...)
	sp238Put(t, s.store, typeKey, []byte{0, byte(core.SemiFungible)})
	require.NoError(t, source.VerifyAdminEffect(leg(core.MetaESDT)), "a second type leg after the first was applied")

	// 3. An Activation record of the token on the shard is not read: the
	// source admits until the lifecycle record or the pointer exists.
	for _, status := range []string{"BootstrapDeny", "Active"} {
		sp238Put(t, s.store, append([]byte(registrationActivationPrefix), token...),
			qualRecordFrame(token, qualA38Hash([]byte("intent")), []byte(status)))
		require.NoError(t, source.VerifyAdminEffect(leg(core.SemiFungibleESDT)), "an Activation record %s alone", status)
	}
	// The control: with the lifecycle record it refuses.
	sp237Put(t, s, sp232Token, 1, "SETUP")
	require.ErrorIs(t, source.VerifyAdminEffect(leg(core.SemiFungibleESDT)), ErrRegistrationBinding)
}
