package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// The closure-plan rule (Part A L2387, V-1; K.13) through the real processor
// and the real activation entry, for every family a registration admits and
// for an intent of EACH plan: the genesis CEB with the intent's plan
// activates the token; a genesis CEB that differs only in carrying the other
// plan, with certificates of the token's own sets over exactly that CEB, is
// an ordinary denial — the token stays BootstrapDeny, no genesis body, no
// current pointer, no lifecycle record, no counter, the phase still pending.
// (Lane E's test shows one direction for the fungible family.)
func TestQualSP238ClosurePlanRuleForEveryFamilyAndEachPlan(t *testing.T) {
	plans := []string{"burn-and-retire", "preserve-and-close"}
	for _, family := range []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		for i, plan := range plans {
			label := family + "/" + plan
			e := sp238EntryNew(t, &sp238Entry{family: family, plan: plan})
			require.Equal(t, plan, string(e.ceb.body.closurePlan), label)
			code, err := e.r.run()
			require.NoError(t, err, label)
			require.Equal(t, vmcommon.Ok, code, label)
			fields := qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))
			require.Equal(t, "Active", string(fields[2]), label)

			other := plans[1-i]
			mismatch := sp238EntryNew(t, &sp238Entry{family: family, plan: plan, rawData: func(e *sp238Entry, _ []byte) []byte {
				valid := e.ceb.body
				ceb := sp238NewCEB(t, string(e.token), 1, other, func(b *cebBody) {
					b.tokenType = valid.tokenType
					b.authorities = valid.authorities
				})
				require.NotEqual(t, e.ceb.hash, ceb.hash)
				return []byte(vm.DRWAActivationFunction + "@" + hexEncode(e.token) + "@" + hexEncode(ceb.raw) + "@" + hexEncode(e.certificates(ceb.hash)) + "@" + hexEncode(ceb.activationMaterials()))
			}})
			mismatch.refused(label + ": a genesis CEB with the plan " + other)
		}
	}
}

// An activation attempted over a stored intent or a stored association that
// no longer agrees with the other (K.13: a stored intent body or association
// that fails its integrity check): an ordinary denial with nothing of the
// activation written, and the altered record left exactly as it was found —
// the entry repairs nothing and reopens nothing.
func TestQualSP238ActivationOverATamperedIntentOrAssociationIsDenied(t *testing.T) {
	altered := func(body []byte) []byte {
		fields := qualA38Split(body)
		fields[5] = append([]byte("x"), fields[5]...)
		return qualRecordFrame(fields...)
	}
	association := func(e *sp238Entry) []byte { return append([]byte(registrationAssociationPrefix), e.token...) }
	intent := func(e *sp238Entry) []byte { return append([]byte(registrationIntentPrefix), e.r.ctx.intentID...) }
	for label, c := range map[string]struct {
		key   func(e *sp238Entry) []byte
		value func(e *sp238Entry) []byte
	}{
		"the stored intent's body": {intent, func(e *sp238Entry) []byte {
			return qualRecordFrame(altered(e.r.ctx.intentBody), []byte("CONSUMED"), e.token)
		}},
		"the association's body": {association, func(e *sp238Entry) []byte {
			ctx := e.r.ctx
			return qualRecordFrame(e.token, ctx.intentID, ctx.intentHash, altered(ctx.intentBody), ReservedManagerAddress())
		}},
		"the association's digest": {association, func(e *sp238Entry) []byte {
			ctx := e.r.ctx
			return qualRecordFrame(e.token, ctx.intentID, qualA38Hash([]byte("another digest")), ctx.intentBody, ReservedManagerAddress())
		}},
		"the association's intent identifier": {association, func(e *sp238Entry) []byte {
			ctx := e.r.ctx
			return qualRecordFrame(e.token, qualA38Hash([]byte("another intent")), ctx.intentHash, ctx.intentBody, ReservedManagerAddress())
		}},
		"the association's token": {association, func(e *sp238Entry) []byte {
			ctx := e.r.ctx
			return qualRecordFrame([]byte("OTHER-abcdef"), ctx.intentID, ctx.intentHash, ctx.intentBody, ReservedManagerAddress())
		}},
	} {
		var planted []byte
		e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			planted = c.value(e)
			e.put(accounts, c.key(e), planted)
		}})
		e.refused(label)
		require.Equal(t, planted, e.value(c.key(e)), "%s: the altered record is left as found", label)
	}
}
