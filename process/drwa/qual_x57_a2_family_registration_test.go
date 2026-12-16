package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	systemSmartContracts "github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet/in-process only; no authentic-source credit (entry 296).
// This enumerates the exact native family boundary before the separate
// programme-scope G6/M14 authority oracle is applied. It does not claim a
// signed campaign original or an authentic appointment.
func TestX57A2OP03NativeRegistrationFamilyCensus(t *testing.T) {
	for _, family := range []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT,
		core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		t.Run(family, func(t *testing.T) {
			r := &sp238Registration{t: t, family: family, supported: true, domain: sp238Domain,
				value: big.NewInt(1000), certificates: &sp238Certificates{}, intentGas: 5000000}
			sp238WorldFrom(t, r, func(_ *sp238Registration, accounts state.AccountsAdapter) {
				sp238Put(t, accounts, []byte(genesisPlaneKey),
					append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
			}, nil)
			r.install()
			preflightRecords, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{},
				blake2b.NewBlake2b(), 4096)
			require.NoError(t, err)
			preflight, err := newRegistrationApprovalCodec(preflightRecords,
				registrationApprovalBounds{bytes: 4096, fieldBytes: 2048, roleBytes: 64,
					familyBytes: 64, maxMembers: 8, maxValidity: 100})
			require.NoError(t, err)
			_, _, err = preflight.context(r.ctx)
			require.NoError(t, err, "the G6 and PA synthetic sets must be an admissible context")
			g6 := sp238EnrolAppointmentFor(t, r.ctx.scopeOwner, nil)
			require.Equal(t, g6.programme, r.ctx.programme)
			require.Equal(t, g6.admission, r.ctx.admission.body)
			require.Equal(t, g6.independent, r.ctx.independent.body)
			require.Equal(t, g6.admissionHash, r.ctx.admission.bodyHash)
			require.Equal(t, g6.independentHash, r.ctx.independent.bodyHash)
			profile := qualA38Split(r.ctx.profile)
			require.Equal(t, []byte(family), profile[3])
			require.Equal(t, r.ctx.manager, profile[2])
			require.Equal(t, []byte(sp238Domain), profile[1])
			wantTransfer := []byte{0}
			if family != core.FungibleESDT {
				wantTransfer = []byte{1}
			}
			require.Equal(t, wantTransfer, profile[13])
			scope := qualRecordFrame(r.ctx.network, r.ctx.scopeOwner, r.ctx.programme)
			require.Equal(t, scope, r.ctx.admission.scope)
			require.Equal(t, qualRecordFrame(scope,
				qualScopedHash("VERSION", scope, nil, r.ctx.admission.body)),
				r.system(append([]byte(scopedAdmissionPrefix+"current@"),
					qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN_ADMISSION"))...)))
			code, err := r.run()
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{},
				blake2b.NewBlake2b(), 4096)
			require.NoError(t, err)
			intent, err := records.intent(r.ctx.intentID)
			require.NoError(t, err)
			require.Equal(t, "CONSUMED", intent.status)
			account, err := r.w.store.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			raw, _, err := account.(state.UserAccountHandler).RetrieveValue(intent.tokenID)
			require.NoError(t, err)
			native := &systemSmartContracts.ESDTDataV2{}
			require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(native, raw))
			require.Equal(t, family, string(native.TokenType))
			require.Zero(t, native.MintedValue.Sign())
			require.Empty(t, native.SpecialRoles)

			// The G6 appointment is programme scoped, not family scoped. The
			// native registration and M14 operations below share this store,
			// scope, candidate and evaluated header for this family.
			admitOperation, err := r.w.candidate.ingress.AdmissionOperation(3000000, 100)
			require.NoError(t, err)
			withdrawOperation, err := r.w.candidate.ingress.WithdrawalOperation(4000000, 100)
			require.NoError(t, err)
			r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
				AdmissionDecisionFunctionName: admitOperation, AdmissionWithdrawalFunctionName: withdrawOperation}}
			issuerKey, issuer := x57SP223Issuer(t, r.w)
			ctx := *r.ctx
			ctx.issuer = bytes.Clone(issuer)
			decisionWorld := &sp238Registration{t: t, w: r.w, ctx: &ctx}
			w := &sp238Withdrawal{sp238Registration: decisionWorld, scope: bytes.Clone(ctx.admission.scope)}
			a := &sp238Admission{sp238Withdrawal: w, version: []byte("a2-decision-1"),
				commitment: []byte("SYNTHETIC A2 family census decision"), validUntil: 5000}
			proof := w.signed(a.admissionRequest(), "admission", binary.BigEndian.Uint64(ctx.admission.version),
				950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
			data := AdmissionDecisionFunctionName
			for _, argument := range [][]byte{ctx.scopeOwner, ctx.programme, a.version, a.commitment,
				qualA38U64(a.validUntil), proof} {
				data += "@" + hex.EncodeToString(argument)
			}
			code, err = x57SP223OriginalAs(t, r.w, issuerKey, issuer, []byte(data), 0)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			decisionKey := append([]byte(scopedAdmissionPrefix+"decision@"), a.id()...)
			require.Equal(t, a.body(), r.system(decisionKey))
			standingKey := append([]byte(scopedAdmissionPrefix+"standing@"),
				qualScopedHash("STANDING", w.scope, ctx.issuer)...)
			require.Equal(t, make([]byte, 8), r.system(standingKey))

			w.id, w.decision, w.outer = a.id(), a.body(), a.outerAdmission()
			withdrawProof := w.signed(w.request(), "withdrawal", binary.BigEndian.Uint64(ctx.admission.version),
				950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
			withdrawData := AdmissionWithdrawalFunctionName
			for _, argument := range [][]byte{ctx.scopeOwner, ctx.programme, ctx.issuer, a.version, withdrawProof} {
				withdrawData += "@" + hex.EncodeToString(argument)
			}
			withdraw := r.w.another(t, []byte(withdrawData), big.NewInt(0), 60000000)
			code, err = withdraw(r.w.target(t))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			require.Equal(t, a.body(), r.system(append([]byte(scopedAdmissionPrefix+"withdrawn@"), a.id()...)))
			withdrawnStanding := bytes.Clone(r.system(standingKey))
			require.NotEqual(t, make([]byte, 8), withdrawnStanding)

			// R51 has no appointed lawful re-admission coapproval or history
			// source. A fresh signature and decision version must not restore
			// withdrawn standing (owner entries 102/133).
			second := &sp238Admission{sp238Withdrawal: w, version: []byte("a2-decision-2"),
				commitment: []byte("SYNTHETIC attempted re-admission"), validUntil: 5000}
			secondProof := w.signed(second.admissionRequest(), "admission", binary.BigEndian.Uint64(ctx.admission.version),
				950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
			secondData := AdmissionDecisionFunctionName
			for _, argument := range [][]byte{ctx.scopeOwner, ctx.programme, second.version, second.commitment,
				qualA38U64(second.validUntil), secondProof} {
				secondData += "@" + hex.EncodeToString(argument)
			}
			issuerAccount, err := r.w.store.LoadAccount(issuer)
			require.NoError(t, err)
			code, err = x57SP223OriginalAs(t, r.w, issuerKey, issuer, []byte(secondData),
				issuerAccount.(state.UserAccountHandler).GetNonce())
			require.NoError(t, err)
			require.Equal(t, vmcommon.UserError, code)
			require.Empty(t, r.system(append([]byte(scopedAdmissionPrefix+"decision@"), second.id()...)))
			require.Equal(t, withdrawnStanding, r.system(standingKey))
		})
	}
}
