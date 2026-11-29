package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
)

// Owner decisions 68 and 70: "preserve native guarded authentication". ONE
// guarded activation original of the issuer, with the guardian's real
// co-signature, through BOTH halves of its path, in Lane T's two-half world:
//
//   - the sender's shard: the transaction processor checks the transaction's
//     guardian against the sender account's ACTIVE GUARDIAN IN STATE, takes
//     the nonce and the fee, and hands the call on;
//   - the metachain: native validation admitted the guarded original with
//     both signatures, the lease binds the call to its guardian, the entry
//     finds the issuer as caller, and the activation takes place.
//
// With another guardian active in the sender's account, or none set at all
// on a transaction that claims one, the sender's shard refuses the original:
// no nonce, no fee, nothing handed on — it never reaches the metachain.
func TestQualSP238GuardedActivationAgainstTheActiveGuardianInState(t *testing.T) {
	build := func(guardian func(own []byte) []byte) (*sp238Entry, *qualNativeVMContext) {
		closingLeaseGuardedOriginal = true
		defer func() { closingLeaseGuardedOriginal = false }()
		e := sp238EntryNew(t, &sp238Entry{})
		closingLeaseGuardedOriginal = false
		w := e.r.w
		require.NotEmpty(t, w.tx.GuardianAddr)
		require.NotEmpty(t, w.tx.GuardianSignature)
		ctx := lanetSource(t, w)
		if active := guardian(w.tx.GuardianAddr); active != nil {
			account, err := ctx.Accounts.LoadAccount(w.tx.SndAddr)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			require.NoError(t, ctx.GuardedAccountsHandler.SetGuardian(user.(vmcommon.UserAccountHandler), active, nil, []byte("fixture-service")))
			user.SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
			require.NoError(t, ctx.Accounts.SaveAccount(user))
			_, err = ctx.Accounts.Commit()
			require.NoError(t, err)
			ctx.EpochNotifier.CheckEpoch(&block.Header{Epoch: w.header.Epoch + qualNativeGuardianDelay})
		}
		return e, ctx
	}

	// The guardian that co-signed is the sender's active guardian.
	e, ctx := build(func(own []byte) []byte { return bytes.Clone(own) })
	w := e.r.w
	require.Equal(t, e.r.ctx.issuer, w.tx.SndAddr, "the sender is the intent's issuer")
	source := lanetSourceRun(t, "guarded activation/the active guardian", w, ctx, w.tx)
	lanetLog(t, source)
	require.Equal(t, vmcommon.Ok.String(), source.Code)
	require.NoError(t, source.err)
	require.Equal(t, [2]uint64{0, 1}, source.SenderNonce, "the nonce is taken in the sender's shard")
	require.NotEqual(t, source.SenderBefore, source.SenderAfter, "and the fee")
	require.NotEqual(t, "0", source.Fees)
	// The same original at its destination.
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	fields := qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))
	require.Len(t, fields, 4)
	require.Equal(t, "Active", string(fields[2]))

	// Another guardian is active in the sender's account.
	e, ctx = build(func(own []byte) []byte {
		other := bytes.Clone(own)
		other[31] ^= 1
		return other
	})
	refused := lanetSourceRun(t, "guarded activation/another guardian active", e.r.w, ctx, e.r.w.tx)
	lanetLog(t, refused)
	require.Equal(t, vmcommon.UserError.String(), refused.Code)
	require.ErrorIs(t, refused.err, process.ErrTransactionNotExecutable)
	require.Contains(t, refused.Err, "mismatch between transaction guardian and configured account guardian")
	require.Equal(t, [2]uint64{0, 0}, refused.SenderNonce, "no nonce taken")
	require.Equal(t, refused.SenderBefore, refused.SenderAfter, "no fee taken")
	require.Empty(t, refused.Handed, "nothing handed on to the metachain")

	// The sender's account has no guardian; the transaction claims one.
	e, ctx = build(func([]byte) []byte { return nil })
	unexpected := lanetSourceRun(t, "guarded activation/no guardian in the account", e.r.w, ctx, e.r.w.tx)
	lanetLog(t, unexpected)
	require.Equal(t, vmcommon.UserError.String(), unexpected.Code)
	require.ErrorIs(t, unexpected.err, process.ErrTransactionNotExecutable)
	require.Equal(t, [2]uint64{0, 0}, unexpected.SenderNonce)
	require.Equal(t, unexpected.SenderBefore, unexpected.SenderAfter)
	require.Empty(t, unexpected.Handed)
}
