package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// V1 (M6/M9): a refusal that the native token creation gives INSIDE the
// registration's write (registrationCandidate.registerTokenForIntentOwned's
// withWrite), on state the transaction sender creates himself.
//
// The native identifier search (esdt.createNewTokenIdentifier) tries 50
// consecutive suffixes derived from hash(caller || current random seed). The
// DRWA registration's caller is the intent's issuer, who is also the only
// permitted sender. The same sender can issue ordinary tokens with the same
// ticker in the same block, before the registration (nonce order): each takes
// the next suffix of the same sequence. With the 50 suffixes occupied the
// registration's creation fails with vm.ErrCouldNotCreateNewTokenIdentifier
// inside the write, the sticky operation failure surfaces from
// WithDRWANativeCall as vm.ErrDRWAExecution, and the metachain block
// creation aborts on it (preprocess/transactions.go).
//
// The test occupies those suffixes directly in the ESDT system account's
// storage: exactly the state 50 ordinary "issue" calls of the sender in the
// same block leave behind (the native issue writes ESDTDataV2 under the
// identifier key). It asserts the required outcome: an ordinary refused
// transaction (UserError, no processing error), the intent left OPEN.

// v1Suffixes returns, for every plausible fixture hasher, the first n
// identifiers createNewTokenIdentifier would try for caller and an empty
// random seed (the world's header carries none).
func v1Suffixes(caller, ticker []byte, n int) [][]byte {
	var out [][]byte
	for _, h := range []hashing.Hasher{blake2b.NewBlake2b(), keccak.NewKeccak(), sha256.NewSha256()} {
		base := h.Compute(string(caller))
		value := new(big.Int).SetBytes(base[:3])
		for i := 0; i < n; i++ {
			out = append(out, append(append(bytes.Clone(ticker), '-'), []byte(fmt.Sprintf("%06x", value))...))
			value.Add(value, big.NewInt(1))
		}
	}
	return out
}

func v1Occupy(t *testing.T, accounts state.AccountsAdapter, identifiers [][]byte) {
	t.Helper()
	account, err := accounts.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	for _, id := range identifiers {
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(id, []byte("ordinary token of the same sender")))
	}
	require.NoError(t, accounts.SaveAccount(account))
}

func v1RegisteredTicker(t *testing.T, r *sp238Registration) []byte {
	t.Helper()
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	require.Equal(t, "CONSUMED", intent.status)
	ticker, _, found := bytes.Cut(intent.tokenID, []byte("-"))
	require.True(t, found)
	return ticker
}

func TestQualV1RegistrationIdentifierExhaustionIsAnOrdinaryRefusal(t *testing.T) {
	// The world's ticker, from the complete registration.
	probe := sp238RegistrationNew(t, 1000, nil)
	probe.install()
	code, err := probe.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	ticker := v1RegisteredTicker(t, probe)

	// Control: 49 occupied suffixes leave the 50th; the registration succeeds
	// on it, which proves the suffix sequence reproduced here is the native one.
	var sender []byte
	control := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
		sender = bytes.Clone(r.ctx.issuer)
		v1Occupy(t, accounts, v1Suffixes(sender, ticker, 49))
	})
	control.install()
	code, err = control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	records, err := newRegistrationRecords(control.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(control.ctx.intentID)
	require.NoError(t, err)
	all50 := v1Suffixes(sender, ticker, 50)
	matched := false
	for i := 49; i < len(all50); i += 50 {
		matched = matched || bytes.Equal(intent.tokenID, all50[i])
	}
	require.True(t, matched, "the registration took the 50th suffix, got %s", intent.tokenID)

	// The case: all 50 suffixes occupied by the sender's own ordinary tokens.
	r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
		v1Occupy(t, accounts, v1Suffixes(r.ctx.issuer, ticker, 50))
	})
	r.install()
	code, err = r.run()
	t.Logf("identifier exhaustion: code=%v err=%v ErrDRWAExecution=%v", code, err, errors.Is(err, vm.ErrDRWAExecution))
	require.NoError(t, err, "a refusal on sender-created state must not be a processing error of the metachain miniblock")
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, "OPEN", r.status())
	require.Zero(t, r.count())
}
