package drwa

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-18, the adversarial half (CASE_LIST.md, dca0d106...), O1: one block
// holds the withdrawal of the issuer's admission decision and a registration
// that relies on that decision, in both orders (Part A L6200-6201; E.8.3
// item 3: a registration earlier in the block completes and is not undone,
// a later one is refused). The world is the withdrawal world's seeded state
// (sp238WithdrawalNew: the admission head and version, the issuer's stored
// decision, an OPEN intent under it, the scope's current pointer, the
// genesis plane record) through the real processor; its own original is the
// withdrawal, the registration is a second original of the same issuer
// (Lane H's closingLeaseWorld.another, 6201e6763b), both applied to one store
// with no commit between. The processor call does not check the sender's
// nonce at this layer: "in the block" order here is execution order.

func qualSP218SRegistrationCall(w *sp238Withdrawal) []byte {
	r := w.sp238Registration
	frame := qualRecordFrame(r.certificates.admission, r.certificates.possession, r.certificates.independent)
	return []byte(fmt.Sprintf("DRWARegisterToken@%s@%s@%s", hex.EncodeToString(r.ctx.intentID), hex.EncodeToString(r.creation), hex.EncodeToString(frame)))
}

func TestQualSP218SWithdrawalAndARegistrationInOneBlockInBothOrders(t *testing.T) {
	t.Run("the registration earlier in the block completes and is not undone", func(t *testing.T) {
		w := sp238WithdrawalNew(t, 0, nil, nil)
		w.arm(4000000)
		register := w.w.another(t, qualSP218SRegistrationCall(w), big.NewInt(1000), 60000000)
		code, err := register(w.w.target(t))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code, "the registration first")
		require.EqualValues(t, 1, w.count())
		require.Equal(t, "CONSUMED", w.status())

		code, err = w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code, "the withdrawal after it")
		require.Equal(t, w.decision, w.withdrawn(), "the decision is withdrawn")
		require.EqualValues(t, 1, w.count(), "the earlier registration is not undone")
		require.Equal(t, "CONSUMED", w.status())
	})
	t.Run("the registration later in the block is refused", func(t *testing.T) {
		w := sp238WithdrawalNew(t, 0, nil, nil)
		w.arm(4000000)
		code, err := w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code, "the withdrawal first")
		require.Equal(t, w.decision, w.withdrawn())

		register := w.w.another(t, qualSP218SRegistrationCall(w), big.NewInt(1000), 60000000)
		code, err = register(w.w.target(t))
		require.NotEqual(t, vmcommon.Ok, code, "the registration after the withdrawal is refused (err %v)", err)
		require.Zero(t, w.count(), "no member")
		require.Equal(t, "OPEN", w.status(), "the intent is not consumed")
	})
}

// O4 for O1's writes: an ordinary issue of the same issuer between the
// withdrawal and the registration, in both orders, has the return code and
// error of the same issue in a world where neither write happens, and moves
// no registry record; the two writes keep their order's outcome.
func TestQualSP218SOrdinaryIssueBetweenTheWithdrawalAndTheRegistration(t *testing.T) {
	issue := []byte("issue@" + hex.EncodeToString([]byte("OrdinaryA")) + "@" + hex.EncodeToString([]byte("ORDA")) + "@64@0a")
	base := sp238WithdrawalNew(t, 0, nil, nil)
	base.arm(4000000)
	baseCode, baseErr := base.w.another(t, issue, big.NewInt(1000), 60000000)(base.w.target(t))
	t.Logf("SP2-18 O4/O1 baseline ordinary issue: %v %v", baseCode, baseErr)
	require.Zero(t, base.count())
	same := func(code vmcommon.ReturnCode, err error, label string) {
		require.Equal(t, baseCode, code, label)
		if baseErr == nil {
			require.NoError(t, err, label)
		} else {
			require.EqualError(t, err, baseErr.Error(), label)
		}
	}

	// Registration, ordinary issue, withdrawal.
	w := sp238WithdrawalNew(t, 0, nil, nil)
	w.arm(4000000)
	code, err := w.w.another(t, qualSP218SRegistrationCall(w), big.NewInt(1000), 60000000)(w.w.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	code, err = w.w.another(t, issue, big.NewInt(1000), 60000000)(w.w.target(t))
	same(code, err, "the ordinary issue after the registration")
	require.EqualValues(t, 1, w.count(), "the ordinary issue adds no member")
	code, err = w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.EqualValues(t, 1, w.count())

	// Withdrawal, ordinary issue, registration.
	w = sp238WithdrawalNew(t, 0, nil, nil)
	w.arm(4000000)
	code, err = w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	code, err = w.w.another(t, issue, big.NewInt(1000), 60000000)(w.w.target(t))
	same(code, err, "the ordinary issue after the withdrawal")
	code, _ = w.w.another(t, qualSP218SRegistrationCall(w), big.NewInt(1000), 60000000)(w.w.target(t))
	require.NotEqual(t, vmcommon.Ok, code, "the registration after the withdrawal is refused")
	require.Zero(t, w.count())
}
