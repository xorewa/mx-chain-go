package drwa

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeDirectFTInitialSupply is a SYNTHETIC first-supply ingress: the
// independent P4 resource owner and the competent verified-supply owner.
// It returns the test-selected resources and plan; it verifies no
// certificate, appointment, resource or programme authority.
type claudeDirectFTInitialSupply struct {
	resources            nativeInitialSupplyResources
	plan                 nativeInitialSupply
	resErr, planErr      error
	onResources          func()
	resourceCalls, plans int
	gotLengths           [2]int
	gotSource            *nativeValidation.NativeOriginalSourceAuthorization
	gotLimits            initialSupplyPhysicalLimits
}

func (s *claudeDirectFTInitialSupply) IsInterfaceNil() bool { return s == nil }
func (s *claudeDirectFTInitialSupply) InitialSupplyResources(_ *HeaderTimeContext, source *nativeValidation.NativeOriginalSourceAuthorization,
	lengths [2]int) (nativeInitialSupplyResources, error) {
	s.resourceCalls++
	s.gotSource, s.gotLengths = source, lengths
	if s.onResources != nil {
		s.onResources()
	}
	return s.resources, s.resErr
}
func (s *claudeDirectFTInitialSupply) VerifiedInitialSupply(_ *HeaderTimeContext, _ *nativeTx.Transaction,
	_ *nativeValidation.NativeOriginalSourceAuthorization, _ *vmcommon.ContractCallInput, limits initialSupplyPhysicalLimits) (nativeInitialSupply, error) {
	s.plans++
	s.gotLimits = limits
	plan := s.plan
	plan.inner = cloneDirectInput(s.plan.inner)
	return plan, s.planErr
}

// claudeDirectFTProgramme is a SYNTHETIC programme owner; the first-supply
// path under test refuses before any programme read.
type claudeDirectFTProgramme struct{ calls int }

func (p *claudeDirectFTProgramme) VerifySupplyProgramme(*HeaderTimeContext, lifecycleReadView, []byte, []byte) (supplyProgrammeObservation, error) {
	p.calls++
	return supplyProgrammeObservation{}, errClaudeDirectFT
}
func (p *claudeDirectFTProgramme) IsInterfaceNil() bool { return p == nil }

// claudeDirectFTSupplyShape signs a self-call first-supply original whose
// two arguments are the exact P05 body (labelled synthetic quantity 7 over
// the token's actual current CEB) and a structurally framed PA/SA pair
// signed by labelled synthetic ephemeral keys.
type claudeDirectFTSupplyShape struct {
	body supplyActionBody
	in   *vmcommon.ContractCallInput
	pa   supplyActionCertificate
	sa   supplyActionCertificate
	raw  []byte
}

func (x *claudeDirectFTSupplyShape) shape(t *testing.T) claudeDirectFTShape {
	return func(c *claudeHolderWorld, ctx *HeaderTimeContext, sender, token []byte, quantity *big.Int) ([]byte, []byte, string) {
		codec := c.w.setup.codec
		boundary := &RollbackContainment{stores: []state.AccountsAdapter{c.n.store}, nativeOwned: true}
		current, err := c.w.setup.currentLifecycleInBoundary(boundary)
		require.NoError(t, err)
		epoch, hash, err := currentNativeValueBinding(current, token)
		require.NoError(t, err)
		require.Equal(t, registrationGenesisEpoch, epoch)
		at, err := ctx.Milliseconds()
		require.NoError(t, err)
		x.body = supplyActionBody{validFrom: at, validUntil: at, class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
			epoch: epoch, token: bytes.Clone(token), cebHash: bytes.Clone(hash), origin: bytes.Clone(sender), family: uint32(core.Fungible),
			quantity: new(big.Int).Set(quantity), evidence: bytes.Repeat([]byte{0x11}, 32)}
		x.in = &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTLocalMint, RecipientAddr: bytes.Clone(sender),
			VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(sender), CallValue: big.NewInt(0), Arguments: [][]byte{bytes.Clone(token), quantity.Bytes()}}}
		x.raw, err = encodeExactSupplyBody(codec, x.body, x.in, 32)
		require.NoError(t, err)
		digest, err := exactSupplyBody(codec, x.body, x.in, 32)
		require.NoError(t, err)
		p := supplyActionPolicy{domain: []byte("labelled synthetic domain"), scope: []byte("labelled synthetic scope"), digest: digest}
		proof := func(role, label string) supplyActionCertificate {
			set, keys := qualF1SupplySet(t, label)
			body := supplyActionCertificateBody(x.body, p, role, set)
			body.notBefore, body.until = at, at
			raw, e := encodeCertificateBody(codec, body)
			require.NoError(t, e)
			d, e := certificateDigest(codec, raw)
			require.NoError(t, e)
			out := supplyActionCertificate{raw: raw, indices: []uint64{0, 1, 2}}
			for _, i := range out.indices {
				out.signatures = append(out.signatures, ed25519.Sign(keys[i], d))
			}
			return out
		}
		x.pa, x.sa = proof(scopedPA, "PA"), proof(scopedSA, "SA")
		frame := func(cert supplyActionCertificate) []byte {
			var fields [][]byte
			for _, index := range cert.indices {
				fields = append(fields, certificateNumber(index))
			}
			indices, e := codec.frameBatch(true, fields...)
			require.NoError(t, e)
			signatures, e := codec.frameBatch(true, cert.signatures...)
			require.NoError(t, e)
			encoded, e := codec.frameBatch(true, cert.raw, indices, signatures)
			require.NoError(t, e)
			return encoded
		}
		pair, err := codec.frameBatch(true, frame(x.pa), frame(x.sa))
		require.NoError(t, err)
		return bytes.Clone(sender), bytes.Clone(sender), NativeInitialSupplyFunctionName + "@" + hex.EncodeToString(x.raw) + "@" + hex.EncodeToString(pair)
	}
}

type claudeDirectFTSupply struct {
	w       *claudeDirectFTSourceWorld
	x       *claudeDirectFTSupplyShape
	ingress *claudeDirectFTInitialSupply
	owner   *NativeDirectHolderOwner
	input   *vmcommon.ContractCallInput
}

func newClaudeDirectFTSupply(t *testing.T) *claudeDirectFTSupply {
	t.Helper()
	x := &claudeDirectFTSupplyShape{}
	w := newClaudeDirectFTSourceWorldShaped(t, x.shape(t))
	owner := w.originalOwner(t, &claudeDirectFTCurrent{})
	codec := w.codec
	limits := initialSupplyPhysicalLimits{recordBytes: codec.maxBytes, amountBytes: 32, certificateBytes: codec.maxBytes,
		members: 5, argumentBytes: 2 * codec.maxBytes} // labelled synthetic physical bounds, not a resource profile
	hash := w.lease.Hash()
	inner := cloneDirectInput(x.in)
	inner.CurrentTxHash, inner.OriginalTxHash, inner.PrevTxHash = hash, hash, hash
	inner.GasPrice, inner.GasProvided = w.tx.GasPrice, w.tx.GasLimit
	ingress := &claudeDirectFTInitialSupply{
		resources: nativeInitialSupplyResources{limits: limits, gateGas: 10}, // labelled synthetic gate gas
		plan: nativeInitialSupply{body: x.body, inner: inner, pa: x.pa, sa: x.sa,
			policy: &f6UnavailableSupplyActionPolicy{}, programme: &claudeDirectFTProgramme{}}}
	// The actual reserved first-supply entry of this setup in the container.
	require.NoError(t, InstallNativeInitialSupplyOriginal(owner.args.NativeContainer, w.setup))
	owner.initialSupply = ingress
	name, args, err := w.source.ArgsParser.ParseCallData(string(w.tx.Data))
	require.NoError(t, err)
	require.Equal(t, NativeInitialSupplyFunctionName, name)
	input := &vmcommon.ContractCallInput{Function: name, RecipientAddr: bytes.Clone(w.tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(w.tx.SndAddr), Arguments: args, CallValue: big.NewInt(0),
			GasPrice: w.tx.GasPrice, GasProvided: w.tx.GasLimit, CurrentTxHash: hash, OriginalTxHash: hash, PrevTxHash: hash,
			AsyncArguments: &vmcommon.AsyncArguments{}}}
	return &claudeDirectFTSupply{w: w, x: x, ingress: ingress, owner: owner, input: input}
}

// The genuine authenticated first-supply self-call original is selected by
// the actual reserved entry and reaches the source owner: the synthetic P4
// resource owner sees the exact argument lengths and native source, the
// actual physical decoder reads the exact P05 body and PA/SA pair, the
// synthetic competent plan is matched by the ONE P05 encoder and the plan's
// native context is bound to the original. The token is OPEN, so the
// first-supply owner refuses at its SETUP-only guard (HOLD: "This is first
// origin-only SETUP; an OPEN or sealed state cannot fall through"), before
// any native mint, with no change.
func TestQualClaudeCovDirectFTInitialSupplyOpenRefused(t *testing.T) {
	s := newClaudeDirectFTSupply(t)
	require.True(t, s.owner.selectInitialSetupSupply(s.w.tx))
	root, journal := qualSP224State(t, s.w.store)
	out, err := s.owner.ExecuteOriginal(s.w.tx, s.w.lease, s.input)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, out)
	after, at := qualSP224State(t, s.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.Equal(t, 1, s.ingress.resourceCalls)
	require.Equal(t, 1, s.ingress.plans)
	require.Equal(t, [2]int{len(s.input.Arguments[0]), len(s.input.Arguments[1])}, s.ingress.gotLengths)
	require.Equal(t, s.w.facts, s.ingress.gotSource.Snapshot())
	require.Equal(t, s.ingress.resources.limits, s.ingress.gotLimits)
	require.Zero(t, s.ingress.plan.programme.(*claudeDirectFTProgramme).calls)
}

// localReaderUnavailable makes the actual local SETUP state reader of the
// shard refuse (labelled synthetic zero amount width of the SetupShard),
// so that a plan admitted by the first-supply owner's plan checks ends at
// nativeInitialSupplyOwner.go:138 with errSetupLocalState instead of the
// OPEN hold at :145. A plan check that refuses before the local reader is
// then told apart from the OPEN hold by its exact error.
func (s *claudeDirectFTSupply) localReaderUnavailable() { s.w.setup.args.AmountBytes = 0 }

// Each single change of an input or owner answer refuses at the first-supply
// owner's own check with the exact cause: the resource and plan owners are
// reached only as far as that check, and the store is unchanged.
func TestQualClaudeCovDirectFTInitialSupplyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name             string
		change           func(*testing.T, *claudeDirectFTSupply)
		want, not        error
		resources, plans int
	}{
		{name: "no first-supply ingress", want: errSupplyAccounting,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.owner.initialSupply = nil }},
		{name: "another original than the authenticated one", want: errSupplyAccounting,
			change: func(_ *testing.T, s *claudeDirectFTSupply) {
				other := *s.w.tx
				other.Nonce++
				s.w.tx = &other
			}},
		{name: "input not bound to the original hash", want: errSupplyAccounting,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.input.PrevTxHash = bytes.Repeat([]byte{1}, 32) }},
		{name: "input arguments not the original's", want: errSupplyAccounting,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.input.Arguments[1] = []byte("labelled synthetic pair") }},
		{name: "not enforced at the evaluated header", want: errSupplyAccounting,
			change: func(_ *testing.T, s *claudeDirectFTSupply) {
				s.owner.args.EnforcedAt = func(uint32, uint64) bool { return false }
			}},
		{name: "resource owner refuses", want: errClaudeDirectFT, resources: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.ingress.resErr = errClaudeDirectFT }},
		{name: "resource owner writes", want: errSupplyAccounting, resources: 1, plans: 1,
			change: func(t *testing.T, s *claudeDirectFTSupply) {
				s.ingress.onResources = func() { s.w.putSystem(t, []byte("labelled synthetic resource write"), []byte{1}) }
			}},
		{name: "no gate gas", want: ErrCarrierUnderfunded, resources: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.ingress.resources.gateGas = 0 }},
		{name: "gate gas above the original's gas", want: ErrCarrierUnderfunded, resources: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.ingress.resources.gateGas = s.input.GasProvided + 1 }},
		{name: "arguments over the physical bound", want: errSupplyAccounting, resources: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) {
				s.ingress.resources.limits.argumentBytes = len(s.input.Arguments[0])
			}},
		{name: "competent plan refuses", want: errClaudeDirectFT, resources: 1, plans: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.ingress.planErr = errClaudeDirectFT }},
		{name: "plan of other mint arguments", want: errSupplyAccounting, resources: 1, plans: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.ingress.plan.inner.Arguments[1] = []byte{8} }},
		{name: "plan mint caller not the origin", want: errSupplyAccounting, resources: 1, plans: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) {
				s.ingress.plan.inner.CallerAddr = bytes.Repeat([]byte{3}, 32)
			}},
		{name: "plan mint gas not the original's", want: errSupplyAccounting, resources: 1, plans: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.ingress.plan.inner.GasProvided-- }},
		// Control of the two cases below: the unchanged plan passes every
		// plan check and reaches the actual local reader, which refuses.
		{name: "local setup reader unavailable", want: errSetupLocalState, not: errSupplyAccounting, resources: 1, plans: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) { s.localReaderUnavailable() }},
		// The missing policy (and programme) refuses at :126 with
		// errSupplyAccounting before the local reader of the control above
		// is consulted; without that check the plan would end at :138 with
		// errSetupLocalState.
		{name: "plan without competent policy", want: errSupplyAccounting, not: errSetupLocalState, resources: 1, plans: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) {
				s.localReaderUnavailable()
				s.ingress.plan.policy = nil
			}},
		{name: "plan without programme owner", want: errSupplyAccounting, not: errSetupLocalState, resources: 1, plans: 1,
			change: func(_ *testing.T, s *claudeDirectFTSupply) {
				s.localReaderUnavailable()
				s.ingress.plan.programme = nil
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newClaudeDirectFTSupply(t)
			tc.change(t, s)
			root, journal := qualSP224State(t, s.w.store)
			out, err := s.owner.executeInitialSetupSupply(s.w.tx, s.w.lease, s.input)
			require.ErrorIs(t, err, tc.want)
			if tc.not != nil {
				require.NotErrorIs(t, err, tc.not)
			}
			require.Nil(t, out)
			after, at := qualSP224State(t, s.w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
			require.Equal(t, tc.resources, s.ingress.resourceCalls)
			require.Equal(t, tc.plans, s.ingress.plans)
		})
	}
}
