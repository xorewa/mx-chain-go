package drwa

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY labelled synthetic selection for entry 264 in-process tests.
// Its values are the recommended options of the PS-1..PS-5 proposal
// (evidence/f_lanes/claude-f09-p3-policy-20261208/), not an admitted or
// competent selection. No production code constructs or installs it.
type claudeF09P3SyntheticSelection struct {
	profile                   LocalDependencyReference
	selected                  nativeInitialSupplyActionSelected
	profileErr, actionErr     error
	profileCalls, actionCalls int
	raw                       []byte
}

func (s *claudeF09P3SyntheticSelection) IsInterfaceNil() bool { return s == nil }

func (s *claudeF09P3SyntheticSelection) SelectedInitialSupplyProfile(_ *HeaderTimeContext, _ nativeInitialSupplyProfileBinding) (LocalDependencyReference, error) {
	s.profileCalls++
	return s.profile, s.profileErr
}

func (s *claudeF09P3SyntheticSelection) SelectedInitialSupplyAction(_ *HeaderTimeContext, b nativeInitialSupplyProfileBinding, raw []byte, _ *big.Int, _ int) (nativeInitialSupplyActionSelected, error) {
	s.actionCalls++
	s.raw = raw
	// The binding handed over is detached: mutating it cannot affect the owner.
	if len(b.scope) > 0 {
		b.scope[0] ^= 1
	}
	return s.selected, s.actionErr
}

// claudeF09P3World is the real CEB, real PA/SA authority material and real
// C01 policy fields installed by the product's dependency gate writer on an
// in-memory trie, plus the real Setup, holder admission and ingress.
type claudeF09P3World struct {
	store     *qualNativeStore
	gate      *LocalDependencyGate
	ceb       *sp238CEB
	setup     *SetupShard
	admission *HolderDecisionAdmission
	ingress   *nativeFirstSupplyIngress
	current   *currentLocalView
	pa, sa    scopedAuthoritySet
	owner     []byte
	programme []byte
}

func claudeF09P3NewWorld(t *testing.T, capRaw []byte, change func(*cebBody)) *claudeF09P3World {
	t.Helper()
	return claudeF09P3NewWorldForProgramme(t, capRaw, "programme-1", change)
}

func claudeF09P3NewWorldForProgramme(t *testing.T, capRaw []byte, programme string, change func(*cebBody)) *claudeF09P3World {
	t.Helper()
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	codec := gate.codec
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	w := &claudeF09P3World{store: store, gate: gate}
	materials := make(map[string][]byte)
	refs := make(map[string]cebAuthority)
	for i, role := range []string{scopedPA, scopedSA} {
		// Existing public authority corpus; no private keys or appointment.
		fields, e := codec.unframe(qualB9Bytes(t, []string{"A_body", "C_body"}[i]), 9)
		require.NoError(t, e)
		scope, e := codec.unframe(fields[6], 3)
		require.NoError(t, e)
		scope[0], scope[2] = []byte(role), []byte(programme)
		fields[6], e = codec.frame(scope...)
		require.NoError(t, e)
		raw, e := codec.frame(fields...)
		require.NoError(t, e)
		body, e := bodies.decode(raw)
		require.NoError(t, e)
		materials[role], e = codec.frame([]byte(authorityBodyHashTag), raw)
		require.NoError(t, e)
		refs[role] = cebAuthority{purpose: body.role, setID: body.id, version: binary.BigEndian.Uint64(body.version), hash: body.hash}
		if role == scopedPA {
			w.pa, w.owner, w.programme = activationSet(body), bytes.Clone(body.owner), bytes.Clone(body.programme)
		} else {
			w.sa = activationSet(body)
		}
	}
	c01, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	w.ceb = sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.programID = []byte(programme)
		b.authorities = append(b.authorities, refs[scopedPA], refs[scopedSA])
		b.supplyAuthoritySetID = refs[scopedSA].setID
		b.tokenType = uint32(core.Fungible)
		b.transferMode, b.capabilityMatrix, b.eligibilityPolicy = c01.transferMode, c01.capabilityMatrix, c01.eligibilityPolicy
		b.maxCumulativeIssued = bytes.Clone(capRaw)
		if change != nil {
			change(b)
		}
	})
	for i, ref := range w.ceb.references {
		for role, material := range materials {
			if string(ref.Kind) == cebAuthorityKind+role {
				w.ceb.materials[i] = material
			}
		}
	}
	w.ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	coord := sp238SCoordinator(t, w.ceb.body.supplyOriginShard)
	require.Equal(t, coord.SelfId(), coord.ComputeId(w.ceb.body.supplyOrigin))
	w.setup, err = NewSetupShard(ArgsSetupShard{Accounts: store, Marshaller: codec.marshaller, Hasher: codec.hasher,
		Coordinator: coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: gate, Effects: sp238SEffects2(t, store)})
	require.NoError(t, err)
	w.admission, err = NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: store, Coordinator: coord, RecordBytes: 4096,
		Marshaller: codec.marshaller, Hasher: codec.hasher, Dependencies: gate, Setup: w.setup,
		AuthorityMaterialLimits: &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10}})
	require.NoError(t, err)
	w.ingress, err = NewClassifiedNativeInitialSupplyIngress(w.setup, w.admission)
	require.NoError(t, err)
	w.current, err = gate.current.resolve(w.ceb.body.token, w.ceb.body.epoch, w.ceb.hash)
	require.NoError(t, err)
	return w
}

func claudeF09P3Limits() initialSupplyPhysicalLimits {
	return initialSupplyPhysicalLimits{recordBytes: 4096, amountBytes: 32, certificateBytes: 2048, members: 10, argumentBytes: 8192}
}

// claudeF09P3Action is the labelled synthetic first origin-only FT issuance.
func claudeF09P3Action(w *claudeF09P3World, quantity int64) (supplyActionBody, *vmcommon.ContractCallInput) {
	origin := bytes.Clone(w.ceb.body.supplyOrigin)
	body := supplyActionBody{class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
		token: bytes.Clone(w.ceb.body.token), cebHash: bytes.Clone(w.ceb.hash), origin: origin, epoch: registrationGenesisEpoch,
		family: uint32(core.Fungible), quantity: big.NewInt(quantity), validFrom: 1000, validUntil: 2000,
		evidence: sp226Hash([]byte("TEST ONLY synthetic origin evidence"))}
	inner := &vmcommon.ContractCallInput{Function: body.function, RecipientAddr: bytes.Clone(origin),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(origin), CallValue: big.NewInt(0), CallType: vm.DirectCall,
			Arguments: [][]byte{bytes.Clone(body.token), big.NewInt(quantity).Bytes()}}}
	return body, inner
}

func (w *claudeF09P3World) view() lifecycleReadView {
	return lifecycleReadView{token: bytes.Clone(w.ceb.body.token), cebHash: bytes.Clone(w.ceb.hash), cebEpoch: w.ceb.body.epoch,
		activation: "Active", lifecycle: "SETUP", tokenType: w.ceb.body.tokenType, supplyOrigin: bytes.Clone(w.ceb.body.supplyOrigin),
		supplyOriginShard: w.ceb.body.supplyOriginShard, closurePlan: bytes.Clone(w.ceb.body.closurePlan)}
}

// TEST ONLY labelled synthetic observations of the readers owned by other
// rows (SP2-58 plane, SP2-41/42 F07 pair, F5 C-N3 head). Only nativeFacts
// produces these in product; here they stand for an installed observation.
func (w *claudeF09P3World) facts() nativeInitialSupplyActionFacts {
	ceb, err := decodeCEB(w.admission.codec, w.current.body)
	if err != nil {
		panic(err)
	}
	return nativeInitialSupplyActionFacts{current: w.current, ceb: ceb, normalPlane: true, tokenIncreaseClear: true,
		positive: nativeInitialSupplyIncreaseRequired,
		control: HolderAppliedPlaneBinding{Token: bytes.Clone(w.ceb.body.token), CEBHash: bytes.Clone(w.ceb.hash), CEBEpoch: w.ceb.body.epoch,
			NetworkDomain: sp226Hash([]byte("TEST ONLY synthetic network domain")), ActivationState: "Active", Shard: w.ceb.body.supplyOriginShard}}
}

func (w *claudeF09P3World) selection() *claudeF09P3SyntheticSelection {
	return &claudeF09P3SyntheticSelection{profile: w.ceb.body.manifest, selected: nativeInitialSupplyActionSelected{
		certificate: certificateLimits{members: 10, bytes: 2048, lifetime: 596000}, capped: true, cap: big.NewInt(1000),
		leafVersion: core.AutoBalanceEnabled, ownershipClear: true}}
}

func claudeF09P3Bound(t *testing.T, w *claudeF09P3World, selection nativeInitialSupplyActionSelection) *nativeInitialSupplyBoundAction {
	t.Helper()
	policy, err := w.ingress.newClassifiedInitialSupplyActionPolicy(selection)
	require.NoError(t, err)
	body, inner := claudeF09P3Action(w, 20)
	bound, err := policy.bindAuthenticatedOrigin(bytes.Clone(body.origin), body, inner, claudeF09P3Limits())
	require.NoError(t, err)
	return bound
}

// The owner is built only for its exact classified ingress and stays
// detached: the product ingress keeps no policy, so the entry-204 hold and
// the entry-252 standing census still refuse before any policy is read.
func TestQualClaudeF09P3ActionPolicyConstructionStaysDetached(t *testing.T) {
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	root, journal := qualSP224State(t, w.store)

	var none *nativeFirstSupplyIngress
	policy, err := none.newClassifiedInitialSupplyActionPolicy(nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, policy)
	// An ingress not tied to this holder admission is not the classified one.
	foreign := &nativeFirstSupplyIngress{setup: w.setup}
	policy, err = foreign.newClassifiedInitialSupplyActionPolicy(nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, policy)
	// No second owner for an ingress that already has one.
	w.ingress.policy = &f6UnavailableSupplyActionPolicy{}
	policy, err = w.ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, policy)
	w.ingress.policy = nil

	policy, err = w.ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.NoError(t, err)
	require.False(t, policy.IsInterfaceNil())
	require.True(t, (*nativeInitialSupplyActionPolicy)(nil).IsInterfaceNil())
	require.True(t, (*nativeInitialSupplyBoundAction)(nil).IsInterfaceNil())
	require.Nil(t, w.ingress.policy, "construction does not attach the owner")
	// An unbound owner answers no digest, and has no profile capability.
	observed, err := policy.ReadSupplyAction(&HeaderTimeContext{}, w.view(), w.ceb.hash)
	require.ErrorIs(t, err, errInitialSupplyActionUnbound)
	require.Equal(t, supplyActionPolicy{}, observed)
	require.ErrorIs(t, policy.VerifyCurrentC01SupplyProfile(&HeaderTimeContext{}, nativeInitialSupplyProfileBinding{}), errInitialSupplyActionUnbound)

	// Entry-204 hold first: the product ingress has no resource, action
	// policy or programme owner, and refuses before decoding anything.
	resources, err := w.ingress.InitialSupplyResources(&HeaderTimeContext{}, &nativeValidation.NativeOriginalSourceAuthorization{}, [2]int{1, 1})
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupplyResources{}, resources)
	plan, err := w.ingress.VerifiedInitialSupply(&HeaderTimeContext{}, &nativeTx.Transaction{}, &nativeValidation.NativeOriginalSourceAuthorization{},
		&vmcommon.ContractCallInput{}, claudeF09P3Limits())
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupply{}, plan)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Binding: only the authenticated origin's exact first FT local mint.
func TestQualClaudeF09P3ActionPolicyBindsExactAuthenticatedAction(t *testing.T) {
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	policy, err := w.ingress.newClassifiedInitialSupplyActionPolicy(w.selection())
	require.NoError(t, err)
	body, inner := claudeF09P3Action(w, 20)
	limits := claudeF09P3Limits()

	// The native source observation must match the exact original, and the
	// action comes only from the original's own call data.
	tx := &nativeTx.Transaction{SndAddr: bytes.Clone(body.origin), RcvAddr: bytes.Clone(body.origin), Value: big.NewInt(0)}
	parser := smartContract.NewArgumentParser()
	auth := &nativeValidation.NativeOriginalSourceAuthorization{}
	for name, call := range map[string]func() (*nativeInitialSupplyBoundAction, error){
		"no original": func() (*nativeInitialSupplyBoundAction, error) {
			return policy.bindInitialSupplyAction(nil, auth, parser, limits)
		},
		"no native source observation": func() (*nativeInitialSupplyBoundAction, error) {
			return policy.bindInitialSupplyAction(tx, nil, parser, limits)
		},
		"a signature-only observation": func() (*nativeInitialSupplyBoundAction, error) {
			return policy.bindInitialSupplyAction(tx, auth, parser, limits)
		},
		"no native argument parser": func() (*nativeInitialSupplyBoundAction, error) {
			return policy.bindInitialSupplyAction(tx, auth, nil, limits)
		},
		"a detached owner": func() (*nativeInitialSupplyBoundAction, error) {
			return (&nativeInitialSupplyActionPolicy{}).bindInitialSupplyAction(tx, auth, parser, limits)
		},
	} {
		bound, e := call()
		require.ErrorIs(t, e, errSupplyAccounting, name)
		require.Nil(t, bound, name)
	}

	bound, err := policy.bindAuthenticatedOrigin(bytes.Clone(body.origin), body, inner, limits)
	require.NoError(t, err)
	digest, err := exactSupplyBody(w.setup.codec, body, inner, limits.amountBytes)
	require.NoError(t, err)
	require.Equal(t, digest, bound.digest)
	payload, err := encodeExactSupplyBody(w.setup.codec, body, inner, limits.amountBytes)
	require.NoError(t, err)
	require.Equal(t, payload, bound.payload)
	require.False(t, bound.IsInterfaceNil())
	// Detached from the caller's body.
	body.token[0] ^= 1
	body.quantity.SetInt64(21)
	require.Equal(t, w.ceb.body.token, bound.body.token)
	require.Zero(t, bound.body.quantity.Cmp(big.NewInt(20)))

	other := bytes.Repeat([]byte{2}, 32)
	require.NotEqual(t, w.setup.args.Coordinator.SelfId(), w.setup.args.Coordinator.ComputeId(other))
	for name, mutate := range map[string]func(*supplyActionBody, *vmcommon.ContractCallInput, *[]byte, *initialSupplyPhysicalLimits){
		"another signer": func(_ *supplyActionBody, _ *vmcommon.ContractCallInput, s *[]byte, _ *initialSupplyPhysicalLimits) {
			(*s)[0] ^= 1
		},
		"no signer": func(_ *supplyActionBody, _ *vmcommon.ContractCallInput, s *[]byte, _ *initialSupplyPhysicalLimits) {
			*s = nil
		},
		"an origin on another shard": func(b *supplyActionBody, i *vmcommon.ContractCallInput, s *[]byte, _ *initialSupplyPhysicalLimits) {
			// The whole action is consistently that other account's.
			b.origin, *s = bytes.Clone(other), bytes.Clone(other)
			i.CallerAddr, i.RecipientAddr = bytes.Clone(other), bytes.Clone(other)
		},
		"a decrease class": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.class = supplyOrdinaryDecrease
		},
		"a terminal class": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.class = supplyTerminalDecrease
		},
		"another function": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.function = core.BuiltInFunctionESDTNFTAddQuantity
		},
		"another family": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.family = uint32(core.SemiFungible)
		},
		"a later action": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.actionNonce = 1
		},
		"a token nonce": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.nonce = 1
		},
		"a creator predecessor": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.previousNonce = 1
		},
		"a later CEB epoch": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.epoch = 2
		},
		"no inner input": func(_ *supplyActionBody, i *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			*i = vmcommon.ContractCallInput{}
		},
		"another inner caller": func(_ *supplyActionBody, i *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			i.CallerAddr = bytes.Clone(other)
		},
		"no selected physical limits": func(_ *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, l *initialSupplyPhysicalLimits) {
			*l = initialSupplyPhysicalLimits{}
		},
		// Accepted by the bind's own predicate, refused by the P05 preimage
		// owner (supplyVerifiedOperation.go:72-83) with its own error.
		"an inverted validity window": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.validUntil = b.validFrom - 1
		},
		"a zero quantity": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.quantity = big.NewInt(0)
		},
		"evidence of another width": func(b *supplyActionBody, _ *vmcommon.ContractCallInput, _ *[]byte, _ *initialSupplyPhysicalLimits) {
			b.evidence = b.evidence[:1]
		},
	} {
		b, i := claudeF09P3Action(w, 20)
		signer, l := bytes.Clone(b.origin), limits
		mutate(&b, i, &signer, &l)
		input := i
		if i.Function == "" {
			input = nil
		}
		got, e := policy.bindAuthenticatedOrigin(signer, b, input, l)
		require.ErrorIs(t, e, errSupplyAccounting, name)
		require.Nil(t, got, name)
	}
	detached := &nativeInitialSupplyActionPolicy{}
	b, i := claudeF09P3Action(w, 20)
	got, err := detached.bindAuthenticatedOrigin(bytes.Clone(b.origin), b, i, limits)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, got)
}

// Entry 264: the supplier's own success path, with real-written CEB,
// authority material and C01 data, the labelled synthetic selection and
// labelled synthetic observations of other rows' installed readers. The
// composed policy satisfies the actual native consumer predicate.
func TestQualClaudeF09P3ActionPolicyComposesExactCurrentPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		raw    []byte
		capped bool
		cap    *big.Int
	}{
		{"current cumulative cap 1000", []byte{0x03, 0xe8}, true, big.NewInt(1000)},
		{"cap exactly zero", []byte{0x00}, true, big.NewInt(0)},
		{"CEB without a cap", nil, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := claudeF09P3NewWorld(t, tc.raw, nil)
			selection := w.selection()
			selection.selected.capped, selection.selected.cap = tc.capped, tc.cap
			bound := claudeF09P3Bound(t, w, selection)
			root, journal := qualSP224State(t, w.store)
			facts, view := w.facts(), w.view()
			header := &HeaderTimeContext{}

			policy, err := bound.compose(header, view, facts)
			require.NoError(t, err)
			require.Equal(t, 1, selection.profileCalls)
			require.Equal(t, 1, selection.actionCalls)
			require.True(t, bytes.Equal(tc.raw, selection.raw))
			scope, err := w.admission.codec.frame(facts.control.NetworkDomain, w.owner, w.programme)
			require.NoError(t, err)
			require.Equal(t, scope, policy.scope)
			require.Equal(t, facts.control.NetworkDomain, policy.domain)
			require.Equal(t, bound.digest, policy.digest)
			require.True(t, sameNativeSupplyAuthoritySet(w.pa, policy.pa))
			require.True(t, sameNativeSupplyAuthoritySet(w.sa, policy.sa))
			require.Nil(t, validateProgrammeAuthorityIndependentPair(policy.pa.id, policy.sa.id, policy.pa.members, policy.sa.members))
			require.Equal(t, certificateLimits{members: 10, bytes: 2048, lifetime: 596000}, policy.limits)
			if tc.cap == nil {
				require.Nil(t, policy.cumulativeCap)
			} else {
				require.Zero(t, tc.cap.Cmp(policy.cumulativeCap))
				require.NotSame(t, tc.cap, policy.cumulativeCap)
			}
			require.Nil(t, policy.nonceCap)
			require.NotNil(t, policy.leafVersion)
			require.Equal(t, core.AutoBalanceEnabled, *policy.leafVersion)
			require.Equal(t, ordinarySupplyFactorTable{required: nativeInitialSupplyIncreaseRequired,
				notApplicable: nativeInitialSupplyIncreaseNotApplicable}, policy.factors)
			require.Equal(t, supplyFactorB3|supplyFactorC1|supplyFactorC4|supplyFactorD1|supplyFactorE1, policy.positive)
			require.NoError(t, checkOrdinarySupplyFactors(supplyOrdinaryIncrease, policy.factors, policy.positive))
			require.True(t, policy.profileResolved && policy.capability && policy.nativeOriginSigned && policy.normalPlane &&
				policy.tokenSupplyIncreaseClear && policy.ownershipClear && policy.ordinaryLifecycleAllowed)
			// Not applicable to an increase: no decrease, terminal or metadata claim.
			require.False(t, policy.tokenSupplyDecreaseClear || policy.metadataClear || policy.fulfilmentBound ||
				policy.redemptionRequirementsMet || policy.terminalFlag || policy.retireProgramInProgress)
			// The actual native consumer predicate accepts exactly this action.
			require.NoError(t, checkSupplyActionPolicy(bound.body, view, policy))

			// The native current-policy consumer's own profile binding is
			// verified by the same bound owner.
			profile, err := readNativeInitialSupplyProfileBinding(w.current, facts.ceb, view, facts.control, scope, bound.digest)
			require.NoError(t, err)
			require.NoError(t, bound.VerifyCurrentC01SupplyProfile(header, profile))
			after, afterJournal := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// Each missing, stale, mismatched or forged input refuses with no policy.
func TestQualClaudeF09P3ActionPolicyRefusesEveryUnsupportedInput(t *testing.T) {
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	root, journal := qualSP224State(t, w.store)
	header := &HeaderTimeContext{}
	compose := func(selection nativeInitialSupplyActionSelection, facts nativeInitialSupplyActionFacts, view lifecycleReadView) (supplyActionPolicy, error) {
		return claudeF09P3Bound(t, w, selection).compose(header, view, facts)
	}
	refuse := func(name string, want error, selection nativeInitialSupplyActionSelection, facts nativeInitialSupplyActionFacts, view lifecycleReadView) {
		t.Helper()
		policy, err := compose(selection, facts, view)
		require.Error(t, err, name)
		if want != nil {
			require.ErrorIs(t, err, want, name)
		}
		require.Equal(t, supplyActionPolicy{}, policy, name)
	}

	// No competent selection owner: the exact unavailable error.
	refuse("no selection owner", errInitialSupplyActionSelectionUnavailable, nil, w.facts(), w.view())
	var typedNil *claudeF09P3SyntheticSelection
	refuse("a typed-nil selection owner", errInitialSupplyActionSelectionUnavailable, typedNil, w.facts(), w.view())
	sentinel := errors.New("TEST ONLY selection source unavailable")
	s := w.selection()
	s.profileErr = sentinel
	refuse("profile selection unavailable", sentinel, s, w.facts(), w.view())
	require.Zero(t, s.actionCalls)
	s = w.selection()
	s.actionErr = sentinel
	refuse("action selection unavailable", sentinel, s, w.facts(), w.view())

	// Missing or forged native observations.
	for name, mutate := range map[string]func(*nativeInitialSupplyActionFacts){
		"no current CEB view":          func(f *nativeInitialSupplyActionFacts) { f.current = nil },
		"no decoded CEB":               func(f *nativeInitialSupplyActionFacts) { f.ceb = nil },
		"plane not observed normal":    func(f *nativeInitialSupplyActionFacts) { f.normalPlane = false },
		"token increase not clear":     func(f *nativeInitialSupplyActionFacts) { f.tokenIncreaseClear = false },
		"B3 not observed":              func(f *nativeInitialSupplyActionFacts) { f.positive &^= supplyFactorB3 },
		"C1 not observed":              func(f *nativeInitialSupplyActionFacts) { f.positive &^= supplyFactorC1 },
		"C4 not observed":              func(f *nativeInitialSupplyActionFacts) { f.positive &^= supplyFactorC4 },
		"D1 not observed":              func(f *nativeInitialSupplyActionFacts) { f.positive &^= supplyFactorD1 },
		"E1 not observed":              func(f *nativeInitialSupplyActionFacts) { f.positive &^= supplyFactorE1 },
		"a forward factor claimed":     func(f *nativeInitialSupplyActionFacts) { f.positive |= supplyFactorC2 },
		"another network domain width": func(f *nativeInitialSupplyActionFacts) { f.control.NetworkDomain = nil },
		"a short network domain":       func(f *nativeInitialSupplyActionFacts) { f.control.NetworkDomain = f.control.NetworkDomain[:4] },
		"a FAIL_SAFE plane control":    func(f *nativeInitialSupplyActionFacts) { f.control.ActivationState = "BootstrapDeny" },
		"a control of another shard":   func(f *nativeInitialSupplyActionFacts) { f.control.Shard = 2 },
		"a control of another CEB":     func(f *nativeInitialSupplyActionFacts) { f.control.CEBHash = sp226Hash([]byte("other")) },
		"a stale current epoch":        func(f *nativeInitialSupplyActionFacts) { c := *f.current; c.epoch++; f.current = &c },
		"a stale current hash": func(f *nativeInitialSupplyActionFacts) {
			c := *f.current
			c.hash = sp226Hash([]byte("x"))
			f.current = &c
		},
		"a current of another token": func(f *nativeInitialSupplyActionFacts) {
			c := *f.current
			c.token = []byte("OTHER-abcdef")
			f.current = &c
		},
		"a CEB of another token":  func(f *nativeInitialSupplyActionFacts) { c := *f.ceb; c.token = []byte("OTHER-abcdef"); f.ceb = &c },
		"a CEB of another epoch":  func(f *nativeInitialSupplyActionFacts) { c := *f.ceb; c.epoch = 2; f.ceb = &c },
		"a CEB of another family": func(f *nativeInitialSupplyActionFacts) { c := *f.ceb; c.tokenType = 1; f.ceb = &c },
		"a CEB of another origin": func(f *nativeInitialSupplyActionFacts) {
			c := *f.ceb
			c.supplyOrigin = bytes.Repeat([]byte{2}, 32)
			f.ceb = &c
		},
		"a CEB of another origin shard": func(f *nativeInitialSupplyActionFacts) { c := *f.ceb; c.supplyOriginShard = 2; f.ceb = &c },
		"a CEB of another closure plan": func(f *nativeInitialSupplyActionFacts) {
			c := *f.ceb
			c.closurePlan = []byte("burn-and-retire")
			f.ceb = &c
		},
		"a per-nonce cap on an FT":      func(f *nativeInitialSupplyActionFacts) { c := *f.ceb; c.perNonceCapPolicy = []byte{1}; f.ceb = &c },
		"a CEB without the C01 policy":  func(f *nativeInitialSupplyActionFacts) { c := *f.ceb; c.capabilityMatrix = []byte("other"); f.ceb = &c },
		"another SA set than the CEB's": func(f *nativeInitialSupplyActionFacts) { c := *f.current; c.materials = nil; f.current = &c },
	} {
		facts := w.facts()
		mutate(&facts)
		refuse(name, nil, w.selection(), facts, w.view())
	}

	// The view must be the current CEB's own view.
	view := w.view()
	view.closurePlan = []byte("burn-and-retire")
	refuse("a view of another closure plan", errSupplyAccounting, w.selection(), w.facts(), view)
	view = w.view()
	view.lifecycle = "OPEN"
	refuse("an OPEN view", nil, w.selection(), w.facts(), view)

	// The competent profile must name exactly the current retained manifest.
	for name, mutate := range map[string]func(*LocalDependencyReference){
		"another manifest kind":    func(r *LocalDependencyReference) { r.Kind = []byte("schema") },
		"another manifest id":      func(r *LocalDependencyReference) { r.ID = []byte("other-manifest") },
		"another manifest version": func(r *LocalDependencyReference) { r.Version = []byte{4} },
		"another manifest hash":    func(r *LocalDependencyReference) { r.Hash = sp226Hash([]byte("other")) },
	} {
		s := w.selection()
		mutate(&s.profile)
		refuse(name, errSupplyAccounting, s, w.facts(), w.view())
		require.Zero(t, s.actionCalls, name)
	}

	// Each selected value is checked against the authoritative data.
	for name, mutate := range map[string]func(*nativeInitialSupplyActionSelected){
		"uncapped for a capped CEB":    func(s *nativeInitialSupplyActionSelected) { s.capped = false },
		"no selected cap value":        func(s *nativeInitialSupplyActionSelected) { s.cap = nil },
		"a different cap value":        func(s *nativeInitialSupplyActionSelected) { s.cap = big.NewInt(1001) },
		"a negative cap":               func(s *nativeInitialSupplyActionSelected) { s.cap = big.NewInt(-1000) },
		"a cap wider than amounts":     func(s *nativeInitialSupplyActionSelected) { s.cap = new(big.Int).Lsh(big.NewInt(1), 8*33) },
		"no certificate members":       func(s *nativeInitialSupplyActionSelected) { s.certificate.members = 0 },
		"no certificate body bytes":    func(s *nativeInitialSupplyActionSelected) { s.certificate.bytes = 0 },
		"no certificate lifetime":      func(s *nativeInitialSupplyActionSelected) { s.certificate.lifetime = 0 },
		"a body over the envelope":     func(s *nativeInitialSupplyActionSelected) { s.certificate.bytes = 2049 },
		"an invalid leaf version":      func(s *nativeInitialSupplyActionSelected) { s.leafVersion = core.TrieNodeVersion(7) },
		"ownership assessment unclear": func(s *nativeInitialSupplyActionSelected) { s.ownershipClear = false },
	} {
		s := w.selection()
		mutate(&s.selected)
		refuse(name, errSupplyAccounting, s, w.facts(), w.view())
	}
	// A non-canonical encoding of the same value is not the CEB's cap.
	padded := claudeF09P3NewWorld(t, []byte{0x00, 0x03, 0xe8}, nil)
	policy, err := claudeF09P3Bound(t, padded, padded.selection()).compose(header, padded.view(), padded.facts())
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)
	// A cap claimed for a CEB that has none.
	uncapped := claudeF09P3NewWorld(t, nil, nil)
	policy, err = claudeF09P3Bound(t, uncapped, uncapped.selection()).compose(header, uncapped.view(), uncapped.facts())
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)
	s = uncapped.selection()
	s.selected.capped, s.selected.cap = false, big.NewInt(0)
	policy, err = claudeF09P3Bound(t, uncapped, s).compose(header, uncapped.view(), uncapped.facts())
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)

	// The pinned decoding bound for authority material is mandatory.
	w.admission.args.AuthorityMaterialLimits = nil
	refuse("no authority decoding bound", errSupplyAccounting, w.selection(), w.facts(), w.view())
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// The current manifest material itself is re-verified by content.
func TestQualClaudeF09P3ActionPolicyProfileBindingIsExact(t *testing.T) {
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	selection := w.selection()
	bound := claudeF09P3Bound(t, w, selection)
	facts, view := w.facts(), w.view()
	header := &HeaderTimeContext{}
	scope, err := w.admission.codec.frame(facts.control.NetworkDomain, w.owner, w.programme)
	require.NoError(t, err)
	profile, err := readNativeInitialSupplyProfileBinding(w.current, facts.ceb, view, facts.control, scope, bound.digest)
	require.NoError(t, err)
	require.NoError(t, bound.VerifyCurrentC01SupplyProfile(header, profile))

	for name, mutate := range map[string]func(*nativeInitialSupplyProfileBinding){
		"another digest":            func(b *nativeInitialSupplyProfileBinding) { b.digest = sp226Hash([]byte("other")) },
		"another view token":        func(b *nativeInitialSupplyProfileBinding) { b.view.token = []byte("OTHER-abcdef") },
		"an OPEN view":              func(b *nativeInitialSupplyProfileBinding) { b.view.lifecycle = "OPEN" },
		"another origin shard view": func(b *nativeInitialSupplyProfileBinding) { b.view.supplyOriginShard = 2 },
		"altered manifest material": func(b *nativeInitialSupplyProfileBinding) { b.manifestProfile.material = []byte("altered") },
		"no manifest material":      func(b *nativeInitialSupplyProfileBinding) { b.manifestProfile.material = nil },
		"another dependency kind": func(b *nativeInitialSupplyProfileBinding) {
			b.manifestProfile.reference.Kind = []byte("schema")
		},
	} {
		changed := cloneInitialSupplyProfileBinding(profile)
		mutate(&changed)
		require.ErrorIs(t, bound.VerifyCurrentC01SupplyProfile(header, changed), errSupplyAccounting, name)
	}
	require.ErrorIs(t, bound.VerifyCurrentC01SupplyProfile(nil, profile), errSupplyAccounting)
	var none *nativeInitialSupplyBoundAction
	require.ErrorIs(t, none.VerifyCurrentC01SupplyProfile(header, profile), errSupplyAccounting)
	unavailable := claudeF09P3Bound(t, w, nil)
	require.ErrorIs(t, unavailable.VerifyCurrentC01SupplyProfile(header, profile), errInitialSupplyActionSelectionUnavailable)
	// The clone is detached.
	clone := cloneInitialSupplyProfileBinding(profile)
	clone.manifestProfile.material[0] ^= 1
	clone.manifestProfile.reference.Hash[0] ^= 1
	clone.control.NetworkDomain[0] ^= 1
	require.NoError(t, bound.VerifyCurrentC01SupplyProfile(header, profile))
}

// The bound read refuses before any native read for every mismatch with
// the exact authenticated action and its current SETUP view.
func TestQualClaudeF09P3ActionPolicyBoundReadIsExact(t *testing.T) {
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	selection := w.selection()
	bound := claudeF09P3Bound(t, w, selection)
	root, journal := qualSP224State(t, w.store)
	header := &HeaderTimeContext{}
	read := func(b *nativeInitialSupplyBoundAction, h *HeaderTimeContext, view lifecycleReadView, digest []byte) {
		t.Helper()
		policy, err := b.ReadSupplyAction(h, view, digest)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, supplyActionPolicy{}, policy)
	}
	var none *nativeInitialSupplyBoundAction
	read(none, header, w.view(), bound.digest)
	read(bound, nil, w.view(), bound.digest)
	read(bound, header, w.view(), sp226Hash([]byte("another action")))
	read(bound, header, w.view(), nil)
	detached := *bound
	detached.owner = &nativeInitialSupplyActionPolicy{}
	read(&detached, header, w.view(), bound.digest)
	for name, mutate := range map[string]func(*lifecycleReadView){
		"BootstrapDeny":        func(v *lifecycleReadView) { v.activation = "BootstrapDeny" },
		"OPEN":                 func(v *lifecycleReadView) { v.lifecycle = "OPEN" },
		"another token":        func(v *lifecycleReadView) { v.token = []byte("OTHER-abcdef") },
		"another CEB hash":     func(v *lifecycleReadView) { v.cebHash = sp226Hash([]byte("other")) },
		"another CEB epoch":    func(v *lifecycleReadView) { v.cebEpoch = 2 },
		"another origin":       func(v *lifecycleReadView) { v.supplyOrigin = bytes.Repeat([]byte{2}, 32) },
		"another family":       func(v *lifecycleReadView) { v.tokenType = 1 },
		"another origin shard": func(v *lifecycleReadView) { v.supplyOriginShard = 2 },
	} {
		view := w.view()
		mutate(&view)
		policy, err := bound.ReadSupplyAction(header, view, bound.digest)
		require.ErrorIs(t, err, errSupplyAccounting, name)
		require.Equal(t, supplyActionPolicy{}, policy, name)
	}
	// With no native current control bound to the admission, the exact
	// matching action is still refused before any CEB or plane read.
	policy, err := bound.ReadSupplyAction(header, w.view(), bound.digest)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)
	require.Zero(t, selection.profileCalls)
	require.Zero(t, selection.actionCalls)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// The production native readers on the real retained setup, actual native
// current control and committed parent: a missing or unavailable plane, a
// non-EOA or absent origin account and the absent F07 pair each refuse, and
// the competent selection is never consulted before them.
func TestQualClaudeF09P3ActionPolicyNativeReadersRefuseFirst(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, true,
		func(a *HolderDecisionAdmission, h *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			in := a.inputs()
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash, activation: "Active",
				lifecycle: "SETUP", tokenType: ceb.tokenType, supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard,
				closurePlan: ceb.closurePlan}
			body := supplyActionBody{class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
				token: bytes.Clone(ceb.token), cebHash: bytes.Clone(current.hash), origin: bytes.Clone(ceb.supplyOrigin),
				epoch: registrationGenesisEpoch, family: uint32(core.Fungible), quantity: big.NewInt(20), validFrom: 1, validUntil: 2,
				evidence: sp226Hash([]byte("TEST ONLY synthetic origin evidence"))}
			inner := &vmcommon.ContractCallInput{Function: body.function, RecipientAddr: bytes.Clone(body.origin),
				VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(body.origin), CallValue: big.NewInt(0), CallType: vm.DirectCall,
					Arguments: [][]byte{bytes.Clone(body.token), big.NewInt(20).Bytes()}}}
			bind := func(admission *HolderDecisionAdmission, selection nativeInitialSupplyActionSelection) *nativeInitialSupplyBoundAction {
				ingress, e := NewClassifiedNativeInitialSupplyIngress(setup, admission)
				require.NoError(t, e)
				policy, e := ingress.newClassifiedInitialSupplyActionPolicy(selection)
				require.NoError(t, e)
				bound, e := policy.bindAuthenticatedOrigin(bytes.Clone(body.origin), body, inner, claudeF09P3Limits())
				require.NoError(t, e)
				return bound
			}
			root, journal := qualSP224State(t, a.args.Accounts)
			selection := &claudeF09P3SyntheticSelection{}

			// The product admission has no installed applied-plane owner.
			bound := bind(a, selection)
			policy, err := bound.ReadSupplyAction(h, view, bound.digest)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)

			// An unavailable plane source is final.
			unavailable := &f2UnavailableAppliedPlane{}
			detached := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source, finality: in.finality,
				nativeCurrent: in.nativeCurrent, plane: unavailable}
			policy, err = bind(detached, selection).ReadSupplyAction(h, view, bound.digest)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 1, unavailable.calls)

			// A missing native current control.
			noControl := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source, finality: in.finality}
			policy, err = bind(noControl, selection).ReadSupplyAction(h, view, bound.digest)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)

			// A labelled synthetic plane observation (TEST ONLY; SP2-58 is the
			// owner) lets the reads continue to the origin's own account facts.
			plane := &dep2PlaneReadbackSupplier{t: t, header: h, want: binding.clone()}
			detached = &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source, finality: in.finality,
				nativeCurrent: in.nativeCurrent, plane: plane}
			policy, err = bind(detached, selection).ReadSupplyAction(h, view, bound.digest)
			require.Error(t, err)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 1, plane.calls)
			// The digest and view guards refuse before any native read.
			withPlane := bind(detached, selection)
			policy, err = withPlane.ReadSupplyAction(h, view, sp226Hash([]byte("another action")))
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)
			openView := view
			openView.lifecycle = "OPEN"
			policy, err = withPlane.ReadSupplyAction(h, openView, withPlane.digest)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)
			shardView := view
			shardView.supplyOriginShard = 2
			policy, err = withPlane.ReadSupplyAction(h, shardView, withPlane.digest)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 1, plane.calls, "no native read for another digest or view")
			eoa := a.VerifyLocalHolderEOA(ceb.supplyOrigin)
			if eoa == nil {
				// B3 holds; the absent registered F07 pair refuses next.
				require.Error(t, verifyNativeFirstSupplyHolderFactors(detached, h, view))
			} else {
				require.ErrorIs(t, err, eoa)
			}

			// B3: an origin with no local EOA account on this shard is
			// refused by the actual account reader after the plane read.
			absent := bytes.Clone(body.origin)
			for absent[31]++; setup.args.Coordinator.ComputeId(absent) != setup.args.Coordinator.SelfId(); absent[31]++ {
			}
			require.ErrorIs(t, a.VerifyLocalHolderEOA(absent), ErrHolderDecisionAdmission)
			absentBody, absentInner, absentView := body, *inner, view
			absentBody.origin, absentView.supplyOrigin = bytes.Clone(absent), bytes.Clone(absent)
			absentInner.CallerAddr, absentInner.RecipientAddr = bytes.Clone(absent), bytes.Clone(absent)
			ingressB3, err := NewClassifiedNativeInitialSupplyIngress(setup, detached)
			require.NoError(t, err)
			pB3, err := ingressB3.newClassifiedInitialSupplyActionPolicy(selection)
			require.NoError(t, err)
			b3, err := pB3.bindAuthenticatedOrigin(bytes.Clone(absent), absentBody, &absentInner, claudeF09P3Limits())
			require.NoError(t, err)
			policy, err = b3.ReadSupplyAction(h, absentView, b3.digest)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 2, plane.calls)
			// B3 is final when the actual account service fails: its exact
			// storage error is returned (holderDecisionReadback.go:49-53) and
			// no later factor reader replaces it.
			store, ok := a.args.Accounts.(*qualNativeStore)
			require.True(t, ok)
			accounts := store.AccountsAdapter
			unavailableAccount := errors.New("TEST ONLY account service unavailable")
			store.AccountsAdapter = &claudeF09P3AccountFault{AccountsAdapter: accounts, address: absent, err: unavailableAccount}
			policy, err = b3.ReadSupplyAction(h, absentView, b3.digest)
			store.AccountsAdapter = accounts
			require.ErrorIs(t, err, unavailableAccount)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 3, plane.calls)

			// An unavailable serialization service while decoding the current
			// CEB refuses before the plane read.
			local := *a.codec
			local.marshaller = &f2CovMarshalFault{Marshalizer: a.codec.marshaller, err: errors.New("TEST ONLY serializer unavailable"), failAt: 1}
			faultyCodec := &HolderDecisionAdmission{args: a.args, codec: &local, source: in.source, finality: in.finality,
				nativeCurrent: in.nativeCurrent, plane: plane}
			policy, err = bind(faultyCodec, selection).ReadSupplyAction(h, view, bound.digest)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 3, plane.calls, "no plane read after a CEB decoding failure")

			// A CEB hash that is not the current one is refused at the
			// current read, before the plane.
			otherBody := body
			otherBody.cebHash = sp226Hash([]byte("not the current CEB"))
			ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, detached)
			require.NoError(t, err)
			p, err := ingress.newClassifiedInitialSupplyActionPolicy(selection)
			require.NoError(t, err)
			stale, err := p.bindAuthenticatedOrigin(bytes.Clone(body.origin), otherBody, inner, claudeF09P3Limits())
			require.NoError(t, err)
			staleView := view
			staleView.cebHash = otherBody.cebHash
			policy, err = stale.ReadSupplyAction(h, staleView, stale.digest)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, supplyActionPolicy{}, policy)
			require.Equal(t, 3, plane.calls, "a stale CEB is refused before the plane read")
			require.Zero(t, selection.profileCalls)
			require.Zero(t, selection.actionCalls)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}

// Test-scoped account service fault for one exact address; every other call
// reaches the real accounts adapter unchanged.
type claudeF09P3AccountFault struct {
	state.AccountsAdapter
	address []byte
	err     error
}

func (f *claudeF09P3AccountFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, f.address) {
		return nil, f.err
	}
	return f.AccountsAdapter.GetExistingAccount(address)
}

// Test-scoped observer around the actual classified ingress. It delegates
// every call unchanged; it only lets the test see the genuine native source
// observation that the real native transaction processor attaches.
type claudeF09P3SourceObserver struct {
	nativeInitialSupplyIngress
	calls   int
	observe func(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization)
}

func (o *claudeF09P3SourceObserver) InitialSupplyResources(header *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization, sizes [2]int) (nativeInitialSupplyResources, error) {
	o.calls++
	o.observe(header, auth)
	return o.nativeInitialSupplyIngress.InitialSupplyResources(header, auth, sizes)
}

// qualClassifiedInitialSupplyData, when set by a test, replaces the call data
// of the classified-supply original in qualNativeDirectHolderOwnerRefusesUnavailable
// before it is signed. Nil keeps the existing fixture unchanged.
var qualClassifiedInitialSupplyData func(setup *SetupShard, sender, token []byte) []byte

// claudeF09P3Payload builds a TEST ONLY labelled synthetic, structurally
// complete first-supply call data with the real P05 and certificate encoders.
// Its certificates are signed by throwaway test keys and carry no authority.
func claudeF09P3Payload(t *testing.T, setup *SetupShard, sender, token []byte, quantity int64) ([]byte, []byte, supplyActionBody) {
	t.Helper()
	limits := claudeF09P3Limits()
	codec, err := boundedInitialSupplyCodec(setup.codec, limits)
	require.NoError(t, err)
	body := supplyActionBody{class: supplyOrdinaryIncrease, function: core.BuiltInFunctionESDTLocalMint,
		token: bytes.Clone(token), cebHash: sp226Hash([]byte("TEST ONLY synthetic CEB")), origin: bytes.Clone(sender),
		epoch: registrationGenesisEpoch, family: uint32(core.Fungible), quantity: big.NewInt(quantity), validFrom: 1, validUntil: 2,
		evidence: sp226Hash([]byte("TEST ONLY synthetic origin evidence"))}
	inner := &vmcommon.ContractCallInput{Function: body.function, RecipientAddr: bytes.Clone(sender),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(sender), CallValue: big.NewInt(0), CallType: vm.DirectCall,
			Arguments: [][]byte{bytes.Clone(token), big.NewInt(quantity).Bytes()}}}
	raw, err := encodeExactSupplyBody(codec, body, inner, limits.amountBytes)
	require.NoError(t, err)
	digest, err := certificateDigest(codec, raw)
	require.NoError(t, err)
	p := supplyActionPolicy{domain: []byte("TEST ONLY codec fixture"), scope: []byte("TEST ONLY detached structure"), digest: digest}
	var frames [][]byte
	for _, role := range []string{scopedPA, scopedSA} {
		set, keys := qualF1SupplySet(t, role)
		cert := supplyActionCertificateBody(body, p, role, set)
		cert.notBefore, cert.until = 1, 2
		certRaw, e := encodeCertificateBody(codec, cert)
		require.NoError(t, e)
		certDigest, e := certificateDigest(codec, certRaw)
		require.NoError(t, e)
		var indices, signatures [][]byte
		for i := 0; i < 3; i++ {
			indices = append(indices, certificateNumber(uint64(i)))
			signatures = append(signatures, ed25519.Sign(keys[i], certDigest))
		}
		indexFrame, e := codec.frameBatch(true, indices...)
		require.NoError(t, e)
		signatureFrame, e := codec.frameBatch(true, signatures...)
		require.NoError(t, e)
		frame, e := codec.frameBatch(true, certRaw, indexFrame, signatureFrame)
		require.NoError(t, e)
		frames = append(frames, frame)
	}
	pair, err := codec.frameBatch(true, frames...)
	require.NoError(t, err)
	return []byte(fmt.Sprintf("%s@%x@%x", NativeInitialSupplyFunctionName, raw, pair)), raw, body
}

// Test-scoped parser around the native original owner's own parser. Only
// ParseCallData is replaced; it stands for a substituted or faulty service.
type claudeF09P3Parser struct {
	process.ArgumentsParser
	name string
	args [][]byte
	err  error
}

func (p *claudeF09P3Parser) ParseCallData(string) (string, [][]byte, error) {
	return p.name, p.args, p.err
}

// F1: the owner binds exactly the payload the real native processor
// authenticated. The test derives that payload from the signed call data
// on its own; every byte of the call data is bound, and no other payload
// can be substituted under the same genuine observation.
func TestQualClaudeF09P3ActionPolicyBindsExactAuthenticatedPayload(t *testing.T) {
	var data, raw []byte
	var want supplyActionBody
	qualClassifiedInitialSupplyData = func(setup *SetupShard, sender, token []byte) []byte {
		data, raw, want = claudeF09P3Payload(t, setup, sender, token, 20)
		return bytes.Clone(data)
	}
	t.Cleanup(func() { qualClassifiedInitialSupplyData = nil })
	var observer *claudeF09P3SourceObserver
	bound := 0
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			real, ok := owner.initialSupply.(*nativeFirstSupplyIngress)
			require.True(t, ok)
			native := owner.args.Source.ArgsParser
			observer = &claudeF09P3SourceObserver{nativeInitialSupplyIngress: real, observe: func(_ *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) {
				require.True(t, auth.MatchesOriginal(tx, real.setup.args.Coordinator.SelfId()))
				require.Equal(t, data, tx.Data)
				limits := claudeF09P3Limits()
				policy, err := real.newClassifiedInitialSupplyActionPolicy(nil)
				require.NoError(t, err)
				got, err := policy.bindInitialSupplyAction(tx, auth, native, limits)
				require.NoError(t, err)

				// Independent derivation from the authenticated bytes.
				parts := bytes.Split(tx.Data, []byte("@"))
				require.Len(t, parts, 3)
				require.Equal(t, NativeInitialSupplyFunctionName, string(parts[0]))
				authenticated, err := hex.DecodeString(string(parts[1]))
				require.NoError(t, err)
				require.Equal(t, raw, authenticated)
				require.Equal(t, authenticated, got.payload)
				codec, err := boundedInitialSupplyCodec(real.setup.codec, limits)
				require.NoError(t, err)
				digest, err := certificateDigest(codec, authenticated)
				require.NoError(t, err)
				require.Equal(t, digest, got.digest)
				require.Equal(t, want, got.body)
				got.payload[0] ^= 1
				require.Equal(t, raw, authenticated, "the bound payload is detached")

				// Every byte of the authenticated call data is bound.
				for i := range tx.Data {
					other := *tx
					other.Data = bytes.Clone(tx.Data)
					other.Data[i] ^= 1
					refused, e := policy.bindInitialSupplyAction(&other, auth, native, limits)
					require.Error(t, e, "byte %d", i)
					require.Nil(t, refused)
				}
				// No other payload under the same genuine observation, even
				// through a substituted parser: another valid action, the same
				// action with another certificate pair, or another encoding.
				otherData, otherRaw, _ := claudeF09P3Payload(t, real.setup, tx.SndAddr, want.token, 21)
				otherParts := bytes.Split(otherData, []byte("@"))
				otherPair, err := hex.DecodeString(string(otherParts[2]))
				require.NoError(t, err)
				pair, err := hex.DecodeString(string(parts[2]))
				require.NoError(t, err)
				for name, parser := range map[string]*claudeF09P3Parser{
					"another valid action":      {ArgumentsParser: native, name: NativeInitialSupplyFunctionName, args: [][]byte{otherRaw, pair}},
					"another certificate pair":  {ArgumentsParser: native, name: NativeInitialSupplyFunctionName, args: [][]byte{raw, otherPair}},
					"another original function": {ArgumentsParser: native, name: "OtherFunction", args: [][]byte{raw, pair}},
					"one argument only":         {ArgumentsParser: native, name: NativeInitialSupplyFunctionName, args: [][]byte{raw}},
					"an unavailable parser":     {ArgumentsParser: native, err: errors.New("TEST ONLY parser unavailable")},
					"a parser error with the exact arguments": {ArgumentsParser: native, name: NativeInitialSupplyFunctionName, args: [][]byte{raw, pair},
						err: errors.New("TEST ONLY parser failed")},
					"the exact arguments again": {ArgumentsParser: native, name: NativeInitialSupplyFunctionName, args: [][]byte{raw, pair}},
				} {
					refused, e := policy.bindInitialSupplyAction(tx, auth, parser, limits)
					if name == "the exact arguments again" {
						require.NoError(t, e, name)
						require.Equal(t, digest, refused.digest)
						continue
					}
					require.ErrorIs(t, e, errSupplyAccounting, name)
					require.Nil(t, refused, name)
				}
				// No parser: refused before any call data is read.
				refused, err := policy.bindInitialSupplyAction(tx, auth, nil, limits)
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Nil(t, refused)
				// The decoded action must still be the exact first-supply action.
				tight := limits
				tight.argumentBytes = len(raw) + len(pair) - 1
				refused, err = policy.bindInitialSupplyAction(tx, auth, native, tight)
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Nil(t, refused)
				require.Nil(t, real.policy, "binding never installs the owner")
				bound++
			}}
			owner.initialSupply = observer
		})
	require.NotNil(t, observer)
	require.Equal(t, 1, observer.calls)
	require.Equal(t, 1, bound)
}

// The genuine original of the existing classified fixture carries no
// complete P05 action: the owner refuses to bind it.
func TestQualClaudeF09P3ActionPolicyRefusesIncompleteAuthenticatedPayload(t *testing.T) {
	var observer *claudeF09P3SourceObserver
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			real, ok := owner.initialSupply.(*nativeFirstSupplyIngress)
			require.True(t, ok)
			observer = &claudeF09P3SourceObserver{nativeInitialSupplyIngress: real, observe: func(_ *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) {
				require.True(t, auth.MatchesOriginal(tx, real.setup.args.Coordinator.SelfId()))
				policy, err := real.newClassifiedInitialSupplyActionPolicy(nil)
				require.NoError(t, err)
				refused, err := policy.bindInitialSupplyAction(tx, auth, owner.args.Source.ArgsParser, claudeF09P3Limits())
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Nil(t, refused)
			}}
			owner.initialSupply = observer
		})
	require.NotNil(t, observer)
	require.Equal(t, 1, observer.calls)
}

// Every serialization call of the owner's own codec use is fail-closed: the
// P05 encoding and digest of the bound action, and the scope framing and the
// C01 reads of compose. The unfaulted run succeeds; a failure at each call
// refuses (rev17RequireReadAvailability).
func TestQualClaudeF09P3ActionPolicyCodecServiceFailures(t *testing.T) {
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	root, journal := qualSP224State(t, w.store)
	facts, view := w.facts(), w.view()
	header := &HeaderTimeContext{}
	rev17RequireReadAvailability(t, w.admission.codec, func(c *registrationRecords) error {
		admission := &HolderDecisionAdmission{args: w.admission.args, codec: c}
		ingress, err := NewClassifiedNativeInitialSupplyIngress(w.setup, admission)
		if err != nil {
			return err
		}
		policy, err := ingress.newClassifiedInitialSupplyActionPolicy(w.selection())
		if err != nil {
			return err
		}
		body, inner := claudeF09P3Action(w, 20)
		bound, err := policy.bindAuthenticatedOrigin(bytes.Clone(body.origin), body, inner, claudeF09P3Limits())
		if err != nil {
			return err
		}
		_, err = bound.compose(header, view, facts)
		return err
	})
	setupCodec := w.setup.codec
	rev17RequireReadAvailability(t, setupCodec, func(c *registrationRecords) error {
		w.setup.codec = c
		defer func() { w.setup.codec = setupCodec }()
		policy, err := w.ingress.newClassifiedInitialSupplyActionPolicy(w.selection())
		if err != nil {
			return err
		}
		body, inner := claudeF09P3Action(w, 20)
		_, err = policy.bindAuthenticatedOrigin(bytes.Clone(body.origin), body, inner, claudeF09P3Limits())
		return err
	})
	// A hashing service answering another width refuses the P05 digest.
	short := *setupCodec
	short.hasher = &claudeF09P3ShortHasher{Hasher: setupCodec.hasher}
	w.setup.codec = &short
	policy, err := w.ingress.newClassifiedInitialSupplyActionPolicy(w.selection())
	require.NoError(t, err)
	body, inner := claudeF09P3Action(w, 20)
	refused, err := policy.bindAuthenticatedOrigin(bytes.Clone(body.origin), body, inner, claudeF09P3Limits())
	w.setup.codec = setupCodec
	require.ErrorIs(t, err, errCertificate)
	require.Nil(t, refused)
	require.Same(t, setupCodec, w.setup.codec)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// An authenticated original whose P05 action names another origin than its
// signer is refused: the signer is the only origin the owner can bind.
func TestQualClaudeF09P3ActionPolicyRefusesAuthenticatedPayloadOfAnotherOrigin(t *testing.T) {
	qualClassifiedInitialSupplyData = func(setup *SetupShard, sender, token []byte) []byte {
		other := bytes.Clone(sender)
		other[0] ^= 1
		data, _, _ := claudeF09P3Payload(t, setup, other, token, 20)
		return data
	}
	t.Cleanup(func() { qualClassifiedInitialSupplyData = nil })
	var observer *claudeF09P3SourceObserver
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueInitialSupplyClassifiedWithoutOwners, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			real, ok := owner.initialSupply.(*nativeFirstSupplyIngress)
			require.True(t, ok)
			observer = &claudeF09P3SourceObserver{nativeInitialSupplyIngress: real, observe: func(_ *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) {
				require.True(t, auth.MatchesOriginal(tx, real.setup.args.Coordinator.SelfId()))
				policy, err := real.newClassifiedInitialSupplyActionPolicy(nil)
				require.NoError(t, err)
				refused, err := policy.bindInitialSupplyAction(tx, auth, owner.args.Source.ArgsParser, claudeF09P3Limits())
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Nil(t, refused)
			}}
			owner.initialSupply = observer
		})
	require.NotNil(t, observer)
	require.Equal(t, 1, observer.calls)
}

// Test-scoped hashing service returning a digest of another width.
type claudeF09P3ShortHasher struct {
	hashing.Hasher
}

func (h *claudeF09P3ShortHasher) Compute(string) []byte { return []byte{1} }
