package drwa

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Build the supply authority pair with the existing public authority corpus
// and install its bytes along with the native holder fixture's CDA/FCA bodies.
func x23SupplyCEB(t *testing.T, holder *sp238CEB, withSupplyAuthorities bool) *sp238CEB {
	t.Helper()
	sources := []*sp238CEB{holder}
	var supply *sp238CEB
	if withSupplyAuthorities {
		supply = claudeF09P3NewWorldForProgramme(t, []byte{100}, string(holder.body.programID), nil).ceb
		sources = append(sources, supply)
	}
	ceb := sp238NewCEB(t, string(holder.body.token), holder.body.epoch, string(holder.body.closurePlan), func(b *cebBody) {
		*b = *holder.body
		if supply != nil {
			b.authorities = append([]cebAuthority(nil), holder.body.authorities...)
			for _, ref := range supply.body.authorities {
				if string(ref.purpose) == scopedPA || string(ref.purpose) == scopedSA {
					b.authorities = append(b.authorities, ref)
				}
			}
			b.supplyAuthoritySetID = supply.body.supplyAuthoritySetID
			b.maxCumulativeIssued = supply.body.maxCumulativeIssued
		}
		origin := b.supplyOrigin
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{
			core.ESDTRoleLocalBurn: {origin}, core.ESDTRoleLocalMint: {origin},
		}, core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint)
	})
	for i, target := range ceb.references {
		for _, source := range sources {
			for j, ref := range source.references {
				if bytes.Equal(target.Hash, ref.Hash) {
					ceb.materials[i] = bytes.Clone(source.materials[j])
				}
			}
		}
	}
	return ceb
}

func x23SupplyAdmin(t *testing.T, w *sp241SWorld) {
	t.Helper()
	body := w.ceb.body
	w.n.put(append([]byte(adminTokenKeyPrefix), body.token...), []byte{0, 1})
	account, err := w.n.store.LoadAccount(body.supplyOrigin)
	require.NoError(t, err)
	raw, err := w.setup.codec.marshaller.Marshal(&esdt.ESDTRoles{Roles: [][]byte{
		[]byte(core.ESDTRoleLocalBurn), []byte(core.ESDTRoleLocalMint),
	}})
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(append([]byte(adminRolesKeyPrefix), body.token...), raw))
	require.NoError(t, w.n.store.SaveAccount(account))
	require.NoError(t, w.setup.VerifyLocalSetupAdminFacts(body.token, body.epoch, w.ceb.hash))
}

type x23SupplyPolicy struct {
	read func(*HeaderTimeContext, lifecycleReadView, []byte) (supplyActionPolicy, error)
}

func (p *x23SupplyPolicy) IsInterfaceNil() bool { return p == nil }

func (p *x23SupplyPolicy) ReadSupplyAction(h *HeaderTimeContext, v lifecycleReadView, digest []byte) (supplyActionPolicy, error) {
	return p.read(h, v, digest)
}

type x23SupplyProfilePolicy struct {
	*x23SupplyPolicy
	verify func(*HeaderTimeContext, nativeInitialSupplyProfileBinding) error
}

func (p *x23SupplyProfilePolicy) VerifyCurrentC01SupplyProfile(h *HeaderTimeContext, b nativeInitialSupplyProfileBinding) error {
	return p.verify(h, b)
}

type x23SupplyFrameFault struct {
	marshal.Marshalizer
	fields [][]byte
	err    error
}

func (m *x23SupplyFrameFault) Marshal(value any) ([]byte, error) {
	if frame, ok := value.(*batch.Batch); ok && slices.EqualFunc(frame.Data, m.fields, bytes.Equal) {
		return nil, m.err
	}
	return m.Marshalizer.Marshal(value)
}

func x23ReadSetupLifecycle(t *testing.T, f *claudeR31P3FullFacts) lifecycleReadView {
	t.Helper()
	setup := f.c.w.setup
	want := f.view
	host := &setupShardHost{setup: setup, token: want.token, epoch: want.cebEpoch, cebHash: want.cebHash}
	boundary, reader, _, err := setup.localState(host)
	require.NoError(t, err)
	var observed lifecycleReadView
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return reader.withCurrent(f.ctx, want.token, want.cebEpoch, want.cebHash, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
			observed = cloneLifecycleReadView(view)
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		})
	})
	require.NoError(t, err)
	require.Equal(t, want, observed)
	return observed
}

func TestQualX23SupplyCurrentPolicyRechecksNativeInputs(t *testing.T) {
	f := newClaudeR31P3FullFactsForCEB(t, nil, "SETUP",
		func(holder *sp238CEB) *sp238CEB { return x23SupplyCEB(t, holder, true) },
		func(w *sp241SWorld) { x23SupplyAdmin(t, w) })
	f.requireFull(t)
	a, view := f.c.a, x23ReadSetupLifecycle(t, f)
	setup := f.c.w.setup
	current, dependency, err := a.args.Dependencies.verifiedCurrentEpoch(view.token, view.cebEpoch)
	require.NoError(t, err)
	binding, err := a.verifyNativeHolderPlane(a.inputs(), f.ctx, view.token, view.cebEpoch, view.cebHash, dependency, current)
	require.NoError(t, err)
	material, err := readNativeSupplyAuthorityMaterial(current, a.args.AuthorityMaterialLimits)
	require.NoError(t, err)
	scope, err := a.codec.frame(binding.NetworkDomain, material.pa.owner, material.pa.programme)
	require.NoError(t, err)
	digest := sp226Hash([]byte("synthetic X23 supply action"))
	fault := errors.New("synthetic competent supply policy unavailable")

	for _, tc := range []struct {
		name         string
		readErr      error
		edit         func(*supplyActionPolicy)
		verify       func(*testing.T) error
		want         error
		wantReads    int
		wantProfiles int
	}{
		{name: "local emergency context unavailable", want: ErrEmergencyHead},
		{name: "scope encoding error", want: fault},
		{name: "competent reader error", readErr: fault, want: fault, wantReads: 1},
		{name: "C01 capability encoding unavailable", want: errInvalidRegistrationRecord, wantReads: 1},
		{name: "profile unresolved", edit: func(p *supplyActionPolicy) { p.profileResolved = false }, want: errSupplyAccounting, wantReads: 1},
		{name: "capability absent", edit: func(p *supplyActionPolicy) { p.capability = false }, want: errSupplyAccounting, wantReads: 1},
		{name: "wrong action digest", edit: func(p *supplyActionPolicy) { p.digest[0] ^= 1 }, want: errSupplyAccounting, wantReads: 1},
		{name: "wrong domain", edit: func(p *supplyActionPolicy) { p.domain[0] ^= 1 }, want: errSupplyAccounting, wantReads: 1},
		{name: "wrong scope", edit: func(p *supplyActionPolicy) { p.scope[0] ^= 1 }, want: errSupplyAccounting, wantReads: 1},
		{name: "wrong PA", edit: func(p *supplyActionPolicy) { p.pa.version++ }, want: errSupplyAccounting, wantReads: 1},
		{name: "wrong SA", edit: func(p *supplyActionPolicy) { p.sa.threshold++ }, want: errSupplyAccounting, wantReads: 1},
		{name: "no profile verifier", want: errSupplyAccounting, wantReads: 1},
		{name: "caller CEB hash changes before profile resolution", verify: func(*testing.T) error { return nil },
			want: errSupplyAccounting, wantReads: 1},
		{name: "profile verifier error", verify: func(*testing.T) error { return fault }, want: fault, wantReads: 1, wantProfiles: 1},
		{name: "current CEB pointer changes", verify: func(t *testing.T) error {
			other := qualRecordFrame(binary.BigEndian.AppendUint64(nil, view.cebEpoch), sp226Hash([]byte("different synthetic CEB")))
			sp238Put(t, f.c.n.store, current.keys[0], other)
			return nil
		}, want: errCurrentLocalDependency, wantReads: 1, wantProfiles: 1},
		{name: "activation commitment changes", verify: func(t *testing.T) error {
			key := append([]byte(registrationActivationPrefix), view.token...)
			changed := qualRecordFrame(view.token, binding.ActivationIntent, []byte(view.activation), sp226Hash([]byte("different activation commitment")))
			sp238Put(t, f.c.n.store, key, changed)
			return nil
		}, want: ErrHolderDecisionAdmission, wantReads: 1, wantProfiles: 1},
		{name: "network domain withdrawn", verify: func(t *testing.T) error {
			owner := a.inputs().nativeCurrent
			source := owner.domainSource
			t.Cleanup(func() { owner.domainSource = source })
			owner.domainSource = func() []byte { return nil }
			return nil
		}, want: ErrHolderDecisionAdmission, wantReads: 1, wantProfiles: 1},
		{name: "selected prior activation withdrawn", verify: func(t *testing.T) error {
			prior := a.inputs().finality.holderPrior
			activation := prior.activation
			t.Cleanup(func() { prior.activation = activation })
			prior.activation = func(uint32, uint64) error { return fault }
			return nil
		}, want: fault, wantReads: 1, wantProfiles: 1},
		{name: "matched current action", verify: func(*testing.T) error { return nil }, wantReads: 1, wantProfiles: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			switch tc.name {
			case "local emergency context unavailable":
				f.policy.contextErr = ErrEmergencyHead
				t.Cleanup(func() { f.policy.contextErr = nil })
			case "scope encoding error":
				marshaller := a.codec.marshaller
				t.Cleanup(func() { a.codec.marshaller = marshaller })
				a.codec.marshaller = &x23SupplyFrameFault{Marshalizer: marshaller, err: fault,
					fields: [][]byte{binding.NetworkDomain, material.pa.owner, material.pa.programme}}
			}
			root, journal := qualSP224State(t, f.c.n.store)
			beforeJournal := journal
			t.Cleanup(func() {
				require.NoError(t, f.c.n.store.RevertToSnapshot(beforeJournal))
				f.requireUnchanged(t)
			})
			reads, profiles := 0, 0
			suppliedView := cloneLifecycleReadView(view)
			policy := supplyActionPolicy{digest: bytes.Clone(digest), domain: bytes.Clone(binding.NetworkDomain),
				scope: bytes.Clone(scope), pa: activationSet(material.pa), sa: activationSet(material.sa),
				profileResolved: true, capability: true}
			base := &x23SupplyPolicy{read: func(h *HeaderTimeContext, v lifecycleReadView, d []byte) (supplyActionPolicy, error) {
				reads++
				require.Same(t, f.ctx, h)
				require.Equal(t, view, v)
				require.Equal(t, digest, d)
				v.token[0] ^= 1
				d[0] ^= 1
				if tc.name == "caller CEB hash changes before profile resolution" {
					// Keep an alias to the caller's hash and change it after the native read.
					suppliedView.cebHash[0] ^= 1
				}
				if tc.edit != nil {
					tc.edit(&policy)
				}
				if tc.name == "C01 capability encoding unavailable" {
					marshaller := a.codec.marshaller
					t.Cleanup(func() { a.codec.marshaller = marshaller })
					a.codec.marshaller = &x23SupplyFrameFault{Marshalizer: marshaller, err: fault,
						fields: [][]byte{[]byte("SETUP"), []byte(core.FungibleESDT), []byte("INITIAL_SUPPLY_INCREASE"),
							[]byte("ORIGIN_ONLY"), []byte("ORIGIN_ONLY_INITIAL_ISSUANCE")}}
				}
				return policy, tc.readErr
			}}
			reader := &nativeInitialSupplyCurrentPolicy{admission: a, setup: setup, base: base}
			if tc.verify != nil {
				reader.base = &x23SupplyProfilePolicy{x23SupplyPolicy: base, verify: func(h *HeaderTimeContext, p nativeInitialSupplyProfileBinding) error {
					profiles++
					require.Same(t, f.ctx, h)
					require.Equal(t, view, p.view)
					require.Equal(t, binding, p.control)
					require.Equal(t, digest, p.digest)
					require.Equal(t, scope, p.scope)
					require.Equal(t, f.c.w.ceb.body.manifest, p.manifestProfile.reference)
					require.Equal(t, p.manifestProfile.reference.Hash, a.codec.hasher.Compute(string(p.manifestProfile.material)))
					err := tc.verify(t)
					root, journal = qualSP224State(t, f.c.n.store)
					return err
				}}
			}
			got, err := reader.ReadSupplyAction(f.ctx, suppliedView, digest)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.Equal(t, supplyActionPolicy{}, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, policy, got)
				got.digest[0] ^= 1
				got.domain[0] ^= 1
				got.scope[0] ^= 1
				require.Equal(t, digest, policy.digest)
				require.Equal(t, binding.NetworkDomain, policy.domain)
				require.Equal(t, scope, policy.scope)
			}
			require.Equal(t, tc.wantReads, reads)
			require.Equal(t, tc.wantProfiles, profiles)
			require.Equal(t, current.hash, view.cebHash)
			require.Equal(t, []byte(sp238SToken), view.token)
			require.Equal(t, view.token, suppliedView.token)
			require.Equal(t, sp226Hash([]byte("synthetic X23 supply action")), digest)
			after, afterJournal := qualSP224State(t, f.c.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// The native admin roles, FINAL holder factors and emergency replica all
// hold, but the current CEB contains no canonical PA/SA pair.
func TestQualX23SupplyCurrentPolicyRequiresAuthorityMaterial(t *testing.T) {
	f := newClaudeR31P3FullFactsForCEB(t, nil, "SETUP",
		func(holder *sp238CEB) *sp238CEB { return x23SupplyCEB(t, holder, false) },
		func(w *sp241SWorld) { x23SupplyAdmin(t, w) })
	f.requireFull(t)
	setup := f.c.w.setup
	view := x23ReadSetupLifecycle(t, f)
	require.NoError(t, verifyNativeFirstSupplyAdminFacts(setup, view, f.c.w.ceb.body))
	base := &f6UnavailableSupplyActionPolicy{}
	reader := &nativeInitialSupplyCurrentPolicy{admission: f.c.a, setup: setup, base: base}
	policy, err := reader.ReadSupplyAction(f.ctx, view, sp226Hash([]byte("synthetic X23 supply action")))
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, policy)
	require.Zero(t, base.calls)
	f.requireUnchanged(t)
}
