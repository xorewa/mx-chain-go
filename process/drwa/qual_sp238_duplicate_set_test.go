package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238DuplicateSet makes the world's intent name its set `which` twice in
// both of its lists (body and hash), with the identity derived again.
func sp238DuplicateSet(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter, which int) {
	t.Helper()
	sp238Reintent(t, r, accounts, func(intent [][]byte) {
		bodies, hashes := qualA38Split(intent[11]), qualA38Split(intent[12])
		bodies, hashes = append(bodies, bodies[which]), append(hashes, hashes[which])
		intent[11], intent[12] = qualRecordFrame(bodies...), qualRecordFrame(hashes...)
	})
}

// sp238Resign signs the registration's three certificates for the world's
// intent as it now is.
func sp238Resign(t *testing.T, r *sp238Registration) {
	t.Helper()
	r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
	r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
	r.certificates.independent = r.sign(qualA38Message(t, r.ctx, 950, 1040), "REGISTER_TOKEN")
}

// sp238RealHost gives the world's ingress the PRODUCT convergence host with
// the product's bootstrap readiness owner as its bootstrap family owner, over
// the world's own store (the canonical reader and the block are the fixture's).
func sp238RealHost(t *testing.T, r *sp238Registration, ingress *RegistrationIngress) *ConvergenceHost {
	t.Helper()
	return sp238RealHostWith(t, r, ingress, RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100})
}

// sp238RealHostWith is sp238RealHost with the host's own limits.
func sp238RealHostWith(t *testing.T, r *sp238Registration, ingress *RegistrationIngress, limits RegistrationResourceLimits) *ConvergenceHost {
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	store := r.w.store
	phase, err := NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096,
		FieldBytes: 2048, RoleBytes: 64, MaxMembers: 8, Shards: 3})
	require.NoError(t, err)
	codec, err := newRegistrationRecords(store, m, h, 4096)
	require.NoError(t, err)
	fixture := newCanonicalTestFixture(t, 0, core.MetachainShardId)
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: store, Records: codec, Reader: fixture.reader,
		Block:  &sp223Block{epoch: r.w.header.Epoch, hash: fixture.bHash, header: fixture.w.Consumer},
		Limits: limits, EvidenceBytes: 1 << 20,
		Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilyBootstrap: phase}})
	require.NoError(t, err)
	require.True(t, host.HasFamilyOwner(ConvergenceFamilyBootstrap))
	require.NoError(t, ingress.SetConvergenceHost(host))
	return host
}

// DEFECTS item 36, corrected. Before the correction this test PINNED THE
// DEFECT as a measurement (commit 6466eed7c3): the registration below
// returned the lease's fatal class, vm.ErrDRWAExecution. It now asserts the
// corrected behaviour: an ordinary denial.
//
// An intent whose proposed authority-set lists name the admission set twice
// was admitted by the bootstrap-intent ingress when the defect was found (it
// is refused there now: owner decision 79, answer 5). Its registration,
// with the three certificates signed for that intent, on an ingress that has
// the product's convergence host with the product's bootstrap readiness
// owner: the token's readiness phase cannot be formed (the dependency
// commitment refuses two references with one key). The phase is now formed
// in the request's read-only creation check, before the lease is issued: the
// request is refused with that cause, and the transaction is an ordinary
// denial that leaves the intent OPEN and registers nothing.
//
// Control: the same world without the duplicate registers its token and
// creates its phase on the same host.
func TestQualSP238RegistrationOfAnIntentNamingASetTwiceIsAnOrdinaryDenialWithAHost(t *testing.T) {
	// The intent ingress refuses such an intent since owner decision 79,
	// answer 5 (TestQualSP238AnIntentNamingASetTwiceIsRefusedAtTheIntent); the
	// registration below is of an intent STORED before that rule (planted).
	control := sp238RegistrationNew(t, 1000, nil)
	sp238RealHost(t, control, control.install())
	code, err := control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, uint64(1), control.count())
	require.Equal(t, "CONSUMED", control.status())

	r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
		sp238DuplicateSet(t, r, accounts, 0)
		sp238Resign(t, r)
	})
	ingress := r.install()
	sp238RealHost(t, r, ingress)
	request, requestErr := ingress.request(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.Nil(t, request)
	require.ErrorIs(t, requestErr, ErrRegistrationIngress, "the request's read-only check refuses it")
	require.ErrorIs(t, requestErr, errCurrentLocalDependency)
	code, err = r.run()
	require.NoError(t, err, "not the fatal class")
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, r.count(), "no token is registered")
	require.Equal(t, "OPEN", r.status())
}

// sp238PhaseCauses are contents of an intent whose registration is otherwise
// complete (certificates signed for it) but whose bootstrap readiness phase
// cannot be formed, or whose registration with a phase the node cannot hold.
func sp238PhaseCauses(t *testing.T) map[string]func(r *sp238Registration, accounts state.AccountsAdapter) {
	return map[string]func(r *sp238Registration, accounts state.AccountsAdapter){
		"the admission set named twice": func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238DuplicateSet(t, r, accounts, 0)
		},
		"the admission set named three times": func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238DuplicateSet(t, r, accounts, 0)
			sp238DuplicateSet(t, r, accounts, 0)
		},
		"the Program Administration set named twice": func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238DuplicateSet(t, r, accounts, 1)
		},
		"a set whose listed hash is another set's": func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) {
				hashes := qualA38Split(intent[12])
				hashes[0] = bytes.Clone(hashes[1])
				intent[12] = qualRecordFrame(hashes...)
			})
		},
		"a set body that is no authority body": func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) {
				bodies, hashes := qualA38Split(intent[11]), qualA38Split(intent[12])
				bodies, hashes = append(bodies, []byte("no body")), append(hashes, qualA38Hash([]byte("no body")))
				intent[11], intent[12] = qualRecordFrame(bodies...), qualRecordFrame(hashes...)
			})
		},
	}
}

// The entry-77 sweep, phase dimension, CAUSE BY CAUSE (per-cause form after
// Lane T's reading of the first version, which counted over all causes
// together and so could not tell a cause that registered from one that was
// denied, nor which check refused it).
//
// Each cause is the FIRST transaction of a destination miniblock on a node
// whose ingress has the product's convergence host and readiness owner, then
// the ordinary transferOwnership. For each cause on its own: the request's
// read-only check is asked first and its refusing error is asserted; then the
// miniblock is processed at both attempts without a processing error, never
// the fatal class, the whole miniblock, the ordinary transaction executed,
// and the outcome that cause must have - the intent OPEN and nothing
// registered.
//
//   - THE PHASE'S OWN CAUSES, refused by the phase formed in the read-only
//     check (errCurrentLocalDependency): the admission set named twice, and
//     three times. Before the correction of DEFECTS item 36 exactly these two
//     failed the miniblock with vm.ErrDRWAExecution (record:
//     runs/before_fix_36_37_on_8a9a96a89a_product).
//   - CONTROLS OF EARLIER CHECKS, refused with errInvalidRegistrationRecord
//     with a host or without one, never reaching the phase: the Program
//     Administration set named twice, a set whose listed hash is another
//     set's, a set body that is no authority body. They are here to show that
//     the host changes nothing for them.
//   - THE LENGTH BAND, intent bodies of 3,700 to 4,040 bytes in steps of 20:
//     each length is either accepted by the request and then registers, or
//     refused by the request and then denied; once a length is refused every
//     longer one is. It was never a way to the fatal class (same record).
//
// Control: the unchanged world's registration in the same miniblock
// registers its token.
func TestQualSP238SweepAPhaseThatCannotBeFormedNeverFailsTheMiniblock(t *testing.T) {
	host := func(r *sp238Registration) { sp238RealHost(t, r, r.w.candidate.ingress) }
	block := func(change func(r *sp238Registration, accounts state.AccountsAdapter)) *lanetBlock {
		return lanetBlockBuildSeeded(t, func(b *lanetBlock) {
			w := b.bw.w
			b.entries = append(b.entries, lanetBlockEntry{"1 registration", w.tx, w.receipt, w.hash})
		}, nil, change, host)
	}
	control := block(nil).run(t, 1)
	require.Empty(t, control.Err)
	require.Equal(t, 1, control.Index)
	require.Equal(t, "CONSUMED", control.IntentStatus)
	require.Equal(t, uint64(1), control.RegistryCount)
	require.Equal(t, "successor (transferOwnership executed)", control.AAAOwner)

	// one runs one cause: the request's answer, then the miniblock twice.
	one := func(label string, cause func(r *sp238Registration, accounts state.AccountsAdapter)) (requestErr error, registered bool) {
		change := func(r *sp238Registration, accounts state.AccountsAdapter) {
			cause(r, accounts)
			sp238Resign(t, r)
		}
		probe := block(change)
		request, requestErr := probe.r.w.candidate.ingress.request(sp238DirectLease(t, probe.r), sp238DirectInput(t, probe.r))
		require.Equal(t, requestErr == nil, request != nil, label)
		b := block(change)
		snapshot := b.bw.w.store.JournalLen()
		for attempt := 1; attempt <= 2; attempt++ {
			result := b.run(t, attempt)
			require.Empty(t, result.Err, "%s, attempt %d", label, attempt)
			require.False(t, result.IsDRWA, "%s, attempt %d: never the fatal class", label, attempt)
			require.Equal(t, 1, result.Index, "%s, attempt %d: the whole miniblock", label, attempt)
			require.Equal(t, "successor (transferOwnership executed)", result.AAAOwner, "%s, attempt %d", label, attempt)
			if requestErr == nil {
				require.Equal(t, uint64(1), result.RegistryCount, "%s, attempt %d: accepted by the request, it registers", label, attempt)
				require.Equal(t, "CONSUMED", result.IntentStatus, "%s, attempt %d", label, attempt)
			} else {
				require.Zero(t, result.RegistryCount, "%s, attempt %d: refused by the request, nothing registered", label, attempt)
				require.Equal(t, "OPEN", result.IntentStatus, "%s, attempt %d", label, attempt)
			}
			require.NoError(t, b.bw.w.store.RevertToSnapshot(snapshot))
		}
		return requestErr, requestErr == nil
	}

	causes := sp238PhaseCauses(t)
	require.Len(t, causes, 5)
	refusedBy := map[string]error{
		// The phase's own causes.
		"the admission set named twice":       errCurrentLocalDependency,
		"the admission set named three times": errCurrentLocalDependency,
		// Controls of earlier checks.
		"the Program Administration set named twice": errInvalidRegistrationRecord,
		"a set whose listed hash is another set's":   errInvalidRegistrationRecord,
		"a set body that is no authority body":       errInvalidRegistrationRecord,
	}
	require.Len(t, refusedBy, len(causes))
	for label, expected := range refusedBy {
		cause, known := causes[label]
		require.True(t, known, label)
		requestErr, registered := one(label, cause)
		require.False(t, registered, label)
		require.ErrorIs(t, requestErr, ErrRegistrationIngress, label)
		require.ErrorIs(t, requestErr, expected, "%s: the check that refuses it", label)
	}

	// The length band, each length on its own.
	firstRefused, lastRegistered := 0, 0
	for size := 3700; size <= 4040; size += 20 {
		size := size
		label := fmt.Sprintf("an intent body of %d bytes", size)
		requestErr, registered := one(label, func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) {
				intent[3] = append(bytes.Clone(intent[3]), bytes.Repeat([]byte{'n'}, size-len(sp238LongFrame(intent...)))...)
			})
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), sp238LongFrame(r.ctx.intentBody, []byte("OPEN"), nil))
		})
		if registered {
			require.Zero(t, firstRefused, "%s: a longer body than a refused one is refused too", label)
			lastRegistered = size
			continue
		}
		require.ErrorIs(t, requestErr, ErrRegistrationIngress, label)
		if firstRefused == 0 {
			firstRefused = size
			t.Logf("SP2-38_PHASE_SWEEP the first refused length: %d bytes, by %v", size, requestErr)
		}
	}
	t.Logf("SP2-38_PHASE_SWEEP lengths: the longest that registers %d, the first refused %d", lastRegistered, firstRefused)
	require.Positive(t, lastRegistered, "the band reaches bodies that register (its control)")
	require.Positive(t, firstRefused, "and bodies that are refused")
}

// Owner decision 79, answer 5: "Refuse duplicates at the intent". The
// bootstrap-intent ingress refuses an intent whose proposed-set list names
// one authority set (identifier and version) more than once - the admission
// set twice, three times, the Program Administration set twice - with the
// rule's own cause, through the processor an ordinary denial, and stores
// nothing. Control: the world's intent, each set once, is stored OPEN. The
// proofs of every refused intent are built for that intent, so that only the
// duplicate stands between the transaction and its acceptance; before the
// rule the first two were ACCEPTED (DEFECTS item 36).
func TestQualSP238AnIntentNamingASetTwiceIsRefusedAtTheIntent(t *testing.T) {
	control := sp238IntentNew(t, 0, nil)
	control.install()
	code, err := control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "control: each set once")
	require.Equal(t, "OPEN", control.status())

	for label, which := range map[string][]int{
		"the admission set twice":              {0},
		"the admission set three times":        {0, 0},
		"the Program Administration set twice": {1},
		"both sets twice":                      {0, 1},
	} {
		r := sp238IntentNew(t, 0, func(r *sp238Registration, accounts state.AccountsAdapter) {
			for _, index := range which {
				sp238DuplicateSet(t, r, accounts, index)
			}
			// sp238Reintent plants the OPEN record; the intent transaction
			// must find none.
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), nil)
		})
		ingress := r.install()
		require.Empty(t, r.stored(), label)
		gas, intentErr := ingress.intent(sp238DirectLease(t, r), sp238DirectInput(t, r))
		require.Zero(t, gas, label)
		require.ErrorIs(t, intentErr, ErrRegistrationIngress, label)
		require.ErrorIs(t, intentErr, errDuplicateAuthoritySet, "%s: refused by the rule", label)
		code, err = r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Empty(t, r.stored(), "%s: nothing stored", label)
	}

	// The rule's function on its own.
	r := sp238IntentNew(t, 0, nil)
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(records, authorityBodyBounds{4096, 2048, 64, 8})
	require.NoError(t, err)
	raws := qualA38Split(qualA38Split(r.ctx.intentBody)[11])
	require.Len(t, raws, 2)
	require.NoError(t, distinctAuthoritySets(records, bodies, raws))
	require.ErrorIs(t, distinctAuthoritySets(records, bodies, append(raws, raws[1])), errDuplicateAuthoritySet)
	require.ErrorIs(t, distinctAuthoritySets(records, bodies, append(raws, []byte("no body"))), errInvalidRegistrationRecord)
	// One set under two roles: the admission set's body with only its role
	// changed - the same identifier and version - is the same set to the
	// rule (the role is not part of its key).
	body := qualA38Split(raws[0])
	scope := qualA38Split(body[6])
	scope[0] = []byte("another role")
	body[6] = qualRecordFrame(scope...)
	underAnotherRole := qualRecordFrame(body...)
	first, err := bodies.decode(raws[0])
	require.NoError(t, err)
	second, err := bodies.decode(underAnotherRole)
	require.NoError(t, err, "premise: it is an authority body")
	require.Equal(t, first.id, second.id)
	require.Equal(t, first.version, second.version)
	require.NotEqual(t, first.role, second.role)
	require.NotEqual(t, first.hash, second.hash)
	require.ErrorIs(t, distinctAuthoritySets(records, bodies, [][]byte{raws[0], raws[1], underAnotherRole}), errDuplicateAuthoritySet)
	require.NoError(t, distinctAuthoritySets(records, bodies, [][]byte{underAnotherRole, raws[1]}), "control: on its own it is one set")
	require.ErrorIs(t, distinctAuthoritySets(nil, bodies, raws), errInvalidRegistrationRecord)
	require.ErrorIs(t, distinctAuthoritySets(records, nil, raws), errInvalidRegistrationRecord)
}
