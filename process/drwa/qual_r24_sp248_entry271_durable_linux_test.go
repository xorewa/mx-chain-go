//go:build linux

package drwa

import (
	"encoding/gob"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// Test-owned synthetic persistence only. These exported DTOs are not a
// product storage or wire format. Persist all inputs, not an observed-zero
// default or a regenerated history on reopen.
type qual271DiskInterest struct {
	ID, Subject string
	Quantity    *big.Int
}
type qual271DiskHolding struct {
	Programme, Subject     string
	Policy, Record, Supply uint64
	At                     HeaderMilliseconds
	Canonical              *big.Int
	Interests              []qual271DiskInterest
	Reconciled             bool
}
type qual271DiskClaim struct {
	Original, Subject, Token string
	Nonce                    uint64
	Acquired                 HeaderMilliseconds
	Quantity                 *big.Int
	Kind                     claimAttributionKind
}
type qual271DiskAllocation struct {
	Original, ID, Beneficiary string
	Quantity                  *big.Int
}
type qual271DiskRevision struct {
	Programme, Association string
	Version, Predecessor   uint64
	Claims                 []qual271DiskClaim
	Allocations            []qual271DiskAllocation
}
type qual271DiskReceipt struct {
	Original, Evidence string
	Quantity           *big.Int
	Version            uint64
}
type qual271DiskState struct {
	Programme           string
	Version             uint64
	Paths               [3][4]string
	Authority, AllNonce string
	Holdings            []qual271DiskHolding
	History             []qual271DiskRevision
	Reconciliations     []qual271DiskReceipt
}

func qual271EncodeDisk(s syntheticProgrammeControlSnapshot) qual271DiskState {
	d := qual271DiskState{Programme: s.programme, Version: s.version, Authority: s.authorityInventory, AllNonce: s.allNonceExposure}
	for i, p := range []syntheticIssuerPathEvidence{s.primary, s.secondary, s.administrative} {
		d.Paths[i] = [4]string{p.inventory, p.grants, p.outcomes, p.settlement}
	}
	for _, h := range s.holdings {
		hd := qual271DiskHolding{Programme: h.programme, Subject: h.subject, Policy: h.policyVersion, Record: h.recordVersion, Supply: h.supplyVersion, At: h.at, Canonical: h.canonicalSupply, Reconciled: h.reconciled}
		for _, e := range h.interests {
			hd.Interests = append(hd.Interests, qual271DiskInterest{e.identity, e.subject, e.quantity})
		}
		d.Holdings = append(d.Holdings, hd)
	}
	for _, r := range s.history {
		rd := qual271DiskRevision{Programme: r.snapshot.programme, Association: r.association, Version: r.snapshot.version, Predecessor: r.snapshot.predecessor}
		for _, e := range r.snapshot.entries {
			rd.Claims = append(rd.Claims, qual271DiskClaim{e.original, e.subject, e.token, e.nonce, e.lotAcquired, e.quantity, e.kind})
		}
		for _, a := range r.allocations {
			rd.Allocations = append(rd.Allocations, qual271DiskAllocation{a.original, a.identity, a.beneficiary, a.quantity})
		}
		d.History = append(d.History, rd)
	}
	for _, r := range s.reconciliations {
		d.Reconciliations = append(d.Reconciliations, qual271DiskReceipt{r.original, r.evidence, r.quantity, r.version})
	}
	return d
}
func (d qual271DiskState) decode() syntheticProgrammeControlSnapshot {
	s := syntheticProgrammeControlSnapshot{programme: d.Programme, version: d.Version, authorityInventory: d.Authority, allNonceExposure: d.AllNonce}
	for i, p := range []*syntheticIssuerPathEvidence{&s.primary, &s.secondary, &s.administrative} {
		x := d.Paths[i]
		*p = syntheticIssuerPathEvidence{x[0], x[1], x[2], x[3]}
	}
	for _, h := range d.Holdings {
		hs := syntheticHoldingsSnapshot{programme: h.Programme, subject: h.Subject, policyVersion: h.Policy, recordVersion: h.Record, supplyVersion: h.Supply, at: h.At, canonicalSupply: h.Canonical, reconciled: h.Reconciled}
		for _, e := range h.Interests {
			hs.interests = append(hs.interests, syntheticHoldingInterest{e.ID, e.Subject, e.Quantity})
		}
		s.holdings = append(s.holdings, hs)
	}
	for _, r := range d.History {
		rs := syntheticAttributionRevision{snapshot: claimAttributionSnapshot{programme: r.Programme, version: r.Version, predecessor: r.Predecessor}, association: r.Association}
		for _, e := range r.Claims {
			rs.snapshot.entries = append(rs.snapshot.entries, claimAttributionEntry{e.Original, e.Subject, e.Token, e.Nonce, e.Acquired, e.Quantity, e.Kind})
		}
		for _, a := range r.Allocations {
			rs.allocations = append(rs.allocations, syntheticClaimAllocation{a.Original, a.ID, a.Beneficiary, a.Quantity})
		}
		s.history = append(s.history, rs)
	}
	for _, r := range d.Reconciliations {
		s.reconciliations = append(s.reconciliations, syntheticReconciliationReceipt{r.Original, r.Evidence, r.Quantity, r.Version})
	}
	return s
}
func qual271Read(path string) (syntheticProgrammeControlSnapshot, error) {
	f, e := os.Open(path)
	if e != nil {
		return syntheticProgrammeControlSnapshot{}, e
	}
	defer f.Close()
	var d qual271DiskState
	if e = gob.NewDecoder(f).Decode(&d); e != nil {
		return syntheticProgrammeControlSnapshot{}, e
	}
	return d.decode(), nil
}
func qual271Write(path string, s syntheticProgrammeControlSnapshot) error {
	f, e := os.CreateTemp(filepath.Dir(path), "synthetic-271-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = gob.NewEncoder(f).Encode(qual271EncodeDisk(s))
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

type qual271FileOwner struct {
	path       string
	failCommit bool
}

func (o *qual271FileOwner) IsInterfaceNil() bool { return o == nil }
func (o *qual271FileOwner) WithSyntheticProgrammeControl(programme string, transition func(syntheticProgrammeControlSnapshot) (syntheticProgrammeControlSnapshot, error)) error {
	lock, e := os.OpenFile(o.path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return e
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	s, e := qual271Read(o.path)
	if e != nil {
		return e
	}
	if s.programme != programme {
		return errSupplyAccounting
	}
	next, e := transition(s)
	if e != nil {
		return e
	}
	if o.failCommit {
		return errors.New("synthetic external commit failure")
	}
	return qual271Write(o.path, next)
}
func TestQualR24SP248Entry271IssuerWorker(t *testing.T) {
	path, id := os.Getenv("SP248_SYNTHETIC_TEST_STORE"), os.Getenv("SP248_SYNTHETIC_TEST_ISSUER")
	if path == "" || id == "" {
		return
	}
	// Only subprocesses of the synthetic test supplier use this entry.
	e := reserveSyntheticProgrammeAcquisition(&qual271FileOwner{path: path}, &qual271Verifier{}, qual271Programme, 1, qual271Limits, syntheticHoldingInterest{id, "synthetic-A", big.NewInt(10)})
	if e == nil {
		t.Log("SYNTHETIC_RESERVATION_RETAINED")
		return
	}
	require.ErrorIs(t, e, errSupplyAccounting)
	t.Log("SYNTHETIC_RESERVATION_REFUSED")
}
func TestQualR24SP248Entry271DurableControl(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-programme")
	require.NoError(t, qual271Write(path, qual271State()))
	reopened, e := qual271Read(path)
	require.NoError(t, e)
	require.Equal(t, qual271State(), reopened)
	type run struct {
		out string
		err error
	}
	results := make(chan run, 2)
	for _, id := range []string{"synthetic-primary-reservation", "synthetic-secondary-reservation"} {
		go func(id string) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestQualR24SP248Entry271IssuerWorker$", "-test.v")
			cmd.Env = append(os.Environ(), "SP248_SYNTHETIC_TEST_STORE="+path, "SP248_SYNTHETIC_TEST_ISSUER="+id)
			out, e := cmd.CombinedOutput()
			results <- run{string(out), e}
		}(id)
	}
	retained := 0
	for i := 0; i < 2; i++ {
		r := <-results
		require.NoError(t, r.err)
		if strings.Contains(r.out, "SYNTHETIC_RESERVATION_RETAINED") {
			retained++
		} else {
			require.Contains(t, r.out, "SYNTHETIC_RESERVATION_REFUSED")
		}
	}
	require.Equal(t, 1, retained)
	before, e := qual271Read(path)
	require.NoError(t, e)
	require.Equal(t, uint64(2), before.version)
	require.Len(t, before.holdings[0].interests, 2)
	owner := &qual271FileOwner{path: path}
	v := &qual271Verifier{}
	pending := syntheticHoldingInterest{"synthetic-admin-reservation", "synthetic-A", big.NewInt(10)}
	require.ErrorIs(t, reserveSyntheticProgrammeAcquisition(owner, v, qual271Programme, 2, qual271Limits, pending), errSupplyAccounting)
	r, h := qual271Correction(before)
	// The first interest is moved, the ambiguous reservation remains under
	// its original identity instead of being discarded or released.
	h[0].interests = append([]syntheticHoldingInterest(nil), before.holdings[0].interests[1:]...)
	owner.failCommit = true
	require.Error(t, correctSyntheticProgrammeAttribution(owner, v, qual271Programme, 2, qual271Limits, r, h))
	unchanged, e := qual271Read(path)
	require.NoError(t, e)
	require.Equal(t, before, unchanged)
	owner = &qual271FileOwner{path: path}
	require.NoError(t, correctSyntheticProgrammeAttribution(owner, v, qual271Programme, 2, qual271Limits, r, h))
	after, e := qual271Read(path)
	require.NoError(t, e)
	require.Equal(t, uint64(3), after.version)
	require.Equal(t, before.history[0], after.history[0])
	require.Equal(t, r, after.history[1])
	require.Equal(t, before.holdings[0].interests[1], after.holdings[0].interests[0])
	require.ErrorIs(t, correctSyntheticProgrammeAttribution(owner, v, qual271Programme, 2, qual271Limits, r, h), errSupplyAccounting)
	require.NoError(t, validateSyntheticControl(after, qual271Limits))
	original := after.holdings[0].interests[0].identity
	require.NoError(t, reconcileSyntheticProgrammeInterest(owner, v, qual271Programme, 3, qual271Limits, syntheticReconciliationReceipt{original: original, evidence: "synthetic-reconciled-debit", quantity: big.NewInt(3)}))
	final, e := qual271Read(path)
	require.NoError(t, e)
	require.Equal(t, original, final.holdings[0].interests[0].identity)
	require.Equal(t, big.NewInt(7), final.holdings[0].interests[0].quantity)
	require.Equal(t, big.NewInt(3), final.reconciliations[0].quantity)
	require.Equal(t, after.history, final.history)

}
