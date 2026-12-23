package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RegistrationVerifier is the mandatory trusted ingress adapter for Part A
// L2199-2209/L2220-2234. Its DRWA-defined purpose discriminators below are
// construction inputs, not allocated certificate/wire enums. It must verify
// native issuer origin, canonical OPEN intent, CURRENT lawful scoped admission,
// fresh admission and intent-bound PA and independent REGISTER_TOKEN proofs,
// actual family/profile support and aggregate resource admission respectively.
// All checks bind this exact immutable body, creation digest and native time.
// It must be read-only and cannot commit/publish or replace the native owner.
//
// There is no default implementation. In particular, a requester-supplied
// boolean, address, roster or digest is never this adapter. D01 appointments,
// canonical import/finality and real route admission remain prerequisites;
// synthetic qualification adapters are not those protocol facts.
type RegistrationVerifier interface {
	VerifyRegistration(purpose string, intentID, intentHash, intentBody, creationDigest, proof []byte,
		at HeaderMilliseconds, epoch uint32) error
	IsInterfaceNil() bool
}

// RegistrationProofs transports untrusted evidence; no field is an authority.
type RegistrationProofs struct {
	CanonicalIntent, Issuer, CurrentAdmission, Admission, ProgramAdministration, Independent, Support, Resources []byte
}

func (p RegistrationProofs) values() [][]byte {
	return [][]byte{p.CanonicalIntent, p.Issuer, p.CurrentAdmission, p.Admission,
		p.ProgramAdministration, p.Independent, p.Support, p.Resources}
}

// RegistrationAdmission couples the existing T19 creator contract to the
// Part A L2199-2218 first-effect checks. It adds no journal or public bypass.
// The native registration endpoint supplies this owner, never transaction data.
type RegistrationAdmission struct {
	owner       *RegistrationIntentOwner
	source      HeaderTimeSource
	domain      []byte
	enableEpoch uint32
	verifier    RegistrationVerifier
	proofs      [][]byte
	limits      RegistrationResourceLimits
	admission   *admissionConsumption
}

// RegistrationResourceLimits binds the existing GLOBAL scoped/intent budget,
// not a per-programme reservation. All retained states consume it permanently.
// Values come from the actual configured profile; R7 experiments select them
// explicitly. Permanent registry count/marker growth has T19's separate maxEver
// bound. Provision/reconcile this existing budget before admitting the owner.
type RegistrationResourceLimits struct {
	Records, RetainedBytes, NewRecordsPerEpoch uint64
}

// WithRegistrationAdmission binds one actual native time/account owner. Domain,
// epoch, verifier and manager are trusted configured inputs, without defaults.
// Experimental selections need R7; competent admission is still separate.
func (o *RegistrationIntentOwner) WithRegistrationAdmission(source HeaderTimeSource, domain []byte,
	enableEpoch uint32, limits RegistrationResourceLimits, verifier RegistrationVerifier, proofs RegistrationProofs) (*RegistrationAdmission, error) {
	if o == nil || o.records == nil || o.boundary == nil || o.guard != nil || check.IfNil(o.registration) ||
		check.IfNil(source) || source.GetAccountsAdapter() != o.records.state.accounts || check.IfNil(verifier) ||
		len(domain) == 0 || len(domain) > o.records.maxBytes || limits.Records == 0 || limits.RetainedBytes == 0 || limits.NewRecordsPerEpoch == 0 {
		return nil, errInvalidRegistrationRecord
	}
	remaining := o.records.maxBytes
	owned := make([][]byte, 0, 8)
	for _, proof := range proofs.values() {
		if len(proof) == 0 || len(proof) > remaining {
			return nil, errInvalidRegistrationRecord
		}
		remaining -= len(proof)
		owned = append(owned, bytes.Clone(proof))
	}
	return &RegistrationAdmission{owner: o, source: source, domain: bytes.Clone(domain),
		enableEpoch: enableEpoch, limits: limits, verifier: verifier, proofs: owned}, nil
}

func (a *RegistrationAdmission) IsInterfaceNil() bool { return a == nil }

// RegisterTokenForAuthenticatedCreation is the native endpoint's distinct
// structural contract: a bare T19 identity owner cannot satisfy it. Bind the
// actual endpoint arguments, not a caller-asserted body digest.
func (a *RegistrationAdmission) RegisterTokenForAuthenticatedCreation(intentID, creationBody,
	issuer, manager, family, profile, name, ticker []byte, decimals uint32,
	create func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) error {
	digest, err := a.authenticatedCreationDigest(intentID, creationBody)
	if err != nil {
		return err
	}
	return a.RegisterTokenForCommittedCreation(issuer, manager, family, profile, name, ticker, decimals, digest, create)
}

func (a *RegistrationAdmission) authenticatedCreationDigest(intentID, creationBody []byte) ([]byte, error) {
	if a == nil || a.owner == nil || a.owner.records == nil || !bytes.Equal(intentID, a.owner.id) || len(creationBody) == 0 ||
		len(creationBody) > a.owner.records.maxBytes {
		return nil, errInvalidRegistrationRecord
	}
	return a.owner.records.hasher.Compute(string(creationBody)), nil
}

// verifyCreation is the creation guard's one set of checks, read-only: the
// canonical OPEN intent at the evaluated header, the covered admission and
// every registration proof. It runs inside the header-time lease.
func (a *RegistrationAdmission) verifyCreation(bound *RegistrationIntentOwner, context *HeaderTimeContext, stores []state.AccountsAdapter,
	purposes []string, digest []byte) (uint32, error) {
	at, epoch, err := scopedAdmissionTime(context)
	if err != nil {
		return 0, err
	}
	intent, err := bound.records.intent(bound.id)
	if err != nil {
		return 0, err
	}
	if intent == nil || epoch < a.enableEpoch || intent.status != "OPEN" || at > intent.body.expiry ||
		!bytes.Equal(intent.digest, bound.digest) || !bytes.Equal(intent.body.networkDomain, a.domain) {
		return 0, errInvalidRegistrationRecord
	}
	// F04: an effective withdrawal of the intent-bound admission refuses
	// the registration before any proof is looked at.
	if err = a.coveredAdmission(context, intent.body); err != nil {
		return 0, err
	}
	for i, purpose := range purposes {
		if err = verifyRegistrationState(stores, func() error {
			return a.verifier.VerifyRegistration(purpose, bytes.Clone(bound.id), bytes.Clone(bound.digest),
				bytes.Clone(intent.encoded), bytes.Clone(digest), bytes.Clone(a.proofs[i]), at, epoch)
		}); err != nil {
			return 0, err
		}
	}
	return epoch, nil
}

// checkAuthenticatedCreation is the read-only form of the creation guard for
// the exact call: every check registerTokenForAuthenticatedCreationOwned makes
// before the creator runs, and no write. The owner's guard repeats them all
// inside the journal.
//
// It also charges, read-only, the three records the consumption will retain,
// for a token identifier of the length the creator gives this ticker (the
// ticker, a hyphen and six characters): a registration the retained budget
// cannot hold is refused before the creator runs.
func (a *RegistrationAdmission) checkAuthenticatedCreation(context *HeaderTimeContext, intentID, creationBody, manager, ticker []byte) error {
	if context == nil {
		return errInvalidMetaContext
	}
	digest, err := a.authenticatedCreationDigest(intentID, creationBody)
	if err != nil {
		return err
	}
	purposes := registrationCreationPurposes()
	if check.IfNil(a.source) || check.IfNil(a.verifier) || len(a.proofs) != len(purposes) || a.owner.boundary == nil {
		return errInvalidRegistrationRecord
	}
	current, err := a.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	if current != context {
		return ErrInactiveHeaderTime
	}
	_, err = withHeaderTime(a.source, context, func() (*vmcommon.VMOutput, error) {
		epoch, verifyErr := a.verifyCreation(a.owner, context, a.owner.boundary.stores, purposes, digest)
		if verifyErr != nil {
			return nil, verifyErr
		}
		records := a.owner.records
		intent, verifyErr := records.intent(a.owner.id)
		if verifyErr != nil || intent == nil {
			return nil, keepNodeLocalFault(verifyErr, errInvalidRegistrationRecord)
		}
		token := append(append(bytes.Clone(ticker), '-'), "000000"...)
		writes, verifyErr := records.consumptionWrites(a.owner.id, intent, token, manager)
		if verifyErr != nil {
			return nil, verifyErr
		}
		account, verifyErr := records.state.systemAccount()
		if verifyErr != nil {
			return nil, verifyErr
		}
		// Everything the creation's journal will retain on the chain-global
		// budget, as ONE list in the order it is written, asked before the
		// lease is issued (DEFECTS item 37): the consumption's records, the
		// funding record of the member's registry delta, the record of the
		// creator's withheld results, and the host's records of the bootstrap
		// readiness phase. A budget that cannot hold
		// the whole registration refuses it here, an ordinary denial, and not
		// inside the journal.
		// The owner's registration is the lease's CANDIDATE on a node
		// (registrationCandidate.BindIntent) and the writer itself where an
		// owner is bound to it directly: both answer. A registration that
		// cannot say what its funding retains is refused, never passed over.
		funded, answers := a.owner.registration.(interface {
			fundingWrite(account state.UserAccountHandler, tokenID []byte) ([]scopedAdmissionWrite, error)
			withheldWrite(tokenID []byte) ([]scopedAdmissionWrite, error)
		})
		if !answers {
			return nil, errInvalidRegistrationRecord
		}
		funding, fundingErr := funded.fundingWrite(account, token)
		if fundingErr != nil {
			return nil, fundingErr
		}
		writes = append(writes, funding...)
		// The record of the creator's withheld results, at its bound: its
		// real size is known only after the creator ran.
		withheld, withheldErr := funded.withheldWrite(token)
		if withheldErr != nil {
			return nil, withheldErr
		}
		writes = append(writes, withheld...)
		if a.owner.convergence != nil {
			// The phase is formed here first (DEFECTS item 36): an intent
			// whose phase cannot be formed is refused before the lease is
			// issued. The host is asked with ITS limits for the whole list.
			phase, phaseErr := a.owner.convergence.check(a.owner, token, writes)
			if phaseErr != nil {
				return nil, phaseErr
			}
			writes = append(writes, phase...)
		}
		return nil, a.resourceBudget(records).admitsRecords(account, epoch, true, writes...)
	})
	return err
}

// The native caller retains the output in its original operation; this method
// never commits or promotes a registry projection. Each existing proof remains
// mandatory, including canonical OPEN, current admission and current support.
func (a *RegistrationAdmission) registerTokenForAuthenticatedCreationOwned(operation *rollbackOperation, context *HeaderTimeContext,
	intentID, creationBody, issuer, manager, family, profile, name, ticker []byte, decimals uint32,
	create func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	if operation == nil || context == nil {
		return nil, errInvalidMetaContext
	}
	digest, err := a.authenticatedCreationDigest(intentID, creationBody)
	if err != nil {
		return nil, err
	}
	bound, err := a.bindCreationGuard(digest, context)
	if err != nil {
		return nil, err
	}
	return bound.registerTokenForCommittedCreation(operation, issuer, manager, family, profile, name, ticker, decimals, digest, create)
}

// RegisterTokenForCommittedCreation preserves the native structural creator
// contract. All checks and the COMPLETE creation/consumption/count operation
// share T04 and T42's lease, including the final post-write invalidation check.
func (a *RegistrationAdmission) RegisterTokenForCommittedCreation(issuer, manager, family,
	profile, name, ticker []byte, decimals uint32, bodyDigest []byte,
	create func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) error {
	bound, err := a.bindCreationGuard(bodyDigest, nil)
	if err != nil {
		return err
	}
	return bound.RegisterTokenForCommittedCreation(issuer, manager, family, profile, name, ticker, decimals, bodyDigest, create)
}

func (a *RegistrationAdmission) bindCreationGuard(bodyDigest []byte, expected *HeaderTimeContext) (*RegistrationIntentOwner, error) {
	if a == nil || a.owner == nil || a.owner.records == nil || len(bodyDigest) != a.owner.records.hasher.Size() {
		return nil, errInvalidRegistrationRecord
	}
	digest := bytes.Clone(bodyDigest)
	bound := *a.owner
	// A private per-invocation codec binds resource growth to this exact native
	// epoch/operation; other handles retain their original lower-level contract.
	codec := *bound.records
	bound.records = &codec
	bound.guard = func(stores []state.AccountsAdapter, execute func() (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
		purposes := registrationCreationPurposes()
		if check.IfNil(a.source) || check.IfNil(a.verifier) || len(a.proofs) != len(purposes) {
			return nil, errInvalidRegistrationRecord
		}
		context, err := a.source.EvaluatedHeaderTimeContext()
		if err != nil {
			return nil, err
		}
		if expected != nil && context != expected {
			return nil, ErrInactiveHeaderTime
		}
		return withHeaderTime(a.source, context, func() (*vmcommon.VMOutput, error) {
			epoch, err := a.verifyCreation(&bound, context, stores, purposes, digest)
			if err != nil {
				return nil, err
			}
			budget := a.resourceBudget(&codec)
			codec.retain = func(account state.UserAccountHandler, writes ...scopedAdmissionWrite) error {
				return budget.retainRecords(account, epoch, true, writes...)
			}
			return execute()
		})
	}
	return &bound, nil
}

func (a *RegistrationAdmission) resourceBudget(codec *registrationRecords) *scopedAdmissionRecords {
	return &scopedAdmissionRecords{codec: codec, limits: scopedAdmissionLimits{recordBytes: codec.maxBytes,
		records: a.limits.Records, retainedBytes: a.limits.RetainedBytes, newRecordsPerEpoch: a.limits.NewRecordsPerEpoch}}
}

// RetainBootstrapIntent is the D07 retained-creation boundary for the trusted
// bootstrap producer, before a new OPEN record exists. BOOTSTRAP_INTENT must
// authenticate the separate Step-1 issuer/current admission/proposed-set mandates
// (Part A L2133-2177); it is not a canonical-final registration certificate.
// The same native global budget used by scoped admission counts every retained
// intent, regardless of later expiry/cancellation/consumption. No eviction,
// per-platform reservation, new deposit, reset, or slot reuse is introduced.
func (a *RegistrationAdmission) RetainBootstrapIntent(encoded, proof []byte) error {
	if err := a.checkBootstrapIntentInput(encoded, proof); err != nil {
		return err
	}
	// The standalone owner retains its original entry point. Native ingress
	// already holding the operation uses retainBootstrapIntentOwned instead.
	return a.owner.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		context, err := a.source.EvaluatedHeaderTimeContext()
		if err != nil {
			return nil, err
		}
		return nil, a.retainBootstrapIntentOwned(operation, context, encoded, proof)
	})
}

func (a *RegistrationAdmission) checkBootstrapIntentInput(encoded, proof []byte) error {
	if a == nil || a.owner == nil || a.owner.records == nil || a.owner.boundary == nil ||
		len(encoded) == 0 || len(proof) == 0 || len(encoded) > a.owner.records.maxBytes || len(proof) > a.owner.records.maxBytes {
		return errInvalidRegistrationRecord
	}
	return nil
}

// retainBootstrapIntentOwned performs the same closed write set on the original
// native journal and evaluated header. It cannot release output or commit.
func (a *RegistrationAdmission) retainBootstrapIntentOwned(operation *rollbackOperation, context *HeaderTimeContext, encoded, proof []byte) error {
	return a.retainBootstrapIntentArgumentsOwned(operation, context, [][]byte{encoded, proof}, nil)
}

// retainBootstrapIntentWithProofsOwned joins the private Step 1 proof families
// to the existing retention writer, on the original operation's single lease.
// The native registration verifier remains mandatory for the owning checks.
func (a *RegistrationAdmission) retainBootstrapIntentWithProofsOwned(operation *rollbackOperation, context *HeaderTimeContext,
	proofs bootstrapIntentProofInputs, args [][]byte) error {
	return a.retainBootstrapIntentArgumentsOwned(operation, context, args, &proofs)
}

func (a *RegistrationAdmission) retainBootstrapIntentArgumentsOwned(operation *rollbackOperation, context *HeaderTimeContext,
	args [][]byte, proofs *bootstrapIntentProofInputs) error {
	if a == nil || a.owner == nil || a.owner.records == nil || a.owner.records.state == nil {
		return errInvalidRegistrationRecord
	}
	return operation.withWrite(a.owner.boundary, a.owner.records.state.accounts, func() error {
		return a.bootstrapIntentRetention(context, args, proofs, true)
	})
}

// bootstrapIntentRetention is the retention's one body. apply false gives its
// read-only form: every check, the retained budget included, and no write.
func (a *RegistrationAdmission) bootstrapIntentRetention(context *HeaderTimeContext, args [][]byte, proofs *bootstrapIntentProofInputs, apply bool) error {
	{
		if len(args) != 2 || check.IfNil(a.verifier) {
			return errInvalidRegistrationRecord
		}
		if err := a.checkBootstrapIntentInput(args[0], args[1]); err != nil {
			return err
		}
		encoded, proof := bytes.Clone(args[0]), bytes.Clone(args[1])
		_, err := withHeaderTime(a.source, context, func() (*vmcommon.VMOutput, error) {
			at, epoch, err := scopedAdmissionTime(context)
			if err != nil {
				return nil, err
			}
			records := a.owner.records
			body, err := records.decodeBody(encoded)
			if err != nil {
				return nil, err
			}
			_, digest, id, err := records.identity(body)
			if err != nil || epoch < a.enableEpoch || !bytes.Equal(id, a.owner.id) || !bytes.Equal(digest, a.owner.digest) ||
				!bytes.Equal(body.networkDomain, a.domain) || at > body.expiry {
				return nil, errInvalidRegistrationRecord
			}
			if proofs != nil {
				if proofs.records == nil || proofs.records.boundary != a.owner.boundary || proofs.records.codec != records {
					return nil, errInvalidMetaContext
				}
				if err = proofs.codec.verifyBootstrapIntentArgumentsInHeader(proofs.records, context, proofs.provider,
					proofs.admission, proofs.independentRole, proofs.independentLineage, [][]byte{encoded, proof}, at, epoch); err != nil {
					return nil, err
				}
			}
			if err = verifyRegistrationState(a.owner.boundary.stores, func() error {
				return a.verifier.VerifyRegistration("BOOTSTRAP_INTENT", bytes.Clone(id), bytes.Clone(digest), bytes.Clone(encoded), nil, bytes.Clone(proof), at, epoch)
			}); err != nil {
				return nil, err
			}
			account, err := records.state.systemAccount()
			if err != nil {
				return nil, err
			}
			key := append([]byte(registrationIntentPrefix), id...)
			old, _, err := account.RetrieveValue(key)
			if err != nil {
				return nil, err
			}
			value, err := records.frame(encoded, []byte("OPEN"), nil)
			if err != nil {
				return nil, err
			}
			if len(old) != 0 {
				// Step 1 permits only the exact existing OPEN record as a
				// no-write replay, after current authorization/time checks.
				// A consumed/cancelled or conflicting record never reopens.
				if bytes.Equal(old, value) {
					return nil, nil
				}
				return nil, errInvalidRegistrationRecord
			}
			if !apply {
				return nil, a.resourceBudget(records).admitsRecords(account, epoch, false, scopedAdmissionWrite{key, value})
			}
			return nil, a.resourceBudget(records).retain(account, epoch, scopedAdmissionWrite{key, value})
		})
		return err
	}
}

// Authentication callbacks cannot mutate ANY participating native store, even
// through a retained alias. Native roots plus journal positions cover the full
// owned state, including a same-value save/ABA journal entry. On rejection T04
// restores every store; rollback failure retains the existing poison latch.
func verifyRegistrationState(stores []state.AccountsAdapter, verify func() error) error {
	return verifyReadOnlyNativeState(stores, verify, errInvalidRegistrationRecord)
}

func verifyReadOnlyNativeState(stores []state.AccountsAdapter, verify func() error, mutationErr error) error {
	roots, journals := make([][]byte, len(stores)), make([]int, len(stores))
	for i, store := range stores {
		root, err := store.RootHash()
		if err != nil {
			return vm.DRWALocalRecordFault("read-only native state root", err)
		}
		roots[i], journals[i] = bytes.Clone(root), store.JournalLen()
	}
	verificationErr := verify()
	for i, store := range stores {
		root, err := store.RootHash()
		if err != nil {
			return vm.DRWALocalRecordFault("read-only native state root recheck", err)
		}
		if store.JournalLen() != journals[i] || !bytes.Equal(root, roots[i]) {
			// A read-only verification changed this node's own native
			// state under the read: the execution context changed (S3,
			// error class rules r1 §1.2), never the caller's public
			// refusal. Both causes are kept for errors.Is.
			if verificationErr == nil {
				return vm.DRWAContextChanged(mutationErr)
			}
			return vm.DRWAContextChanged(errors.Join(mutationErr, verificationErr))
		}
	}
	return verificationErr
}

// registrationCreationPurposes is the one ordered list of the proofs a
// creation requires, for the guard and for its read-only form.
func registrationCreationPurposes() []string {
	return []string{"CANONICAL_OPEN_INTENT", "ISSUER_TRANSACTION", "CURRENT_ADMISSION",
		"REGISTER_TOKEN_ADMISSION", "PROGRAM_ADMINISTRATION", "REGISTER_TOKEN", "CURRENT_SUPPORT", "RESOURCE_ADMISSION"}
}
