package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Fixture producers stand in for the consuming rows' key-control and
// governance producers (SP2-38, SP2-52, SP2-37, SP2-32, SP2-49). They decide
// only what the test configures and record each call; account evidence is
// always read from the real store through the canonical reader.
type qualSP230KeyControl struct {
	accept []byte
	calls  int
}

func (k *qualSP230KeyControl) VerifyKeyControl(_ PrivilegedStage, _ PrivilegedConsentScope, proof []byte) error {
	k.calls++
	if len(k.accept) == 0 || !bytes.Equal(proof, k.accept) {
		return errQualSP230KeyControl
	}
	return nil
}
func (k *qualSP230KeyControl) IsInterfaceNil() bool { return k == nil }

type qualSP230Governance struct {
	refuse error
	calls  int
}

func (g *qualSP230Governance) AuthorizePrivileged(_ PrivilegedStage, _ PrivilegedConsentScope) error {
	g.calls++
	return g.refuse
}
func (g *qualSP230Governance) IsInterfaceNil() bool { return g == nil }

var (
	errQualSP230KeyControl = errors.New("fixture key-control proof refused")
	errQualSP230Governance = errors.New("fixture governance authorization refused")
)

var qualSP230AdmittedStages = []PrivilegedStage{
	PrivilegedStageGenesisAdmission, PrivilegedStageRequalificationPreparation, PrivilegedStageCurrentization,
	PrivilegedStageSetupSealing, PrivilegedStageRoleEffect, PrivilegedStageRoleConsumingExecution,
}

// E.14.5: the matrix covers each E.14.3 stage with its predicates and the
// owning consumer row. Guardian state is not among the predicates.
func TestQualSP230StageMatrix(t *testing.T) {
	require.Len(t, privilegedStageMatrix, len(qualSP230AdmittedStages))
	want := map[PrivilegedStage]struct {
		key, fixed bool
		consumer   string
	}{
		PrivilegedStageGenesisAdmission:           {true, false, "SP2-38"},
		PrivilegedStageRequalificationPreparation: {true, true, "SP2-52"},
		PrivilegedStageCurrentization:             {true, true, "SP2-52"},
		PrivilegedStageSetupSealing:               {false, false, "SP2-37"},
		PrivilegedStageRoleEffect:                 {false, false, "SP2-32"},
		PrivilegedStageRoleConsumingExecution:     {false, false, "SP2-49"},
	}
	for stage, w := range want {
		rule, ok := privilegedStageMatrix[stage]
		require.True(t, ok, "stage %d", stage)
		require.Equal(t, w.consumer, rule.consumer)
		require.NotZero(t, rule.required&predAccountSuitability, "account suitability at every stage")
		require.NotZero(t, rule.required&predGovernance, "governance authorization is separate at every stage")
		require.Equal(t, w.key, rule.required&predKeyControl != 0, "key control at stage %d", stage)
		require.Equal(t, w.fixed, rule.required&predFixedTarget != 0, "fixed target at stage %d", stage)
		require.Zero(t, rule.required&^(predKeyControl|predAccountSuitability|predGovernance|predFixedTarget),
			"no other predicate, in particular no guardian predicate")
	}
	_, terminal := privilegedStageMatrix[PrivilegedStageTerminalException]
	require.False(t, terminal, "terminal exceptions keep their own route conditions")
}

func TestQualSP230StageGateConstruction(t *testing.T) {
	f := newCanonicalTestFixture(t, 1, core.MetachainShardId)
	c, err := NewPrivilegedConsentCandidate(f.s, f.owner, qualConsentScope().Domain, 32, 256, nil,
		func() uint32 { return 3 }, 10, qualConsentReferenceFixture())
	require.NoError(t, err)
	gov, key := &qualSP230Governance{}, &qualSP230KeyControl{}

	_, err = newPrivilegedStageGate(nil, f.reader, nil)
	require.ErrorIs(t, err, ErrPrivilegedConsent)
	_, err = newPrivilegedStageGate(c, nil, nil)
	require.ErrorIs(t, err, ErrPrivilegedConsent)
	_, err = newPrivilegedStageGate(c, f.reader, map[PrivilegedStage]PrivilegedStageProducers{
		PrivilegedStageTerminalException: {KeyControl: key, Governance: gov}})
	require.ErrorIs(t, err, ErrPrivilegedStageUnknown)
	_, err = newPrivilegedStageGate(c, f.reader, map[PrivilegedStage]PrivilegedStageProducers{
		PrivilegedStageSetupSealing: {KeyControl: key}})
	require.ErrorIs(t, err, ErrPrivilegedStageNotInstalled, "governance producer is required")
	_, err = newPrivilegedStageGate(c, f.reader, map[PrivilegedStage]PrivilegedStageProducers{
		PrivilegedStageGenesisAdmission: {Governance: gov}})
	require.ErrorIs(t, err, ErrPrivilegedStageNotInstalled, "key-control producer is required where the matrix requires it")
	g, err := newPrivilegedStageGate(c, f.reader, map[PrivilegedStage]PrivilegedStageProducers{
		PrivilegedStageSetupSealing: {Governance: gov}})
	require.NoError(t, err)
	require.Len(t, g.producers, 1)
}

// Without an installed consumer every stage is refused before any producer or
// account fact is consulted, and no state changes.
func TestQualSP230StageGateRefusesUninstalledStages(t *testing.T) {
	f := newCanonicalTestFixture(t, 1, core.MetachainShardId)
	c, err := NewPrivilegedConsentCandidate(f.s, f.owner, qualConsentScope().Domain, 32, 256, nil,
		func() uint32 { return 3 }, 10, qualConsentReferenceFixture())
	require.NoError(t, err)
	g, err := newPrivilegedStageGate(c, f.reader, nil)
	require.NoError(t, err)
	before, err := f.s.RootHash()
	require.NoError(t, err)
	for _, stage := range qualSP230AdmittedStages {
		require.ErrorIs(t, g.admit(stage, privilegedStageRequest{}), ErrPrivilegedStageNotInstalled, "stage %d", stage)
	}
	require.ErrorIs(t, g.admit(PrivilegedStageTerminalException, privilegedStageRequest{}), ErrPrivilegedTerminalException)
	require.ErrorIs(t, g.admit(PrivilegedStage(0), privilegedStageRequest{}), ErrPrivilegedStageUnknown)
	require.ErrorIs(t, g.admit(PrivilegedStage(200), privilegedStageRequest{}), ErrPrivilegedStageUnknown)
	after, err := f.s.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
}

type qualSP230World struct {
	t       *testing.T
	f       *canonicalTestFixture
	gate    *privilegedStageGate
	gov     *qualSP230Governance
	key     *qualSP230KeyControl
	scope   PrivilegedConsentScope
	fixed   privilegedFixedTargetIdentity
	request privilegedStageRequest

	recordAbsent bool
}

func newQualSP230World(t *testing.T, address []byte) *qualSP230World {
	f := newCanonicalTestFixture(t, 1, core.MetachainShardId)
	scope := qualConsentScope()
	scope.Address = bytes.Clone(address)
	account, err := f.s.LoadAccount(scope.Address)
	require.NoError(t, err)
	require.NoError(t, f.s.SaveAccount(account))
	require.NoError(t, savePrivilegedConsent(f.s, scope.Address, scope.Token, scope.Program,
		encodeExperimentalConsent(scope, account.GetNonce(), 3)))
	c, err := NewPrivilegedConsentCandidate(f.s, f.owner, scope.Domain, 32, 256, nil,
		func() uint32 { return 3 }, 10, qualConsentReferenceFixture())
	require.NoError(t, err)
	w := &qualSP230World{t: t, f: f, gov: &qualSP230Governance{}, key: &qualSP230KeyControl{accept: []byte("fixture key proof")}, scope: scope}
	producers := map[PrivilegedStage]PrivilegedStageProducers{}
	for _, stage := range qualSP230AdmittedStages {
		producers[stage] = PrivilegedStageProducers{KeyControl: w.key, Governance: w.gov}
	}
	w.gate, err = newPrivilegedStageGate(c, f.reader, producers)
	require.NoError(t, err)
	w.fixed = privilegedFixedTargetIdentity{scope.Domain, scope.Token, scope.Program, scope.Target, []byte("action 1"), []byte("plan 1")}
	w.observe(false)
	return w
}

// observe commits the store and builds the evidence for the next selected
// canonical result; advance moves the producing chain to a later result.
func (w *qualSP230World) observe(advance bool) {
	t, f := w.t, w.f
	t.Helper()
	root, err := f.s.Commit()
	require.NoError(t, err)
	var header block.HeaderV3
	require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(&header, f.w.Account.Header))
	result := header.ExecutionResults[0].BaseExecutionResult
	if advance {
		var executed block.HeaderV3
		require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(&executed, f.w.Account.ExecutedHeader))
		executed.Nonce++
		executed.Round++
		f.w.Account.ExecutedHeader = f.encode(t, &executed)
		result.HeaderHash = f.hash(f.w.Account.ExecutedHeader)
		result.HeaderNonce, result.HeaderRound = executed.Nonce, executed.Round
		header.Nonce++
		header.Round++
		f.metas[0].ShardInfo[0].HeaderHash = result.HeaderHash
		f.metas[0].ShardInfo[0].Nonce, f.metas[0].ShardInfo[0].Round = executed.Nonce, executed.Round
		f.metas[0].ShardInfoProposal[0].Nonce, f.metas[0].ShardInfoProposal[0].Round = header.Nonce, header.Round
	}
	result.RootHash = root
	f.w.Account.Header = f.encode(t, &header)
	f.w.HeaderProof = f.proof(t, &header, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	main, err := f.s.GetTrie(root)
	require.NoError(t, err)
	eoaProof, _, err := main.GetProof(w.scope.Address)
	require.NoError(t, err)
	f.w.Account.AccountProof, _, err = main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	system, err := f.s.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	f.w.Account.DataProof, _, err = system.(state.UserAccountHandler).DataTrie().(common.Trie).GetProof(
		privilegedConsentRecordKey(w.scope.Address, w.scope.Token, w.scope.Program))
	if w.recordAbsent {
		// No membership proof exists for a withdrawn record; the only evidence
		// a party can offer is no record proof at all.
		require.Error(t, err)
		f.w.Account.DataProof = nil
	} else {
		require.NoError(t, err)
	}
	f.rechain(t)
	remaining, err := canonicalWitnessRemaining(f.w, f.limit)
	require.NoError(t, err)
	limit := f.limit - remaining
	for _, node := range eoaProof {
		limit += len(node)
	}
	w.request = privilegedStageRequest{
		instant: privilegedAdmissionSelection{committedB: f.bHash, origin: f.hash(f.w.Account.ExecutedHeader),
			consumer: core.MetachainShardId, producer: 1, scope: w.scope},
		fixed: w.fixed, selected: w.fixed, keyProof: []byte("fixture key proof"),
		witness: f.w, eoaProof: eoaProof, byteLimit: limit,
	}
}

func (w *qualSP230World) root() []byte {
	w.t.Helper()
	r, err := w.f.s.RootHash()
	require.NoError(w.t, err)
	return r
}

// admitAll returns the result of every admitted stage for one request, and
// checks that no admission attempt changes the store.
func (w *qualSP230World) admitAll(req privilegedStageRequest) map[PrivilegedStage]error {
	w.t.Helper()
	before := w.root()
	out := map[PrivilegedStage]error{}
	for _, stage := range qualSP230AdmittedStages {
		out[stage] = w.gate.admit(stage, req)
	}
	require.Equal(w.t, before, w.root(), "admission leaves no state")
	return out
}

// E.14.6: valid and invalid key-control proof separately from valid and
// invalid account evidence; governance separately from both.
func TestQualSP230StageGateSeparatePredicates(t *testing.T) {
	w := newQualSP230World(t, qualContainmentAddress)
	for stage, err := range w.admitAll(w.request) {
		require.NoError(t, err, "stage %d", stage)
	}

	badKey := w.request
	badKey.keyProof = []byte("other key proof")
	for stage, err := range w.admitAll(badKey) {
		if privilegedStageMatrix[stage].required&predKeyControl != 0 {
			require.ErrorIs(t, err, errQualSP230KeyControl, "stage %d", stage)
		} else {
			require.NoError(t, err, "stage %d does not consume a key proof", stage)
		}
	}

	w.gov.refuse = errQualSP230Governance
	keyCalls := w.key.calls
	for stage, err := range w.admitAll(w.request) {
		require.ErrorIs(t, err, errQualSP230Governance, "stage %d", stage)
	}
	require.Equal(t, keyCalls, w.key.calls, "a refused authorization reads no further predicate")
	w.gov.refuse = nil

	// Valid key and governance with account evidence that fails: a wrong
	// scope at each coordinate of the consent tuple.
	for name, edit := range map[string]func(*PrivilegedConsentScope){
		"domain":  func(s *PrivilegedConsentScope) { s.Domain = []byte("other-network") },
		"token":   func(s *PrivilegedConsentScope) { s.Token = []byte("OTHER-123456") },
		"program": func(s *PrivilegedConsentScope) { s.Program = []byte("other-programme") },
		"target":  func(s *PrivilegedConsentScope) { s.Target = []byte("other-target") },
		"roles":   func(s *PrivilegedConsentScope) { s.Roles = []byte("other-roles") },
		"address": func(s *PrivilegedConsentScope) { s.Address = bytes.Repeat([]byte{7}, 32) },
	} {
		req := w.request
		edit(&req.instant.scope)
		for stage, err := range w.admitAll(req) {
			require.Error(t, err, "%s at stage %d", name, stage)
		}
	}
}

// E.14.6: wrong coordinate, missing, malformed and replayed evidence.
func TestQualSP230StageGateWrongEvidence(t *testing.T) {
	w := newQualSP230World(t, qualContainmentAddress)
	cases := map[string]func(*privilegedStageRequest){
		"metachain producer": func(r *privilegedStageRequest) { r.instant.producer = core.MetachainShardId },
		"other origin":       func(r *privilegedStageRequest) { r.instant.origin = []byte("other origin") },
		"other committed B":  func(r *privilegedStageRequest) { r.instant.committedB = []byte("other committed block") },
		"missing EOA proof":  func(r *privilegedStageRequest) { r.eoaProof = nil },
		"empty proof node":   func(r *privilegedStageRequest) { r.eoaProof = [][]byte{{}} },
		"budget exceeded":    func(r *privilegedStageRequest) { r.byteLimit-- },
		"no budget":          func(r *privilegedStageRequest) { r.byteLimit = 0 },
		"malformed header": func(r *privilegedStageRequest) {
			r.witness.Account.Header = []byte("not a header")
		},
	}
	for name, edit := range cases {
		req := w.request
		req.witness.Account.AccountProof = append([][]byte(nil), w.request.witness.Account.AccountProof...)
		edit(&req)
		for stage, err := range w.admitAll(req) {
			require.Error(t, err, "%s at stage %d", name, stage)
		}
	}
	for stage, err := range w.admitAll(w.request) {
		require.NoError(t, err, "unchanged evidence still admitted at stage %d", stage)
	}

	// Replay: the evidence of the earlier result is offered for a later
	// independently selected result.
	old := w.request
	w.observe(true)
	replay := w.request
	replay.witness, replay.eoaProof, replay.byteLimit = old.witness, old.eoaProof, old.byteLimit
	for stage, err := range w.admitAll(replay) {
		require.Error(t, err, "replayed evidence at stage %d", stage)
	}
	for stage, err := range w.admitAll(w.request) {
		require.NoError(t, err, "fresh evidence at stage %d", stage)
	}
}

// E.14.6: the fixed target of preparation and currentization is the persisted
// action; a different stage context is refused before any account read.
func TestQualSP230StageGateFixedTarget(t *testing.T) {
	w := newQualSP230World(t, qualContainmentAddress)
	req := w.request
	req.selected.actionID = []byte("action 2")
	for stage, err := range w.admitAll(req) {
		if privilegedStageMatrix[stage].required&predFixedTarget != 0 {
			require.ErrorIs(t, err, ErrPrivilegedConsent, "stage %d", stage)
		} else {
			require.NoError(t, err, "stage %d has no fixed target", stage)
		}
	}
	req = w.request
	req.fixed.planDigest = nil
	require.ErrorIs(t, w.gate.admit(PrivilegedStageCurrentization, req), ErrPrivilegedConsent)
}

// E.14.6: an account-fact change between instants. Each stage reads the facts
// again at its own selected result; an earlier success is not reused.
func TestQualSP230StageGateAccountChangesBetweenInstants(t *testing.T) {
	t.Run("gains code", func(t *testing.T) {
		w := newQualSP230World(t, qualContainmentAddress)
		require.NoError(t, w.gate.admit(PrivilegedStageCurrentization, w.request))
		account, err := w.f.s.GetExistingAccount(w.scope.Address)
		require.NoError(t, err)
		account.(state.UserAccountHandler).SetCode([]byte("fixture contract code"))
		require.NoError(t, w.f.s.SaveAccount(account))
		w.observe(true)
		for stage, err := range w.admitAll(w.request) {
			require.ErrorIs(t, err, ErrPrivilegedConsent, "code-bearing account at stage %d", stage)
		}
	})
	t.Run("intervening transaction (provisional freshness)", func(t *testing.T) {
		w := newQualSP230World(t, qualContainmentAddress)
		account, err := w.f.s.GetExistingAccount(w.scope.Address)
		require.NoError(t, err)
		account.(state.UserAccountHandler).IncreaseNonce(1)
		require.NoError(t, w.f.s.SaveAccount(account))
		w.observe(true)
		for stage, err := range w.admitAll(w.request) {
			require.ErrorIs(t, err, ErrPrivilegedConsent, "stale consent at stage %d", stage)
		}
		// New consent for the current nonce restores admission.
		require.NoError(t, savePrivilegedConsent(w.f.s, w.scope.Address, w.scope.Token, w.scope.Program,
			encodeExperimentalConsent(w.scope, account.GetNonce(), 3)))
		w.observe(true)
		for stage, err := range w.admitAll(w.request) {
			require.NoError(t, err, "renewed consent at stage %d", stage)
		}
	})
	t.Run("consent replaced for another target", func(t *testing.T) {
		w := newQualSP230World(t, qualContainmentAddress)
		account, err := w.f.s.GetExistingAccount(w.scope.Address)
		require.NoError(t, err)
		other := w.scope
		other.Target = []byte("replacement target")
		require.NoError(t, savePrivilegedConsent(w.f.s, w.scope.Address, w.scope.Token, w.scope.Program,
			encodeExperimentalConsent(other, account.GetNonce(), 3)))
		w.observe(true)
		for stage, err := range w.admitAll(w.request) {
			require.ErrorIs(t, err, ErrPrivilegedConsent, "replaced consent at stage %d", stage)
		}
	})
	t.Run("consent withdrawn", func(t *testing.T) {
		w := newQualSP230World(t, qualContainmentAddress)
		system, err := w.f.s.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue(
			privilegedConsentRecordKey(w.scope.Address, w.scope.Token, w.scope.Program), nil))
		require.NoError(t, w.f.s.SaveAccount(system))
		w.recordAbsent = true
		w.observe(true)
		for stage, err := range w.admitAll(w.request) {
			require.Error(t, err, "withdrawn consent at stage %d", stage)
		}
	})
}

// GU-01 and E.14.3 last row: a guarded account is not refused because of its
// guardian; no guardian-absence evidence is read or required.
func TestQualSP230StageGateGuardedAccount(t *testing.T) {
	w := newQualSP230World(t, qualContainmentAddress)
	account, err := w.f.s.GetExistingAccount(w.scope.Address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.GuardiansKeyIdentifier), []byte("fixture guardian data")))
	user.SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
	require.NoError(t, w.f.s.SaveAccount(user))
	w.observe(true)
	for stage, err := range w.admitAll(w.request) {
		require.NoError(t, err, "guarded account at stage %d", stage)
	}
}

// E.14.3 "Previously unmarked privileged account": an account that DRWA never
// touched follows the same evidence path, with no marking or control epoch.
func TestQualSP230StageGateUnmarkedAccount(t *testing.T) {
	unmarked := bytes.Repeat([]byte{9}, 32)
	w := newQualSP230World(t, unmarked)
	for stage, err := range w.admitAll(w.request) {
		require.NoError(t, err, "unmarked account at stage %d", stage)
	}
	other := w.request
	other.instant.scope.Address = bytes.Clone(qualContainmentAddress)
	for stage, err := range w.admitAll(other) {
		require.Error(t, err, "consent of one account does not admit another at stage %d", stage)
	}
}
