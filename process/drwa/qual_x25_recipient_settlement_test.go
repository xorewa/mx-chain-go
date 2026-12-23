package drwa

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).

import (
	"bytes"
	"maps"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

type x25RecipientRoute struct {
	claudeCovRecipientRoute
	refuseAt    int
	unavailable bool
}

func (r *x25RecipientRoute) VerifyNativeRecipientRestrictions(header *HeaderTimeContext, position positionTransferBinding, effect *recipientSourceEffectBinding) error {
	err := r.claudeCovRecipientRoute.VerifyNativeRecipientRestrictions(header, position, effect)
	if r.recipientCalls == r.refuseAt {
		if r.unavailable {
			return vm.DRWALocalRecordFault("test recipient route unavailable", errClaudeCovRouteRefused)
		}
		return errClaudeCovRouteRefused
	}
	return err
}

type x25RecipientSettlement struct {
	world     *claudeHolderWorld
	owner     *NativeDirectHolderOwner
	tx        *transaction.Transaction
	input     *vmcommon.ContractCallInput
	canonical *claudeCovCanonicalRecipient
	plane     *claudeHolderPlane
	current   *claudeDirectFTCurrent
	route     *x25RecipientRoute
	resources *claudeCovRecipientResources
	carrier   *r22UnavailableRecipientCarrier
	db        *state.AccountsDB
	context   *HeaderTimeContext
}

// Join a signed test original and held source proofs to the destination's
// FINAL holder decisions and emergency replica. Use the fixture's synthetic
// policy and authority inputs and supply the unavailable recipient owners.
func newX25RecipientSettlement(t *testing.T) *x25RecipientSettlement {
	return newX25RecipientSettlementForFundedSource(t, nil, nil)
}

// The optional funded source supplies the exact canonical original, source
// proofs and CEB for its shard-one recipient. Nil preserves the older X25
// synthetic fixture and its existing assertions.
func newX25RecipientSettlementForFundedSource(t *testing.T, funded *claudeDirectFTSourceWorld,
	canonical *claudeCovCanonicalRecipient) *x25RecipientSettlement {
	t.Helper()
	var facts *claudeR31P3FullFacts
	if funded == nil {
		facts = newClaudeR31P3FullFactsWithEmergencyDomain(t, nil, true)
	} else {
		require.NotNil(t, canonical)
		facts = newClaudeR31P3FullFactsConfiguredOnShardAndCEB(t, nil, "OPEN", nil, nil, true,
			funded.source.Coordinator.ComputeId(funded.destination), funded.c)
	}
	c := facts.c
	setup := c.w.setup
	token := []byte(sp238SToken)
	if canonical == nil {
		canonical = newClaudeCovCanonicalRecipientFor(t, facts.origin, c.domain)
	}
	canonical.hold(t, "source", "member", "funding", "receipt")
	tx := canonical.original(t).original

	_, activeHeader, _, err := c.n.imp.executingBlock()
	require.NoError(t, err)
	parent := &block.HeaderV3{}
	require.NoError(t, parent.Unmarshal(activeHeader))
	c.clock.End(facts.ctx)
	root := c.n.commit(parent)

	cfg, _ := qualContainmentArgs(t, c.n.store.backing)
	cfg.ProtectedChildRoot, err = NewSupplyPositionRootDecoder(setup.codec.marshaller, setup.codec.hasher, setup.codec.maxBytes, setup.args.AmountBytes)
	require.NoError(t, err)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	c.n.store.AccountsAdapter = db
	setup.args.Accounts = db
	setup.codec.state.accounts = db
	if funded != nil {
		setup.args.Dependencies.codec.state.accounts = db
		setup.args.Dependencies.current.codec.state.accounts = db
	}
	c.a.args.Accounts = db
	c.a.codec.state.accounts = db
	c.source.HeaderTimeSource = qualClockSource(c.clock, db)
	c.n.imp.args.Accounts = db
	if funded != nil && c.n.imp.holderPrior != nil {
		c.n.imp.holderPrior.codec.state.accounts = db
	}
	emergency := c.n.imp.args.Classes[EmergencyHeadKeyPrefix].(*EmergencyHeadOwner)
	emergency.args.Accounts = db
	facts.policy.context.Lifecycle = "OPEN"

	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: db, Marshaller: setup.codec.marshaller,
		Hasher: setup.codec.hasher, RecordBytes: setup.codec.maxBytes})
	require.NoError(t, err)
	setup.args.Effects = effects
	fundingArgs := canonical.funding.args
	fundingArgs.Accounts = db
	funding, err := NewCarrierFunding(fundingArgs)
	require.NoError(t, err)

	ceb := c.w.ceb.body
	supply, position, err := setupInitialRecords(setup.records, lifecycleReadView{token: token, tokenType: ceb.tokenType,
		supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}, c.n.self)
	require.NoError(t, err)
	positionKey, err := setup.records.outerKey(positionTrackingPrefix, token)
	require.NoError(t, err)
	qualRecordPut(t, c.n.store, positionKey, position)
	if len(supply) != 0 {
		supplyKey, err := setup.records.outerKey(supplyStatePrefix, token)
		require.NoError(t, err)
		qualRecordPut(t, c.n.store, supplyKey, supply)
	}
	account, err := db.LoadAccount(tx.RcvAddr)
	require.NoError(t, err)
	require.NoError(t, db.SaveAccount(account))
	_, err = db.Commit()
	require.NoError(t, err)
	if funded != nil {
		// Select the seeded position as the actual parent of the recipient
		// original. The native position reader checks that parent root.
		intermediate := c.n.next(false)
		intermediateContext := c.open(intermediate)
		c.clock.End(intermediateContext)
		c.n.commit(intermediate)
	}

	maps.Copy(c.n.src.headers, canonical.source.headers)
	maps.Copy(c.n.src.proofs, canonical.source.proofs)
	c.n.imp.args.RecipientPools = canonical.args.RecipientPools
	c.n.imp.args.RecipientEvidenceBytes = canonical.args.RecipientEvidenceBytes
	c.n.imp.args.RecipientProofFlags = canonical.args.RecipientProofFlags
	header := c.n.next(false, canonical.b.MetaBlockHashes...).(*block.HeaderV3)
	header.MiniBlockHeaders = canonical.b.MiniBlockHeaders
	header.Round = max(header.Round, canonical.b.Round)
	header.Epoch = canonical.b.Epoch
	ctx := c.open(header)
	t.Cleanup(func() { c.clock.End(ctx) })
	// Local fixture promotions are complete. Use the standing native BLS
	// and header validators for the now-held remote membership.
	c.n.imp.reader.proofs = canonical.owner.reader.proofs
	c.n.imp.reader.validator = canonical.owner.reader.validator
	c.n.imp.reader.integrity = canonical.owner.reader.integrity
	_, err = c.n.imp.readRecipientNativeOriginal(canonical.coord, canonical.f.producer, canonical.txHash)
	require.NoError(t, err, "original membership in destination block")

	route := &x25RecipientRoute{}
	policy := c.a.NativeHolderPolicy()
	require.Nil(t, policy.route)
	policy.route = route
	version := core.NotSpecified
	current := &claudeDirectFTCurrent{binding: positionTransferBinding{token: token,
		cebHash: bytes.Clone(c.w.ceb.hash), epoch: 1, maxLegs: 1, maxKeys: 2, leafVersion: &version}}
	resources := &claudeCovRecipientResources{allocation: nativeDirectFTRecipientAllocation{
		carrierGas: claudeCovSettlementGas, destinationGas: sp279Old.Destination, resultGas: sp279Old.Success,
		limits: directFTTerminalLimits{dataBytes: 512, baselineBytes: 64}}}
	carrier := &r22UnavailableRecipientCarrier{limits: canonical.limits,
		payload: canonical.f.hash([]byte("claude-cov/native payload digest"))}

	builtins := routeBuiltinArgs(db, canonical.coord, tx.RcvAddr)
	builtins.GasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = sp279Old.Destination
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(builtins)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	parser, err := parsers.NewESDTTransferParser(setup.codec.marshaller)
	require.NoError(t, err)
	source := nativeValidation.NativeValidationSource{
		ProtoMarshalizer: setup.codec.marshaller, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: setup.codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), Coordinator: canonical.coord,
		FeeHandler: &economicsmocks.EconomicsHandlerMock{}, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), ChainID: string(tx.ChainID),
	}
	owner, err := NewNativeDirectHolderOwner(ArgsNativeDirectHolderOwner{
		Classifier: NewShardClassification(&qualSP225Classifier{regulated: map[string]bool{string(token): true}}),
		Setup:      setup, Holder: c.a, Builtins: builtins, NativeContainer: creator.BuiltInFunctionContainer(),
		TransferParser: parser, Payable: claudeDirectFTPayable{}, Source: source,
		GasSchedule: &testscommon.GasScheduleNotifierMock{GasSchedule: builtins.GasMap},
		EnforcedAt:  func(uint32, uint64) bool { return true }, Current: current,
		ValueFunding: funding, RecipientSourceEffect: carrier, RecipientResources: resources,
	})
	require.NoError(t, err)
	if funded != nil {
		profileInput := qualR50ProfileInput(t, []byte(`{"params":{"p1_position_bounds":{"max_legs":1,"max_keys":1,"leaf_version":0}}}`))
		profilePin := &qualR50ActiveProfilePin{pin: profileInput.Minimum.ProfileDigest}
		profileParams, e := NewActiveProfileParams(profileInput.Minimum, profileInput.ProfileParams, profilePin)
		require.NoError(t, e)
		realCurrent, e := NewNativeDirectPositionContext(setup, c.a)
		require.NoError(t, e)
		realCurrent.bounds = &nativeDirectPositionProfileBounds{setup: setup, params: profileParams}
		owner.args.Current = realCurrent
		owner.args.ValueFunding = funding
		resources, e := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
			Setup: setup, Funding: funding, Source: source, DataBytes: 512, BaselineBytes: 64})
		require.NoError(t, e)
		owner.args.RecipientResources = resources
		carrier, e := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
			Setup: setup, Holder: c.a, Funding: funding, GasSchedule: owner.args.GasSchedule,
			Continuation: resources, RecordBytes: claudeDirectFTLimits.recordBytes,
			AmountBytes: 32, // test-only pending profile-wide R1/R2 review
		})
		require.NoError(t, e)
		owner.args.RecipientSourceEffect = carrier
	}
	function, args, err := source.ArgsParser.ParseCallData(string(tx.Data))
	require.NoError(t, err)
	hash := canonical.txHash
	gasProvided := uint64(claudeCovSettlementGas)
	if funded != nil {
		gasProvided, err = carrierLegGas(funded.price)
		require.NoError(t, err)
	}
	input := &vmcommon.ContractCallInput{Function: function, RecipientAddr: bytes.Clone(tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: args, CallValue: big.NewInt(0),
			GasPrice: tx.GasPrice, GasProvided: gasProvided, CallType: vmdata.DirectCall,
			CurrentTxHash: bytes.Clone(hash), OriginalTxHash: bytes.Clone(hash), PrevTxHash: bytes.Clone(hash),
			OriginalCallerAddr: bytes.Clone(tx.SndAddr), AsyncArguments: &vmcommon.AsyncArguments{}}}
	return &x25RecipientSettlement{world: c, owner: owner, tx: tx, input: input, canonical: canonical,
		plane: c.plane, current: current, route: route, resources: resources, carrier: carrier, db: db, context: ctx}
}

func TestQualX25DestinationSettlement(t *testing.T) {
	for _, tc := range []struct {
		name         string
		configure    func(*x25RecipientSettlement)
		denied       bool
		local        bool
		pubLocal     bool
		want         error
		routes       int
		allocations  int
		results      int
		publications int
	}{
		{name: "holder factors refuse before credit", denied: true, want: errClaudeDirectFT,
			configure: func(r *x25RecipientSettlement) { r.plane.err = errClaudeDirectFT }},
		{name: "local holder plane unavailable before credit", denied: true, local: true, want: errClaudeDirectFT,
			configure: func(r *x25RecipientSettlement) {
				r.plane.err = vm.DRWALocalRecordFault("test applied plane read unavailable", errClaudeDirectFT)
			}},
		{name: "route refuses before credit", denied: true, want: errClaudeCovRouteRefused, routes: 1,
			configure: func(r *x25RecipientSettlement) { r.route.refuseAt = 1 }},
		{name: "local route unavailable before credit", denied: true, local: true, want: errClaudeCovRouteRefused, routes: 1,
			configure: func(r *x25RecipientSettlement) { r.route.refuseAt, r.route.unavailable = 1, true }},
		{name: "allocation refuses", denied: true, want: errClaudeDirectFT, routes: 1, allocations: 1,
			configure: func(r *x25RecipientSettlement) { r.resources.allocationErr = errClaudeDirectFT }},
		{name: "local allocation unavailable", denied: true, local: true, want: errClaudeDirectFT, routes: 1, allocations: 1,
			configure: func(r *x25RecipientSettlement) {
				r.resources.allocationErr = vm.DRWALocalRecordFault("test recipient allocation read unavailable", errClaudeDirectFT)
			}},
		{name: "holder factors refuse after credit", denied: true, want: errClaudeDirectFT, routes: 2, allocations: 1, results: 1,
			configure: func(r *x25RecipientSettlement) {
				r.resources.verify = func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult) error {
					r.plane.err = errClaudeDirectFT
					return nil
				}
			}},
		{name: "local holder plane unavailable after credit", denied: true, local: true, want: errClaudeDirectFT, routes: 2, allocations: 1, results: 1,
			configure: func(r *x25RecipientSettlement) {
				r.resources.verify = func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult) error {
					r.plane.err = vm.DRWALocalRecordFault("test post-credit plane read unavailable", errClaudeDirectFT)
					return nil
				}
			}},
		{name: "position binding changes after credit", denied: true, local: true, want: errCurrentLocalDependency, routes: 2, allocations: 1, results: 1,
			configure: func(r *x25RecipientSettlement) {
				r.resources.verify = func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult) error {
					r.current.binding.maxKeys++
					return nil
				}
			}},
		{name: "route refuses after credit", denied: true, want: errClaudeCovRouteRefused, routes: 3, allocations: 1, results: 1,
			configure: func(r *x25RecipientSettlement) { r.route.refuseAt = 3 }},
		{name: "local route unavailable after credit", denied: true, local: true, want: errClaudeCovRouteRefused, routes: 3, allocations: 1, results: 1,
			configure: func(r *x25RecipientSettlement) { r.route.refuseAt, r.route.unavailable = 3, true }},
		{name: "publication refuses", denied: true, want: errClaudeDirectFT, routes: 3, allocations: 1, results: 1, publications: 1},
		{name: "local publication unavailable", denied: true, local: true, pubLocal: true, want: errClaudeDirectFT,
			routes: 3, allocations: 1, results: 1, publications: 1},
		{name: "credit and publish", routes: 3, allocations: 1, results: 1, publications: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newX25RecipientSettlement(t)
			if tc.configure != nil {
				tc.configure(r)
			}
			hash := r.canonical.txHash
			root, journal := qualSP224State(t, r.db)
			resultCalls, publishCalls := 0, 0
			makeResult := func(out *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
				resultCalls++
				require.True(t, plainFTNativeOutput(out, sp279Old.Destination))
				require.Equal(t, sp279Old.Success, gas)
				return &smartContractResult.SmartContractResult{Nonce: r.tx.Nonce + 1, Value: big.NewInt(0),
					RcvAddr: bytes.Clone(r.tx.SndAddr), SndAddr: bytes.Clone(r.tx.RcvAddr), GasPrice: r.tx.GasPrice, GasLimit: gas,
					PrevTxHash: bytes.Clone(hash), OriginalTxHash: bytes.Clone(hash), CallType: vmdata.DirectCall}, nil
			}
			publish := func(out *vmcommon.VMOutput, result *smartContractResult.SmartContractResult, gas uint64, epoch uint32) error {
				publishCalls++
				require.True(t, plainFTNativeOutput(out, sp279Old.Destination))
				require.Equal(t, sp279Old.Destination, gas)
				require.Equal(t, r.canonical.s.Epoch, epoch)
				require.Same(t, r.resources.results[0], result)
				require.Equal(t, r.tx.SndAddr, result.RcvAddr)
				require.Equal(t, r.tx.RcvAddr, result.SndAddr)
				require.Equal(t, hash, result.OriginalTxHash)
				require.Equal(t, hash, result.PrevTxHash)
				require.Equal(t, sp279Old.Success, result.GasLimit)
				codec := r.owner.args.Setup.codec
				source, err := decodeDirectFTSourceRecord(codec, r.canonical.domain, r.canonical.records["source"], r.canonical.limits)
				require.NoError(t, err)
				terminal, err := decodeDirectFTTerminal(codec, result.Data, r.resources.allocation.limits)
				require.NoError(t, err)
				shard, epoch, nonce, round, err := r.context.ExecutionCoordinates()
				require.NoError(t, err)
				require.Equal(t, directFTTerminalRecord{kind: directFTSettlementResult, effect: source.identity.effect,
					context: source.contextHash, destination: SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}}, terminal)
				if tc.denied {
					if tc.pubLocal {
						return vm.DRWALocalRecordFault("test recipient publication unavailable", errClaudeDirectFT)
					}
					return errClaudeDirectFT
				}
				return nil
			}
			out, err := r.owner.ExecuteDestinationSettlement(r.tx, hash, r.input, claudeCovSettlementGas, makeResult, publish)
			if tc.denied {
				if tc.local {
					require.ErrorIs(t, err, vm.ErrDRWAExecution)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				} else {
					require.NotErrorIs(t, err, vm.ErrDRWAExecution)
					require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
				}
				if tc.want != nil {
					require.ErrorIs(t, err, tc.want)
				}
				require.Nil(t, out)
				after, afterJournal := qualSP224State(t, r.db)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
			} else {
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, out.ReturnCode)
				key := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), r.input.Arguments[0]...)
				account, err := r.db.GetExistingAccount(r.tx.RcvAddr)
				require.NoError(t, err)
				raw, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
				require.NoError(t, err)
				balance := &esdt.ESDigitalToken{}
				require.NoError(t, r.owner.args.Source.ProtoMarshalizer.Unmarshal(balance, raw))
				require.Zero(t, balance.Value.Cmp(big.NewInt(1)))
				setup := r.owner.args.Setup
				positionKey, err := setup.records.outerKey(positionTrackingPrefix, r.input.Arguments[0])
				require.NoError(t, err)
				system, err := setup.codec.state.systemAccount()
				require.NoError(t, err)
				positionRaw, _, err := system.RetrieveValue(positionKey)
				require.NoError(t, err)
				position, err := setup.records.decodePositionRecord(positionRaw)
				require.NoError(t, err)
				require.Zero(t, position.quantity.Cmp(balance.Value))
				require.EqualValues(t, 1, position.version)
			}
			require.Equal(t, 1, r.carrier.calls)
			require.Equal(t, tc.routes, r.route.recipientCalls)
			require.Equal(t, tc.allocations, r.resources.allocations)
			require.Equal(t, tc.results, resultCalls)
			require.Len(t, r.resources.results, tc.results)
			require.Equal(t, tc.publications, publishCalls)
		})
	}
}
