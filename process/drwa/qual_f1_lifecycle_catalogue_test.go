package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"
)

// The catalogue distinguishes tested synthetic transactions from a runnable
// node configuration. In particular it never uses a successful stubbed OPEN
// or a test-injected route gate as evidence of product investor delivery.
type f1CatalogueStep struct {
	ID           string   `json:"id"`
	Function     string   `json:"function"`
	Sender       string   `json:"sender"`
	Receiver     string   `json:"receiver"`
	Value        string   `json:"value"`
	Arguments    []string `json:"arguments"`
	Gas          string   `json:"fixture_gas_limit"`
	Certificates string   `json:"certificates"`
	Result       string   `json:"qualification_result"`
}

type f1CatalogueCarrier struct {
	Function      string        `json:"function"`
	Sender        string        `json:"sender"`
	Receivers     []string      `json:"receivers"`
	Value         string        `json:"value"`
	Arguments     []string      `json:"arguments"`
	Price         *CarrierPrice `json:"measured_price"`
	LegGas        uint64        `json:"leg_gas"`
	Qualification string        `json:"qualification"`
}

type f1Catalogue struct {
	Steps     []f1CatalogueStep    `json:"steps"`
	Carriers  []f1CatalogueCarrier `json:"carriers"`
	Intrinsic string               `json:"plain_native_intrinsic"`
	MaxGas    uint64               `json:"max_gas_per_tx"`
}

func f1CatalogueData(function string, arguments ...[]byte) []byte {
	data := function
	for _, argument := range arguments {
		data += "@" + hexEncode(argument)
	}
	return []byte(data)
}

func f1CatalogueLimits() RegistrationResourceLimits {
	p := qualStageALimits()
	return RegistrationResourceLimits{Records: p.Records, RetainedBytes: p.RetainedBytes, NewRecordsPerEpoch: p.NewRecordsPerEpoch}
}

func TestQualF1LifecycleCatalogue(t *testing.T) {
	raw, err := os.ReadFile("../../docs/drwa/lifecycle_catalogue.json")
	require.NoError(t, err)
	var catalogue f1Catalogue
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&catalogue))
	steps := map[string]f1CatalogueStep{}
	for _, step := range catalogue.Steps {
		require.NotContains(t, steps, step.ID)
		steps[step.ID] = step
	}
	meta := hex.EncodeToString(core.ESDTSCAddress)
	require.Equal(t, "50000+1500*len(data)", catalogue.Intrinsic)
	require.EqualValues(t, sp238MaxGasLimitPerTx, catalogue.MaxGas)
	idsInOrder := make([]string, 0, len(catalogue.Steps))
	for _, step := range catalogue.Steps {
		idsInOrder = append(idsInOrder, step.ID)
	}
	require.Equal(t, []string{"enrol", "admit", "intent", "register", "install", "native-ready", "admin-ack", "bootstrap", "bootstrap-ack", "activate", "setup-ready", "setup-ack", "seal", "quiescence", "open"}, idsInOrder)
	var receivers []string
	for shard := uint32(0); shard < 3; shard++ {
		receivers = append(receivers, hexEncode(registryDeltaSystemAddress(shard)))
	}
	activationPrice := f1MeasuredActivationPrice
	setupMeasured := CarrierPrice{Source: 42336800, Destination: 47224400, Completion: 13083150}
	require.Equal(t, []f1CatalogueCarrier{
		{RegistryDeltaFunctionName, meta, receivers, "0", []string{"token:bytes", "ordinal:u64be", "destination work:u64be"}, &sp238ERegistryDeltaMaximum, 6203600, "three registry destinations and callbacks qualified"},
		{AdminEffectFunctionName, meta, receivers, "0", []string{"canonical leg envelope:frame"}, &sp238EAdminMaximum, 9942700, "measured owner-level native readiness segment"},
		{BootstrapStateFunctionName, meta, receivers, "0", []string{"token:bytes", "phase binding:frame", "intent id:hash", "family:bytes", "creation profile:bytes", "manager:address", "type effect:hash or empty", "unset-burn effect:hash", "public schema profile:bytes", "network profile:bytes", "authority materials:repeated arguments", "destination work:u64be"}, &sp238BootstrapMaximumPrice, 78981400, "three shard destinations and callbacks qualified"},
		{ActivationStateFunctionName, meta, receivers, "0", []string{"token:bytes", "bootstrap binding:frame", "activation record:frame", "genesis CEB:frame", "nonauthority materials:repeated arguments", "destination work:u64be"}, &activationPrice, 129357100, "three shard destinations and callbacks qualified"},
		{SetupPhaseFunctionName, meta, receivers, "0", []string{"token:bytes", "CEB epoch:u64be", "phase:bytes", "binding:frame", "destination work:u64be"}, &setupMeasured, 60307550, "three setup-ready destinations and callbacks qualified; quiescence blocked"},
		{LifecycleSealFunctionName, meta, receivers, "0", []string{"token:bytes", "CEB epoch:u64be", "lifecycle:bytes", "binding:frame", "destination work:u64be"}, nil, 0, "blocked; no complete measured price"},
	}, catalogue.Carriers)
	for _, carrier := range catalogue.Carriers {
		if carrier.Price == nil {
			continue
		}
		gas, err := carrierLegGas(carrierLegPrice(strings.TrimPrefix(carrier.Function, "DRWA"), *carrier.Price))
		require.NoError(t, err)
		require.Equal(t, carrier.LegGas, gas, carrier.Function)
	}

	// Compare the catalogue to the actual transaction's role, receiver, value,
	// function and argument bytes (not a second transaction parsed from JSON).
	check := func(id, function, sender string, value *big.Int, gas string, data []byte, schema []string, cert, result string, expected ...[]byte) {
		t.Helper()
		require.Contains(t, steps, id)
		require.Equal(t, f1CatalogueStep{id, function, sender, meta, value.String(), schema, gas, cert, result}, steps[id])
		require.Equal(t, f1CatalogueData(function, expected...), data)
		require.Len(t, expected, len(schema))
		for i, field := range schema {
			if strings.HasSuffix(field, ":u64be") {
				require.Len(t, expected[i], 8, field)
			}
			if strings.HasSuffix(field, ":u32be") {
				require.Len(t, expected[i], 4, field)
			}
		}
		delete(steps, id)
	}
	zero := big.NewInt(0)
	// Enrolment has a different scope-owner original from the issuer
	// fixture below. Both are native signed lease originals; the latter
	// starts from the enrolled purpose heads, not from an admitted issuer.
	e := sp238EnrolNew(t, sp238EnrolOptions{})
	e.arm(3000000)
	e.ingress.args.Limits = f1CatalogueLimits()
	require.Equal(t, core.ESDTSCAddress, e.w.tx.RcvAddr)
	require.Equal(t, e.appointment.owner, e.w.tx.SndAddr)
	check("enrol", ProgrammeEnrolmentFunctionName, "scope owner", e.w.tx.Value, strconv.FormatUint(e.w.tx.GasLimit, 10), e.w.tx.Data,
		[]string{"programme:bytes", "genesis appointment:frame", "admission possession:envelope", "independent possession:envelope"},
		"initial possession envelopes; scope-owner original", "Ok; both purpose heads installed",
		e.appointment.programme, e.appointment.raw, e.appointment.possession(false, 950, 1040), e.appointment.possession(true, 950, 1040))
	code, err := e.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	for i, body := range [][]byte{e.appointment.admission, e.appointment.independent} {
		require.Equal(t, qualRecordFrame(e.scope, qualScopedHash("VERSION", e.scope, nil, body)), e.heads()[i])
	}

	// One issuer world: admit the issuer, retain its intent, consume that
	// SAME intent in native creation, then install its programme authorities.
	a := sp238AdmissionNew(t, sp238AdmissionOptions{version: "decision-1", seed: func(a *sp238Admission, accounts state.AccountsAdapter) {
		a.commitment = []byte("off-chain-evidence-commitment")
		key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
		decisionKey := key("decision", a.id_1())
		standingKey := key("standing", qualScopedHash("STANDING", a.scope, a.ctx.issuer))
		sp238Put(t, accounts, decisionKey, nil)
		sp238Put(t, accounts, standingKey, nil)
		sp238UncountAdmission(t, accounts, decisionKey, standingKey, key("withdrawn", a.id_1()), qualA38Split(a.ctx.intentBody)[10])
		sp238Put(t, accounts, append([]byte(registrationIntentPrefix), a.ctx.intentID...), nil)
	}})
	a.arm(3000000)
	r := a.sp238Registration
	w := r.w
	w.candidate.ingress.args.Limits = f1CatalogueLimits()
	require.Equal(t, core.ESDTSCAddress, w.tx.RcvAddr)
	require.Equal(t, r.ctx.issuer, w.tx.SndAddr)
	proof := a.signed(a.admissionRequest(), "admission", 0, 950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
	check("admit", AdmissionDecisionFunctionName, "issuer", w.tx.Value, strconv.FormatUint(w.tx.GasLimit, 10), w.tx.Data,
		[]string{"scope owner:address", "programme:bytes", "decision version:bytes", "evidence commitment:bytes", "valid until:u64be", "admission certificate:envelope"},
		"current admission roster certificate; issuer original", "Ok; decision and standing recorded",
		r.ctx.scopeOwner, r.ctx.programme, a.version, a.commitment, qualA38U64(a.validUntil), proof)
	require.Empty(t, a.decision())
	require.Empty(t, r.stored())
	code, err = a.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, a.body(), a.decision())
	require.Equal(t, qualA38Split(r.ctx.intentBody)[10], a.decision())

	p, q, s := r.intentProofs(950, 1040)
	bundle := qualRecordFrame(p, q, s)
	data := f1CatalogueData(vm.DRWABootstrapIntentFunction, r.ctx.intentBody, bundle)
	const gas = uint64(60000000)
	check("intent", vm.DRWABootstrapIntentFunction, "issuer", zero, strconv.FormatUint(gas, 10), data,
		[]string{"intent body:frame", "three proofs:frame"},
		"admission, proposed administration possession, independent approval; issuer original", "Ok; OPEN intent",
		r.ctx.intentBody, bundle)
	code, err = w.another(t, data, zero, gas)(w.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, qualRecordFrame(r.ctx.intentBody, []byte("OPEN"), nil), r.stored())
	require.Zero(t, r.count())

	registryFunding, registryEffects := r.compose()
	registryPrice := sp238ERegistryDeltaMaximum
	registryPricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{RegistryDeltaCarrierClass: registryPrice})})
	require.NoError(t, err)
	registryFunding.args.Prices = registryPricing
	registryFunding.args.Limits = f1CatalogueLimits()
	registryEffects.args.Limits = f1CatalogueLimits()
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	w.confirmEpoch()
	frame := qualRecordFrame(r.certificates.admission, r.certificates.possession, r.certificates.independent)
	data = lanetRegistrationData(r, nil)
	fee := big.NewInt(1000)
	check("register", "DRWARegisterToken", "issuer", fee, strconv.FormatUint(gas, 10), data,
		[]string{"intent id:hash", "creation body:frame", "three certificates:frame"},
		"admission, proposed administration possession, independent approval over creation; issuer original", "Ok; intent consumed and token registered",
		r.ctx.intentID, r.creation, frame)
	code, err = w.another(t, data, fee, gas)(w.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, "CONSUMED", r.status())
	require.EqualValues(t, 1, r.count())
	records, err := newRegistrationRecords(w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	token := intent.tokenID
	require.True(t, vmcommon.ValidateToken(token))
	associated, manager, err := records.registeredToken(token)
	require.NoError(t, err)
	require.Equal(t, r.ctx.intentBody, associated.encoded)
	require.Equal(t, ReservedManagerAddress(), manager)
	account, err := w.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	tokenRecord, _, err := account.(state.UserAccountHandler).RetrieveValue(token)
	require.NoError(t, err)
	native := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(native, tokenRecord))
	require.Equal(t, ReservedManagerAddress(), native.OwnerAddress)
	require.Equal(t, core.FungibleESDT, string(native.TokenType))
	require.Zero(t, native.MintedValue.Sign())
	require.Empty(t, native.SpecialRoles)

	registryLeg, err := carrierLegGas(registryPrice)
	require.NoError(t, err)
	registryResults := map[uint32]*smartContractResult.SmartContractResult{}
	for _, result := range w.results() {
		scr, ok := result.(*smartContractResult.SmartContractResult)
		require.True(t, ok)
		if bytes.HasPrefix(scr.Data, []byte(RegistryDeltaFunctionName+"@")) {
			shard := uint32(scr.RcvAddr[len(scr.RcvAddr)-1])
			require.NotContains(t, registryResults, shard)
			registryResults[shard] = scr
		} else {
			// Version 2 also returns unspent native gas to the issuer.
			require.Equal(t, r.ctx.issuer, scr.RcvAddr)
			require.Equal(t, vmData.DirectCall, scr.CallType)
			require.Zero(t, scr.GasLimit)
		}
	}
	require.Len(t, registryResults, 3)
	member := append(bytes.Clone(token), qualA38U64(0)...)
	for shard := uint32(0); shard < 3; shard++ {
		result := registryResults[shard]
		require.NotNil(t, result)
		require.Equal(t, core.ESDTSCAddress, result.SndAddr)
		require.Equal(t, registryLeg, result.GasLimit)
		args := [][]byte{token, qualA38U64(0), sp280Limit(registryPrice.Destination)}
		wire := string(f1CatalogueData(RegistryDeltaFunctionName, args...)) + "@" + hexEncode(append(bytes.Clone(member), byte(shard))) + "@" + hexEncode(member) + "@"
		require.Equal(t, wire, string(result.Data))
		store := qualContainmentStore(t)
		registry, err := NewShardRegistry(store, shard)
		require.NoError(t, err)
		require.NoError(t, registry.BeginExecution())
		call := sp222Delta(string(token), 0)
		call.RecipientAddr, call.GasProvided, call.Arguments = result.RcvAddr, result.GasLimit, args
		answer, err := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, call)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, answer.ReturnCode)
		require.Equal(t, registryPrice.Completion, answer.GasRemaining)
		memberNow, err := registry.ClassifyToken(token)
		require.NoError(t, err)
		require.True(t, memberNow)
		callbackData := []byte("@00")
		for _, item := range answer.ReturnData {
			callbackData = append(callbackData, []byte("@"+hexEncode(item))...)
		}
		callbackData, err = contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(), callbackData, &vmcommon.AsyncArguments{CallID: append(bytes.Clone(member), byte(shard)), CallerCallID: member}, w.parser.ParseArguments)
		require.NoError(t, err)
		code, err = w.processor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: zero, SndAddr: registryDeltaSystemAddress(shard), RcvAddr: core.ESDTSCAddress, CallType: vmData.AsynchronousCallBack, GasPrice: w.tx.GasPrice, GasLimit: answer.GasRemaining, PrevTxHash: []byte("leg"), OriginalTxHash: []byte("registration"), Data: callbackData})
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	}
	memberAcknowledged, err := registryEffects.MemberAcknowledged(token)
	require.NoError(t, err)
	require.True(t, memberAcknowledged)
	registryRecord, err := registryFunding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(token, 0))
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, registryRecord.Phase)

	i := &sp238Installation{sp238Registration: r, token: token, sets: []registrationApprovalAuthority{r.ctx.admission, r.ctx.pa}}
	i.keys = append(i.keys, r.keys["REGISTER_TOKEN_ADMISSION"], r.keys["PROGRAM_ADMINISTRATION"])
	ia := i.args()
	ia.Limits = f1CatalogueLimits()
	i.owner, err = NewProgrammeAuthorityInstallation(ia)
	require.NoError(t, err)
	// Only Installation is consulted by this driver's installation branch.
	// The other owners are required constructor inputs, not called here.
	readinessWorld := sp238DriversNew(t)
	driverArgs := readinessWorld.drivers.args
	driverArgs.Installation = i.owner
	driver, err := NewRegistrationDrivers(driverArgs)
	require.NoError(t, err)
	w.candidate.extensions = &dispatchExtensions{drivers: map[string]DriverOperation{ProgrammeAuthorityInstallFunctionName: driver.Drive}}
	proofs := qualRecordFrame(i.proof(0), i.proof(1))
	data = f1CatalogueData(ProgrammeAuthorityInstallFunctionName, token, proofs)
	check("install", ProgrammeAuthorityInstallFunctionName, "any account", zero, strconv.FormatUint(gas, 10), data,
		[]string{"token:bytes", "per-set proofs:frame"},
		"each introduced set's own possession envelope; payer original", "Ok; programme sets installed", token, proofs)
	code, err = w.another(t, data, zero, gas)(w.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	bodies, hashes, _, err := i.installed()
	require.NoError(t, err)
	require.Equal(t, [][]byte{r.ctx.admission.body, r.ctx.pa.body}, bodies)
	require.Equal(t, [][]byte{r.ctx.admission.bodyHash, r.ctx.pa.bodyHash}, hashes)

	// Registration's native readiness driver has a two-effect qualification
	// world with the registry member already retained. Its driver is exercised
	// at the measured price; explicit final evidence closes each admin leg.
	d := readinessWorld
	d.acknowledgeMember(0, 1, 2)
	adminPrice := sp238EAdminMaximum
	adminGas, err := carrierLegGas(carrierLegPrice(AdminEffectCarrierClass, adminPrice))
	require.NoError(t, err)
	adminExecution := 2 * (adminPrice.Source + 3*adminGas)
	require.EqualValues(t, 130540500, adminExecution)
	adminPricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{AdminEffectCarrierClass: adminPrice})})
	require.NoError(t, err)
	d.readiness.args.Funding.args.Prices = adminPricing
	d.effects.args.Funding.args.Prices = adminPricing
	dToken := []byte(sp232Token)
	data = f1CatalogueData(RegistrationReadinessFunctionName, dToken)
	check("native-ready", RegistrationReadinessFunctionName, "any account", zero, fmt.Sprintf("1+len(data)+%d", adminExecution), data,
		[]string{"token:bytes"}, "payer original; no extra certificate", "Ok; two three-shard effects opened (owner-level)", dToken)
	opened, remaining, err := d.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, dToken), adminExecution)
	require.NoError(t, err)
	require.Zero(t, remaining)
	adminLegs := sp232Transfers(opened)
	require.Len(t, adminLegs, 6)
	ids, err := d.readiness.Effects(dToken)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	for effect := range ids {
		for shard := uint32(0); shard < 3; shard++ {
			leg := adminLegs[effect*3+int(shard)]
			require.Equal(t, adminGas, leg.GasLimit)
			name, args := sp238Arguments(t, leg)
			require.Equal(t, AdminEffectFunctionName, name)
			require.Len(t, args, 1)
			d.apply(shard, leg)
		}
	}
	for effect, id := range ids {
		for shard := uint32(0); shard < 3; shard++ {
			ev := d.evidence(d.shards[shard], id, shard)
			args := [][]byte{id, sp238Index(shard), ev}
			data = f1CatalogueData(AdminEffectAcknowledgeFunctionName, args...)
			if effect == 0 && shard == 0 {
				check("admin-ack", AdminEffectAcknowledgeFunctionName, "any account", zero, fmt.Sprintf("1+len(data)+%d", adminPrice.Completion), data,
					[]string{"effect id:hash", "leg:u32be", "applied item:witness"}, "canonical-final applied-leg witness; payer original", "Ok; each effect leg acknowledged (owner-level)", args...)
			}
			_, remaining, err = d.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, args...), adminPrice.Completion)
			require.NoError(t, err)
			require.Zero(t, remaining)
		}
	}
	require.NoError(t, d.readiness.Verify(dToken))

	// The existing joined world has all three native readiness effects. Its
	// entry, not a locally reconstructed unsigned activation, provides the
	// exact next transaction and canonical-final presentations.
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	c := j.chain
	jw := j.e.r.w
	drivers, err := NewPhaseDrivers(c.origin, c.presenter)
	require.NoError(t, err)
	require.NoError(t, drivers.SetHeaderTimeSource(jw.hook))
	require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
	jw.candidate.extensions = &dispatchExtensions{drivers: map[string]DriverOperation{}, outcomes: map[string]CarrierOutcomeReader{}}
	for _, name := range PhaseDriverFunctionNames() {
		jw.candidate.extensions.drivers[name] = drivers.Drive
	}
	jw.candidate.extensions.outcomes[BootstrapStateFunctionName] = func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, e := c.origin.Outcome(input)
		return result.Completion, e
	}
	jw.confirmEpoch()
	require.NoError(t, InstallMetachainCarrierNames(jw.builtIns))
	bootstrapPrice := sp238BootstrapMaximumPrice
	bootstrapLeg, err := carrierLegGas(bootstrapPrice)
	require.NoError(t, err)
	require.EqualValues(t, 78981400, bootstrapLeg)
	bootstrapExecution := bootstrapPrice.Source + 3*bootstrapLeg
	require.EqualValues(t, 315557550, bootstrapExecution)
	pricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{BootstrapStateCarrierClass: bootstrapPrice})})
	require.NoError(t, err)
	c.origin.args.Funding.args.Prices = pricing
	c.origin.args.Funding.args.Limits = f1CatalogueLimits()
	require.NoError(t, c.origin.SetDependencyLimits(f1CatalogueLimits()))
	data = f1CatalogueData(BootstrapStateReplicateFunctionName, j.e.token)
	check("bootstrap", BootstrapStateReplicateFunctionName, "any account", zero, fmt.Sprintf("1+len(data)+%d", bootstrapExecution), data,
		[]string{"token:bytes"}, "payer original; no extra certificate", "Ok; three bootstrap legs emitted", j.e.token)
	code, err = jw.another(t, data, zero, uint64(1+len(data))+bootstrapExecution)(jw.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	var bootLegs []*smartContractResult.SmartContractResult
	for _, result := range jw.results() {
		if scr, ok := result.(*smartContractResult.SmartContractResult); ok && bytes.HasPrefix(scr.Data, []byte(BootstrapStateFunctionName+"@")) {
			bootLegs = append(bootLegs, scr)
		}
	}
	require.Len(t, bootLegs, 3)
	effect := sp238BootstrapEffect(c.binding)
	own, err := c.origin.admit(&vmcommon.VMOutput{}, j.e.token, true)
	require.NoError(t, err)
	for shard := uint32(0); shard < 3; shard++ {
		var scr *smartContractResult.SmartContractResult
		for _, leg := range bootLegs {
			if bytes.Equal(leg.RcvAddr, registryDeltaSystemAddress(shard)) {
				scr = leg
			}
		}
		require.NotNil(t, scr)
		require.Equal(t, core.ESDTSCAddress, scr.SndAddr)
		require.Equal(t, bootstrapLeg, scr.GasLimit)
		want := string(own.data) + "@" + hexEncode(sp280Limit(bootstrapPrice.Destination))
		require.Equal(t, want+"@"+hexEncode(append(bytes.Clone(effect), byte(shard)))+"@"+hexEncode(effect)+"@", string(scr.Data))
		require.NoError(t, c.deliver(shard, vmcommon.OutputTransfer{Data: []byte(want), GasLimit: scr.GasLimit}))
		c.shards[shard].settle()
		callbackData, err := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(), []byte("@00@"+hexEncode([]byte(BootstrapStateFunctionName))+"@"+hexEncode(j.e.token)), &vmcommon.AsyncArguments{CallID: append(bytes.Clone(effect), byte(shard)), CallerCallID: effect}, jw.parser.ParseArguments)
		require.NoError(t, err)
		code, err = jw.processor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: zero, SndAddr: registryDeltaSystemAddress(shard), RcvAddr: core.ESDTSCAddress, CallType: vmData.AsynchronousCallBack, GasPrice: jw.tx.GasPrice, GasLimit: bootstrapPrice.Completion, PrevTxHash: []byte("leg"), OriginalTxHash: []byte("driver"), Data: callbackData})
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	}
	progress, err := c.origin.args.Funding.Read(BootstrapStateCarrierClass, effect)
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, progress.Phase)
	_, credits := c.status()
	require.Zero(t, credits)
	for shard := uint32(0); shard < 3; shard++ {
		args := j.presentation(t, shard)
		data = f1CatalogueData(PhaseAcknowledgeFunctionName, args...)
		if shard == 0 {
			check("bootstrap-ack", PhaseAcknowledgeFunctionName, "any account", zero, "10000000", data,
				[]string{"family:bytes", "phase:bytes", "token:bytes", "shard:u32be", "executed header:hash", "phase item:witness", "bootstrap item:witness", "type commitment:hash", "burn role flag:bytes", "applied legs:frame", "member commitment:hash"},
				"canonical-final account witnesses for both items; payer original", "Ok; each shard credited", args...)
		}
		code, err = jw.another(t, data, zero, 10000000)(jw.target(t))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		_, credits = c.status()
		require.Equal(t, int(shard)+1, credits)
	}
	// Continue in the very same metachain and three shard stores.
	ae := j.e
	rep := &sp238Replicated{sp238Joined: j, t: t, materials: ae.ceb.materials[len(ae.ceb.body.authorities):]}
	for _, shard := range c.shards {
		owner, err := NewActivationState(ArgsActivationState{Accounts: shard.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: c.meta.hasher, Shard: shard.id, Shards: 3, RecordBytes: 4096, Dependencies: c.owners[shard.id].args.Dependencies})
		require.NoError(t, err)
		rep.owners = append(rep.owners, owner)
	}
	aw := ae.r.w
	rep.origin = ae.args.Replication
	rep.funding = rep.origin.funding
	rep.funding.args.Prices = &GasScheduleCarrierPricing{}
	rep.funding.args.Prices.(*GasScheduleCarrierPricing).GasScheduleChange(map[string]map[string]uint64{CarrierCostSection: {
		"ActivationStateSource": f1MeasuredActivationPrice.Source, "ActivationStateDestination": f1MeasuredActivationPrice.Destination,
		"ActivationStateSuccess": f1MeasuredActivationPrice.Success, "ActivationStateRefund": f1MeasuredActivationPrice.Refund,
		"ActivationStateCompletion": f1MeasuredActivationPrice.Completion}})
	ae.gas, ae.args.Gas = f1MeasuredOwnGas, f1MeasuredOwnGas
	ae.args.Registration.args.Limits = f1CatalogueLimits()
	rep.funding.args.Limits = f1CatalogueLimits()
	rep.origin.retention.limits = f1CatalogueLimits()
	ae.args.Host.(*BurnBoundConvergenceHost).args.Limits = f1CatalogueLimits()
	rep.installReplicationOwner()
	aw.candidate.extensions.outcomes[ActivationStateFunctionName] = func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, e := rep.origin.Outcome(input)
		return result.Completion, e
	}
	leg, err := carrierLegGas(f1MeasuredActivationPrice)
	require.NoError(t, err)
	require.EqualValues(t, 129357100, leg)
	execution := f1MeasuredOwnGas + f1MeasuredActivationPrice.Source + 3*leg
	require.EqualValues(t, 574366600, execution)
	activationGas := uint64(1+len(ae.data)) + execution
	name, actArgs := sp238Arguments(t, vmcommon.OutputTransfer{Data: ae.data})
	require.Equal(t, vm.DRWAActivationFunction, name)
	check("activate", vm.DRWAActivationFunction, "issuer", zero, fmt.Sprintf("1+len(data)+%d", execution), ae.data,
		[]string{"token:bytes", "genesis CEB:frame", "activation certificates:frame", "dependency materials:frame"},
		"activation admission, administration and recovery certificates; issuer original", "Ok; Active and three prepaid activation legs", ae.token, ae.ceb.raw, ae.certificates(ae.ceb.hash), ae.ceb.activationMaterials())
	require.Len(t, actArgs, 4)
	aw.execute = aw.another(t, ae.data, zero, activationGas)
	var activationErr error
	original := aw.candidate.operations.run[vm.DRWAActivationFunction]
	aw.candidate.operations.run[vm.DRWAActivationFunction] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		out, e := original(call)
		activationErr = e
		return out, e
	}
	code, err = rep.runActivation()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "activation operation: %v", activationErr)
	record := ae.value(append([]byte(registrationActivationPrefix), ae.token...))
	require.Equal(t, []byte("Active"), qualA38Split(record)[2])
	legs := sp232Transfers(rep.initial)
	require.Len(t, legs, 3)
	require.Zero(t, rep.initial.GasRemaining)
	activationLegs := map[uint32]*smartContractResult.SmartContractResult{}
	for _, result := range aw.results() {
		if scr, ok := result.(*smartContractResult.SmartContractResult); ok && bytes.HasPrefix(scr.Data, []byte(ActivationStateFunctionName+"@")) {
			shard := uint32(scr.RcvAddr[len(scr.RcvAddr)-1])
			require.NotContains(t, activationLegs, shard)
			activationLegs[shard] = scr
		}
	}
	require.Len(t, activationLegs, 3)
	activationEffect, err := rep.origin.activationEffect(ae.token, ae.ceb.hash)
	require.NoError(t, err)
	for shard := uint32(0); shard < 3; shard++ {
		name, arguments := sp238Arguments(t, legs[shard])
		require.Equal(t, ActivationStateFunctionName, name)
		require.Equal(t, append(append([][]byte{ae.token, ae.binding, record, ae.ceb.raw}, rep.materials...), sp280Limit(f1MeasuredActivationPrice.Destination)), arguments)
		require.Equal(t, leg, legs[shard].GasLimit)
		scr := activationLegs[shard]
		require.Equal(t, core.ESDTSCAddress, scr.SndAddr)
		require.Equal(t, registryDeltaSystemAddress(shard), scr.RcvAddr)
		require.Equal(t, leg, scr.GasLimit)
		require.Equal(t, string(legs[shard].Data)+"@"+hexEncode(append(bytes.Clone(activationEffect), byte(shard)))+"@"+hexEncode(activationEffect)+"@", string(scr.Data))
		call := rep.call(shard, arguments...)
		call.GasProvided = scr.GasLimit
		out, e := rep.owners[shard].Function().ProcessBuiltinFunction(nil, nil, call)
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		require.Equal(t, record, rep.shardValue(shard, append([]byte(registrationActivationPrefix), ae.token...)))
		require.Equal(t, ae.ceb.raw, rep.shardValue(shard, append([]byte(currentLocalBodyPrefix), qualRecordFrame(ae.token, qualA38U64(1))...)))
		require.Equal(t, qualRecordFrame(qualA38U64(1), ae.ceb.hash), rep.shardValue(shard, append([]byte(currentLocalPointerPrefix), qualRecordFrame(ae.token)...)))
		require.Equal(t, qualRecordFrame(ae.token, qualA38U64(1), []byte("SETUP")), rep.shardValue(shard, append([]byte(lifecycleRecordPrefix), qualRecordFrame(ae.token)...)))
		require.Equal(t, f1MeasuredActivationPrice.Completion, out.GasRemaining)
		c.shards[shard].settle()
		callbackData, e := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(), []byte("@00@"+hexEncode([]byte(ActivationStateFunctionName))+"@"+hexEncode(ae.token)), &vmcommon.AsyncArguments{CallID: append(bytes.Clone(activationEffect), byte(shard)), CallerCallID: activationEffect}, aw.parser.ParseArguments)
		require.NoError(t, e)
		code, e = aw.processor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: zero, SndAddr: registryDeltaSystemAddress(shard), RcvAddr: core.ESDTSCAddress, CallType: vmData.AsynchronousCallBack, GasPrice: aw.tx.GasPrice, GasLimit: out.GasRemaining, PrevTxHash: []byte("leg"), OriginalTxHash: []byte("activation"), Data: callbackData})
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
	}

	funded, err := rep.funding.Read(ActivationStateCarrierClass, activationEffect)
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, funded.Phase)
	// The remaining setup calls are qualification segments, not a successful
	// localnet OPEn: the product doesn't supply the seal's admin precondition.
	// In particular don't substitute the test emergency/fence/holder stubs.
	setupPrice := setupMeasured
	setupLeg, err := carrierLegGas(setupPrice)
	require.NoError(t, err)
	require.EqualValues(t, 60307550, setupLeg)
	setupExecution := setupPrice.Source + 3*setupLeg
	require.EqualValues(t, 223259450, setupExecution)
	limits := f1CatalogueLimits()
	ready := sp238SProcessorNew(t, &sp238SProcessor{names: true, without: "admin", limits: &limits, prices: map[string]CarrierPrice{SetupPhaseCarrierClass: setupPrice, LifecycleSealCarrierClass: sp238SPrices[LifecycleSealCarrierClass]}, driver: []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}})
	check("setup-ready", SetupPhaseOpenFunctionName, "any account", zero, fmt.Sprintf("1+len(data)+%d", setupExecution), ready.data,
		[]string{"token:bytes", "phase:bytes"}, "payer original", "Ok; setup readiness phase opened", ready.token, []byte("SETUP_READY_ACK"))
	code, err = ready.r.w.another(t, ready.data, zero, uint64(1+len(ready.data))+setupExecution)(ready.r.w.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Len(t, ready.legs(), 3)
	for _, leg := range ready.legs() {
		require.Equal(t, setupLeg, leg.GasLimit)
	}
	sw := ready.r.w
	side := &sp238SSetupMeta{t: t, ceb: ready.ceb}
	setupBinding := sp238SBinding(ready.ceb, "SETUP_READY_ACK", "SETUP", "", ready.ceb.commitment(t))
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, setupBinding), sp238SItemKey(setupReadinessStatePrefix, setupBinding)
	for shard := uint32(0); shard < 3; shard++ {
		leg := ready.legs()[shard]
		wire := strings.Split(string(leg.Data), "@")
		require.Len(t, wire, 9)
		require.Equal(t, SetupPhaseFunctionName, wire[0])
		require.Equal(t, hexEncode(ready.token), wire[1])
		require.Equal(t, hexEncode(qualA38U64(1)), wire[2])
		require.Equal(t, hexEncode([]byte("SETUP_READY_ACK")), wire[3])
		require.Equal(t, hexEncode(setupBinding), wire[4])
		require.Equal(t, hexEncode(sp280Limit(setupPrice.Destination)), wire[5])
		callID, err := hex.DecodeString(wire[6])
		require.NoError(t, err)
		parentID, err := hex.DecodeString(wire[7])
		require.NoError(t, err)
		trans := vmcommon.OutputTransfer{Data: []byte(strings.Join(wire[:6], "@")), GasLimit: leg.GasLimit, Value: leg.Value, CallType: leg.CallType, SenderAddress: leg.SndAddr}
		sh := side.shard(shard, 9, func(sh *sp238SSetupShard) { sh.deliver(sh.setup(false).Function(), trans) })
		require.Len(t, sh.outputs, 1)
		answer := sh.outputs[0]
		require.Equal(t, setupPrice.Completion, answer.GasRemaining)
		callbackData := []byte("@00")
		for _, item := range answer.ReturnData {
			callbackData = append(callbackData, []byte("@"+hexEncode(item))...)
		}
		callbackData, err = contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(), callbackData, &vmcommon.AsyncArguments{CallID: callID, CallerCallID: parentID}, sw.parser.ParseArguments)
		require.NoError(t, err)
		code, err = sw.processor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: zero, SndAddr: registryDeltaSystemAddress(shard), RcvAddr: core.ESDTSCAddress, CallType: vmData.AsynchronousCallBack, GasPrice: sw.tx.GasPrice, GasLimit: answer.GasRemaining, PrevTxHash: []byte("leg"), OriginalTxHash: []byte("setup"), Data: callbackData})
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		ready.block.hash, ready.block.header = sh.f.bHash, sh.f.w.Consumer
		args := [][]byte{[]byte(ConvergenceFamilySetup), []byte("SETUP_READY_ACK"), ready.token, sp238Index(shard), sh.origin, sh.evidence(t, ackKey), sh.evidence(t, stateKey)}
		data = f1CatalogueData(PhaseAcknowledgeFunctionName, args...)
		if shard == 0 {
			check("setup-ack", PhaseAcknowledgeFunctionName, "any account", zero, "10000000", data,
				[]string{"family:bytes", "phase:bytes", "token:bytes", "shard:u32be", "executed header:hash", "phase item:witness", "readiness item:witness"}, "canonical-final account witnesses for both items; payer original", "Ok; each setup-ready shard credited", args...)
		}
		code, err = sw.another(t, data, zero, 10000000)(sw.target(t))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	}
	transition, err := ready.origin.transition(ready.token, "SETUP_READY_ACK")
	require.NoError(t, err)
	setupRecords := &convergenceRecords{codec: ready.origin.codec, maxShards: 3}
	key, binding, err := setupRecords.encode(transition)
	require.NoError(t, err)
	setupProgress, err := setupRecords.load(key, binding, 3)
	require.NoError(t, err)
	require.True(t, setupProgress.full())
	// Same ready token and stores: the issuer attempts the actual seal.
	sealCertificate := sp238SCertificate{use: scopedSetupSeal, role: "Program Administration Authority", transition: "SETUP_SEALED", kind: "approval",
		token: ready.token, cebHash: ready.ceb.hash, epoch: 1, notBefore: 950, until: 1040, signers: []int{0, 2, 4}, roster: "PROGRAM_ADMINISTRATION", set: ready.r.ctx.pa}
	sealFrame := sp238SCertificateFrame(ready.r.ctx, ready.r.keys, sealCertificate)
	data = f1CatalogueData(vm.DRWASetupSealFunction, ready.token, sealFrame)
	check("seal", vm.DRWASetupSealFunction, "issuer", zero, strconv.FormatUint(gas, 10), data, []string{"token:bytes", "administration certificate:frame"},
		"programme administration approval; caller original", "UserError; admin precondition unavailable", ready.token, sealFrame)
	code, err = sw.another(t, data, zero, gas)(sw.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, sp238SLifecycle(string(ready.token), 1, "SETUP"), ready.lifecycle())
	require.Empty(t, ready.r.system(sp238SPhaseKey(ready.ceb, "SETUP_SEALED")))
	// The unsealed world cannot open the quiescence phase. The product's
	// absent seal precondition and shard source also prevent its completion.
	data = f1CatalogueData(SetupPhaseOpenFunctionName, ready.token, []byte("DRWAQuiescenceAck"))
	check("quiescence", SetupPhaseOpenFunctionName, "any account", zero, fmt.Sprintf("1+len(data)+%d", setupExecution), data,
		[]string{"token:bytes", "phase:bytes"}, "payer original", "UserError; not sealed", ready.token, []byte("DRWAQuiescenceAck"))
	code, err = sw.another(t, data, zero, uint64(1+len(data))+setupExecution)(sw.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, ready.r.system(sp238SPhaseKey(ready.ceb, "DRWAQuiescenceAck")))
	// OPEN cannot follow the refused seal. Test its own refusal from an
	// explicitly separate pre-seeded sealed world with no admin source.
	pOpen := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: "OPEN", without: "admin"})
	name, args := sp238Arguments(t, vmcommon.OutputTransfer{Data: pOpen.data})
	require.Equal(t, vm.DRWASetupOpenFunction, name)
	require.Equal(t, pOpen.token, args[0])
	require.Equal(t, pOpen.r.ctx.issuer, pOpen.r.w.tx.SndAddr)
	require.Equal(t, pOpen.data, pOpen.r.w.tx.Data)
	check("open", vm.DRWASetupOpenFunction, "issuer", zero, strconv.FormatUint(gas, 10), pOpen.data, []string{"token:bytes", "administration certificate:frame"},
		"programme administration approval; caller original", "UserError; admin precondition unavailable", args...)
	code, err = pOpen.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, sp238SLifecycle(string(pOpen.token), 1, "SETUP_SEALED"), pOpen.lifecycle())
	require.Empty(t, pOpen.legs())

	t.Run("f09_construction_census_and_held_prerequisite_gate", TestQualF09ConstructionCensusAndHeldPrerequisiteGate)
	t.Run("f09_joined_token_held", TestQualF09JoinedTokenHeldInEveryPhase)
	require.Empty(t, steps, "every catalogue transaction is checked")
}
