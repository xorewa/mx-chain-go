package drwa

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38, owner decision 74 (decision 2): the metachain side of the pre-OPEN
// operation and effect-accounting inventory, as a pinned test. It answers one
// question with the product's own source: which operations a transaction or
// a result can reach on the metachain for a registered token, and for each,
// whether it opens work on other shards and whether the token's open-effect
// accumulator counts that work.
//
// WHAT THIS INVENTORY SHOWS, PLAINLY: the accumulator counts admin effects
// and nothing else. Five other carrier classes send funded legs to the
// execution shards for a registered token before its first OPEN — the
// registry delta, the bootstrap state, the activation state, the lifecycle
// seal and the setup phase — and none of them is added to the accumulator.
// Each has its own acknowledgement (named below). Whether the quiescence of
// Part A L2496 ("open_effect_count == 0") must count them is not decided by
// this test; it is the fact the owner's decision needs.
//
// SP2-54 adds one experimental funding site, not a reachable native
// operation or carrier callback. Its per-version retained history now
// supports the reader; native ingress remains conditional under Q54.3–5.
//
// SP2-50 adds an execution-shard source funding site. The actual native
// original must be Active/OPEN at its current local CEB before and after
// the source join. The transport and historical origin proof remain held;
// neither this census nor the source code settles the F09 transition.
//
// A funding site, an admin-effect opening site or an operation name added to
// the product fails this test until it is classified here.

type sp238InventoryClass string

const (
	sp238Counted   sp238InventoryClass = "opens admin effects; each is added to the accumulator in its own journal"
	sp238Uncounted sp238InventoryClass = "funds a carrier that the accumulator does not count"
	sp238Resend    sp238InventoryClass = "sends legs of work already open again; opens nothing new"
	sp238Closes    sp238InventoryClass = "credits or closes work already open; opens nothing"
	sp238None      sp238InventoryClass = "writes the metachain's own records only; sends nothing to a shard"
)

func sp238ProductSites(t *testing.T, pattern string) []string {
	t.Helper()
	expression := regexp.MustCompile(pattern)
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var sites []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		function := ""
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "func ") {
				function = strings.SplitN(strings.TrimPrefix(line, "func "), "(", 3)[0] + "(" + strings.SplitN(strings.SplitN(line, "(", 3)[1], ")", 2)[0] + ")"
				if strings.HasPrefix(line, "func (") {
					function = strings.TrimSpace(strings.SplitN(strings.SplitN(line, ")", 2)[1], "(", 2)[0])
				}
			}
			if expression.MatchString(line) {
				sites = append(sites, file+" "+function)
			}
		}
	}
	sort.Strings(sites)
	return sites
}

func TestQualSP238MetachainPreOpenInventory(t *testing.T) {
	// 1. Every site that accepts a carrier's funding: one per carrier class.
	require.Equal(t, []string{
		"activationStateOrigin.go fundInitial",        // ActivationStateCarrierClass (D1 original activation)
		"adminEffectOrigin.go Open",                   // AdminEffectCarrierClass — the only counted one
		"bootstrapStateOrigin.go Replicate",           // BootstrapStateCarrierClass
		"directHolderNativeOwner.go reserve",          // DIRECT_TRANSFER/DIRECT_BATCH; execution-shard only, no SETUP holder-forward
		"emergencyReplication.go dispatchVersion",     // SP2-54: one per-version funding site; native Q54.5 ingress not approved
		"lifecycleSealOrigin.go Replicate",            // LifecycleSealCarrierClass
		"registryRegistration.go prepareRegistration", // RegistryDeltaCarrierClass
		"setupOrigin.go OpenPhase",                    // SetupPhaseCarrierClass
	}, sp238ProductSites(t, `[Ff]unding\.(Accept|accept)\(`))
	// The ordinary public native owner and the exact planned funding path
	// both enter the same private implementation. Count its one wrapper
	// separately: no funding operation has disappeared from the inventory.
	require.Equal(t, []string{"carrierFunding.go Accept"}, sp238ProductSites(t, `\bf\.accept\(`))

	// 2. Every caller of the accumulator: registration creates it, the admin
	// effect origin adds and removes. No other owner calls it.
	require.Equal(t, []string{"adminEffectOrigin.go Open", "registryRegistration.go prepareRegistration"},
		sp238ProductSites(t, `\.open\.(Add|Initialize)\(`))
	require.Equal(t, []string{"adminEffectOrigin.go Acknowledge"}, sp238ProductSites(t, `\.open\.Remove\(`))
	// Retain an independent census of the separate execution-shard value
	// members. No source funding or completing site is an additional
	// pre-OPEN metachain operation, and no carrier is admitted by this list.
	require.Equal(t, []string{"directHolderNativeOwner.go reserve"}, sp238ProductSites(t, `\.effects\.Add\(`))
	require.Equal(t, []string{"valueEffectCompletion.go complete"}, sp238ProductSites(t, `\.effects\.Remove\(`))
	require.Equal(t, []string{"setupShard.go ready"}, sp238ProductSites(t, `\.Effects\.Initialize\(`))

	// 3. Every site that opens an admin effect: all through AdminEffects.Open,
	// whose first write is the accumulator's Add
	// (TestQualSP238AdminEffectsAreCountedFromOpenToTerminal).
	require.Equal(t, []string{
		"burnForAllReadiness.go Open",
		"nativeSelectedRole.go CarryManagerEffect", // selected role uses the counted native admin origin
		"typeMaterialization.go Open",
	},
		sp238ProductSites(t, `[Ee]ffects\.Open\(`))

	// 4. Every operation of the metachain: the lease-bound functions and the
	// driver operations of the three halves.
	type entry struct {
		class sp238InventoryClass
		note  string
	}
	operations := map[string]entry{
		// Before a token exists (Z3 group 1): local records, no token.
		vm.DRWABootstrapIntentFunction:     {sp238None, "the OPEN intent; no token, no accumulator"},
		vm.DRWAAdmissionWithdrawalFunction: {sp238None, "the decision's tombstone"},
		vm.DRWAIntentCancellationFunction:  {sp238None, "OPEN to CANCELLED"},
		// The enrolment (added with its installation): local records only.
		vm.DRWAProgrammeEnrolmentFunction: {sp238None, "the scope's two authority sets from the genesis-committed appointment; no token, no carrier"},
		// The admission decision (added with its operation): local records only.
		vm.DRWAAdmissionDecisionFunction: {sp238None, "the issuer's decision and, with its first, its standing; no token, no carrier"},
		// Registration.
		vm.DRWARegistrationFunction:      {sp238Uncounted, "registry delta to every shard; creates the token's accumulator at zero; acknowledged per shard by the member's callback, and readiness cannot open before every shard acknowledged"},
		RegistryDeltaRedriveFunctionName: {sp238Resend, "the registry delta of an unacknowledged shard"},
		// Readiness (SP2-32/33).
		RegistrationReadinessFunctionName:  {sp238Counted, "the type and the burn-normalisation effects"},
		AdminEffectAcknowledgeFunctionName: {sp238Closes, "an admin leg's evidence; the last one removes the effect from the accumulator"},
		AdminEffectRedriveFunctionName:     {sp238Resend, "an unacknowledged admin leg"},
		// Authority sets.
		ProgrammeAuthorityInstallFunctionName: {sp238None, "the programme's authority sets"},
		// Bootstrap and activation (Lane H).
		BootstrapStateReplicateFunctionName:  {sp238Uncounted, "bootstrap state to every shard; acknowledged by the bootstrap readiness phase"},
		BootstrapStateRedriveFunctionName:    {sp238Resend, "the bootstrap state of one shard"},
		PhaseAcknowledgeFunctionName:         {sp238Closes, "a shard's phase acknowledgement"},
		vm.DRWAActivationFunction:            {sp238Uncounted, "genesis CEB, lifecycle, counters and original prepaid activation state to every shard"},
		ActivationStateReplicateFunctionName: {sp238None, "former experimental initial payer is refused under D1 A"},
		ActivationStateRedriveFunctionName:   {sp238Resend, "the activation state of one shard"},
		// Setup (Lane S).
		SetupPhaseOpenFunctionName:       {sp238Uncounted, "the call for a setup phase to every shard; acknowledged by that phase"},
		SetupPhaseRedriveFunctionName:    {sp238Resend, "a setup phase's call to one shard"},
		vm.DRWASetupSealFunction:         {sp238Uncounted, "the lifecycle seal to every shard; acknowledged by SETUP_SEALED_ACK"},
		LifecycleSealRedriveFunctionName: {sp238Resend, "the lifecycle seal of one shard"},
		vm.DRWASetupOpenFunction:         {sp238Uncounted, "the lifecycle record's OPEN to every shard through the seal's carrier; this is the first OPEN itself"},
	}
	all := append(vm.DRWALeaseOperationFunctions(), RegistrationDriverFunctionNames()...)
	all = append(all, PhaseDriverFunctionNames()...)
	all = append(all, SetupPhaseOpenFunctionName, SetupPhaseRedriveFunctionName, LifecycleSealRedriveFunctionName)
	for _, name := range all {
		_, classified := operations[name]
		require.True(t, classified, "%s is not classified", name)
	}
	require.Len(t, operations, len(all), "the inventory names an operation that does not exist")
	// F6: sections 1 and 4 by type, independently of the spellings above:
	// every funding acceptance and every dispatch registration
	// (qual_sp238_typed_inventory_test.go).
	sp238AssertTypedPreOpenInventory(t, all)

	// 5. The callbacks a shard's result can reach: the registry delta's
	// acknowledgement and one reader per other carrier: seven carrier names,
	// one per reachable funding site of section 1. The SP2-54 prototype has
	// no native callback registration. Each credits; none opens.
	require.Equal(t, []string{"DRWARegistryDelta", "DRWAAdminEffect", "DRWALifecycleSeal", "DRWABootstrapState", "DRWASetupPhase",
		"DRWAActivationState", RootNativeReplicaFunctionName}, MetachainCarrierFunctionNames())
	require.NotContains(t, MetachainCarrierFunctionNames(), emergencyHeadCarrierFunction)

	// 6. What does not exist on the metachain (Z3 groups 9, 10, 14): holder
	// decisions, emergency restriction, requalification, repair and terminal
	// operations have no lease-bound function, no driver and no carrier in
	// the default installation; the conditional emergency and root routes,
	// which no production constructor installs, are listed by type in
	// sp238ConditionalRegistrations. Their rows (SP2-41/42, SP2-54, SP2-52/56/57/58/61) are not
	// admitted at native ingress; the experimental SP2-54 owner is classified
	// by its funding site above, not by an invented reachable operation.
	for _, name := range all {
		lower := strings.ToLower(name)
		for _, absent := range []string{"emergency", "requalif", "terminal", "repair", "holder"} {
			require.NotContains(t, lower, absent, name)
		}
	}

	counted, uncounted := 0, 0
	for _, e := range operations {
		if e.class == sp238Counted {
			counted++
		}
		if e.class == sp238Uncounted {
			uncounted++
		}
	}
	require.Equal(t, 1, counted, "one operation opens effects the accumulator counts")
	require.Equal(t, 6, uncounted, "six operations fund carriers the accumulator does not count")
}
