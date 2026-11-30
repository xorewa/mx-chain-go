package processing

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// qualSP238SCompleteSetupStateForTheSeal brings a factory-built shard node
// that already holds the token's membership, its lifecycle record in SETUP
// and its current CEB (hash cebHash, dependency hash dependencies) to the
// state the shard's setup owner attests when the setup seal is applied:
//
//   - PLANTED: the token's Active activation replica (the activation
//     replication is not run by the caller's test);
//   - an evaluated block on the node's hook, in an enforced epoch: the setup
//     owner reads through the block's time context, so the seal call must run
//     before the returned end is called;
//   - by the PRODUCT: the readiness phase call through the node's hook, which
//     initializes the SupplyState on the supply-origin shard, the
//     PositionTrackingState of a preserve-and-close plan and the token's
//     open-effect accumulator, and writes the shard's initialization item,
//     readiness state item and acknowledgement.
//
// The lifecycle record stays SETUP.
func qualSP238SCompleteSetupStateForTheSeal(t *testing.T, n *qualSP222Shard, token, epoch, cebHash, dependencies []byte) (end func()) {
	t.Helper()
	hasher := n.pcf.coreData.Hasher()
	frame := func(fields ...[]byte) []byte { return qualSP237Frame(t, n, fields...) }
	qualSP237Put(t, n, append([]byte(core.ProtectedKeyPrefix+"DRWA@registration@activation@"), token...),
		frame(token, hasher.Compute("the token's intent"), []byte("Active"), hasher.Compute("the readiness commitment")))

	shard := n.pcf.bootstrapComponents.ShardCoordinator().SelfId()
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(shard, 12, 470, 1237469))
	require.NoError(t, err)

	shards := n.pcf.bootstrapComponents.ShardCoordinator().NumberOfShards()
	ids := make([][]byte, shards)
	for id := uint32(0); id < shards; id++ {
		ids[id] = binary.BigEndian.AppendUint32(nil, id)
	}
	set := frame(ids...)
	binding := frame([]byte(drwa.ConvergenceFamilySetup), hasher.Compute(string(frame([]byte(drwa.ConvergenceFamilySetup), token, epoch, cebHash))),
		cebHash, []byte("SETUP_READY_ACK"), token, epoch, hasher.Compute(string(frame(token, epoch, []byte("SETUP")))), dependencies,
		hasher.Compute(string(set)), set, frame(token, epoch, cebHash), cebHash)
	// The retained destination work last (DEFECTS 80; format only).
	call := qualSP237Seal(token, epoch, []byte("SETUP_READY_ACK"), binding, binary.BigEndian.AppendUint64(nil, 60000))
	call.Function = drwa.SetupPhaseFunctionName
	output, err := n.hook.ProcessBuiltInFunction(call)
	require.NoError(t, err, "the product's readiness on this node")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	return end
}
