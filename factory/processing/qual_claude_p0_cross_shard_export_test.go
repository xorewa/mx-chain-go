package processing

import (
	"reflect"
	"unsafe"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// ClaudeP0RegisteredToken stands in for one precondition only: that the
// given token is a registered DRWA member on this shard. An in-process world
// cannot produce the canonical final registration record the shard registry
// admits (process/drwa/registrySettlement.go L99-127, see
// qual_sp268_protected_original_routes_test.go), so after the factory's own
// block processor creator has built the native direct-holder owner, the
// registry source of the exact ShardClassification that owner holds
// (factory/processing/drwaDirectHolderOwner.go L67) answers "regulated" for
// that token and "ordinary" for any other. Nothing else is replaced. TEST ONLY.
func ClaudeP0RegisteredToken(pcf *processComponentsFactory, token string) {
	classification := pcf.drwaShardClassification
	if classification == nil {
		panic("the creator built no shard classification")
	}
	field := reflect.ValueOf(classification).Elem().FieldByName("source")
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().
		Set(reflect.ValueOf(drwa.ShardRegistrySource(&claudeP0Registry{token: token})))
}

type claudeP0Registry struct{ token string }

func (r *claudeP0Registry) ClassifyToken(id []byte) (bool, error) { return string(id) == r.token, nil }
func (r *claudeP0Registry) IsInterfaceNil() bool                  { return r == nil }
