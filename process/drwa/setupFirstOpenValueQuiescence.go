package drwa

import "github.com/multiversx/mx-chain-core-go/core/check"

// nativeFirstOpenValueQuiescence is a read-only binding to the shard's one
// accumulator. The native value original writes this same owner in its source
// journal. A changed or omitted binding cannot turn a zero count into proof.
type nativeFirstOpenValueQuiescence struct {
	setup   *SetupShard
	owner   *NativeDirectHolderOwner
	effects *OpenEffects
}

func (q *nativeFirstOpenValueQuiescence) IsInterfaceNil() bool { return q == nil }

func (q *nativeFirstOpenValueQuiescence) OpenEffects(token []byte) (uint64, []byte, error) {
	if q == nil || q.setup == nil || q.owner == nil || q.owner.args.Setup != q.setup ||
		q.setup.args.Effects != q.effects || !q.owner.firstOpenValueSourcesBound() {
		return 0, nil, ErrSetupShard
	}
	return q.effects.OpenEffects(token)
}

// firstOpenValueSourcesBound proves that each installed remote source route
// uses the SetupShard accumulator and funding over that same native store.
// The standalone same-shard FT route admits only local OPEN and creates no
// pending value effect. A missing remote source refuses before source debit.
func (o *NativeDirectHolderOwner) firstOpenValueSourcesBound() bool {
	if o == nil || o.args.Setup == nil || o.args.Setup.args.Effects == nil || o.args.ValueFunding == nil ||
		check.IfNil(o.args.Current) {
		return false
	}
	s := o.args.Setup
	if s.args.Effects.codec == nil || s.args.Effects.codec.state == nil ||
		s.args.Effects.codec.state.accounts != s.args.Accounts ||
		o.args.ValueFunding.codec == nil || o.args.ValueFunding.codec.state == nil ||
		o.args.ValueFunding.codec.state.accounts != s.args.Accounts {
		return false
	}
	direct := !check.IfNil(o.args.DirectSource)
	batch := !check.IfNil(o.args.BatchSource)
	return (direct || batch) && (!batch || o.args.BatchMaxLegs > 0 && o.args.BatchMaxAmountBytes > 0)
}

// BindNativeFirstOpenValueQuiescence attaches the shard's own accumulator
// only once an admitted remote value source is installed. With no source
// installed the existing refusal of shard quiescence remains unchanged.
func (o *NativeDirectHolderOwner) BindNativeFirstOpenValueQuiescence() error {
	if o == nil || o.args.Setup == nil {
		return ErrSetupShard
	}
	if check.IfNil(o.args.DirectSource) && check.IfNil(o.args.BatchSource) {
		return nil
	}
	if !o.firstOpenValueSourcesBound() {
		return ErrSetupShard
	}
	return o.args.Setup.SetQuiescenceSource(&nativeFirstOpenValueQuiescence{
		setup: o.args.Setup, owner: o, effects: o.args.Setup.args.Effects,
	})
}

var _ SetupQuiescenceSource = (*nativeFirstOpenValueQuiescence)(nil)
