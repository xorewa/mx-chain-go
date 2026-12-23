package headertime

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	nodeErrors "github.com/multiversx/mx-chain-go/errors"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// HeaderMilliseconds is the DRWA-defined typed evaluated-header coordinate
// (Part A L550-568). It introduces no clock or encoding.
type HeaderMilliseconds uint64

var (
	ErrInactiveHeaderTime    = errors.New("DRWA evaluated-header context is inactive")
	ErrUnavailableHeaderTime = errors.New("DRWA evaluated-header milliseconds are unavailable")
	// ErrHeaderTimeBeforeEnforcement is the inactive answer of one known
	// cause: a block is in evaluation and the per-header activation predicate
	// is false for it, so no context is issued for that block. It is an
	// ErrInactiveHeaderTime (errors.Is), so every consumer that treats an
	// inactive context as before keeps doing so; a consumer that is reached
	// by transaction content can answer this cause as a denial, because the
	// block's own coordinate, not a fault of the node, produced it.
	ErrHeaderTimeBeforeEnforcement = fmt.Errorf("%w: the block in evaluation is before DRWA enforcement", ErrInactiveHeaderTime)
)

// HeaderTimeSource is the read-only typed view supplied by the native evaluated
// header owner. A consumer binds one source at construction, not per request.
// It adds no method to the upstream vm-common interfaces.
type HeaderTimeSource interface {
	EvaluatedHeaderTimeContext() (*HeaderTimeContext, error)
	IsInterfaceNil() bool
}

// EvaluatedHeaderTime owns operation contexts. The native hook uses BeginBound
// after successful installation and supplies its exclusive lease/identity
// checks. Unbound lifecycle convenience methods belong only to qualification
// fixtures; production contexts require the native owner callbacks.
type EvaluatedHeaderTime struct {
	mut        sync.RWMutex
	flags      common.EnableEpochsHandler
	marshaller marshal.Marshalizer
	hasher     hashing.Hasher
	current    *HeaderTimeContext
}

// HeaderTimeContext is an operation-owned capability, not a reusable cached
// timestamp. Its header identity and coordinate are captured from the same
// producer-owned native header. That producer must not mutate it during BeginBound.
// No mutable header or native installer alias is exposed by this component.
type HeaderTimeContext struct {
	owner        *EvaluatedHeaderTime
	headerHash   []byte
	epoch        uint32
	shard        uint32
	timestamp    uint64
	nonce, round uint64
	acquire      func() (func(), error)
	validate     func() error
}

func NewEvaluatedHeaderTime(flags common.EnableEpochsHandler, marshaller marshal.Marshalizer, hasher hashing.Hasher) (*EvaluatedHeaderTime, error) {
	if check.IfNil(flags) {
		return nil, nodeErrors.ErrNilEnableEpochsHandler
	}
	if check.IfNil(marshaller) {
		return nil, nodeErrors.ErrNilMarshalizer
	}
	if check.IfNil(hasher) {
		return nil, nodeErrors.ErrNilHasher
	}
	return &EvaluatedHeaderTime{flags: flags, marshaller: marshaller, hasher: hasher}, nil
}

// BeginBound attaches the native owner's lease and validation to this operation.
// The owner keeps its installer and clock private; consumers receive only the
// context. The callbacks are native constructor dependencies, never wire input.
func (p *EvaluatedHeaderTime) BeginBound(header data.HeaderHandler,
	acquire func() (func(), error), validate func() error) (*HeaderTimeContext, error) {
	if acquire == nil || validate == nil {
		p.Reset()
		return nil, ErrInactiveHeaderTime
	}
	return p.begin(header, acquire, validate)
}

func (p *EvaluatedHeaderTime) begin(header data.HeaderHandler,
	acquire func() (func(), error), validate func() error) (*HeaderTimeContext, error) {
	p.mut.Lock()
	defer p.mut.Unlock()
	p.current = nil
	if check.IfNil(header) {
		return nil, common.ErrNilHeaderHandler
	}
	if !header.IsHeaderV3() || !p.flags.IsFlagEnabledInEpoch(common.SupernovaFlag, header.GetEpoch()) {
		return nil, ErrUnavailableHeaderTime
	}
	identity, err := core.CalculateHash(p.marshaller, p.hasher, header)
	if err != nil {
		return nil, err
	}
	milliseconds, err := NativeHeaderMilliseconds(header, p.flags)
	if err != nil {
		return nil, err
	}
	context := &HeaderTimeContext{owner: p, headerHash: bytes.Clone(identity), epoch: header.GetEpoch(),
		shard: header.GetShardID(), timestamp: uint64(milliseconds), nonce: header.GetNonce(), round: header.GetRound(), acquire: acquire, validate: validate}
	p.current = context
	return context, nil
}

// NativeHeaderMilliseconds is the sole typed native header decoder. A
// retention owner may use it for exact hash-checked historical headers;
// it issues no live operation context, lease, or canonicality evidence.
// Policy decisions must still use the native hook's evaluated context.
func NativeHeaderMilliseconds(header data.HeaderHandler, flags common.EnableEpochsHandler) (HeaderMilliseconds, error) {
	if check.IfNil(header) {
		return 0, common.ErrNilHeaderHandler
	}
	if check.IfNil(flags) {
		return 0, nodeErrors.ErrNilEnableEpochsHandler
	}
	if !header.IsHeaderV3() || !flags.IsFlagEnabledInEpoch(common.SupernovaFlag, header.GetEpoch()) {
		return 0, ErrUnavailableHeaderTime
	}
	_, milliseconds, err := common.GetHeaderTimestamps(header, flags)
	if err != nil {
		return 0, err
	}
	// SP2-24 D-1 (b): zero supplies no typed coordinate.
	if milliseconds == 0 {
		return 0, ErrUnavailableHeaderTime
	}
	return HeaderMilliseconds(milliseconds), nil
}

// Reset invalidates contexts on an owning-mode handoff or recovery. The native
// adapter also invalidates its operation before raw installation, including a
// failed attempt; it need not reset this clock while a caller holds a lease.
func (p *EvaluatedHeaderTime) Reset() {
	p.mut.Lock()
	defer p.mut.Unlock()
	p.current = nil
}

// Lease holds the same immutable operation coordinate across a native effect.
// It exposes no setter, header alias, clock owner or host-provided timestamp.
func (c *HeaderTimeContext) Lease() (HeaderMilliseconds, uint32, func(), error) {
	if c == nil || c.owner == nil {
		return 0, 0, nil, ErrInactiveHeaderTime
	}
	releaseNative := func() {}
	if c.acquire != nil {
		var err error
		releaseNative, err = c.acquire()
		if err != nil {
			return 0, 0, nil, err
		}
	}
	p := c.owner
	p.mut.RLock()
	release := func() { p.mut.RUnlock(); releaseNative() }
	transferred := false
	defer func() {
		if !transferred {
			release()
		}
	}()
	if p.current != c {
		return 0, 0, nil, ErrInactiveHeaderTime
	}
	if c.validate != nil {
		if err := c.validate(); err != nil {
			return 0, 0, nil, err
		}
	}
	if !p.flags.IsFlagEnabledInEpoch(common.SupernovaFlag, c.epoch) {
		return 0, 0, nil, ErrUnavailableHeaderTime
	}
	_, milliseconds, err := common.PrepareTimestampBasedOnHeaderData(c.timestamp, c.epoch, p.flags)
	if err != nil {
		return 0, 0, nil, err
	}
	transferred = true
	return HeaderMilliseconds(milliseconds), c.epoch, release, nil
}

func (c *HeaderTimeContext) Milliseconds() (HeaderMilliseconds, error) {
	time, _, release, err := c.Lease()
	if err != nil {
		return 0, err
	}
	defer release()
	return time, nil
}

// HeaderIdentity returns defensive copies of native identity plus owning locus,
// for the producer/adapter binding. It grants no canonicality by itself.
func (c *HeaderTimeContext) HeaderIdentity() ([]byte, uint32) {
	if c == nil {
		return nil, 0
	}
	return bytes.Clone(c.headerHash), c.shard
}

// ExecutionCoordinates returns the immutable native execution coordinates captured
// from the same header as its identity. The lease must still be live.
func (c *HeaderTimeContext) ExecutionCoordinates() (uint32, uint32, uint64, uint64, error) {
	_, epoch, release, err := c.Lease()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer release()
	return c.shard, epoch, c.nonce, c.round, nil
}

// WasBound distinguishes a capability that the native header owner once
// issued from a zero-value context that no native owner ever issued. It does
// not expose the owner, header, lease or mutable clock state.
func (c *HeaderTimeContext) WasBound() bool { return c != nil && c.owner != nil }

func (p *EvaluatedHeaderTime) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	if p == nil {
		return nil, ErrInactiveHeaderTime
	}
	p.mut.RLock()
	defer p.mut.RUnlock()
	if p.current == nil {
		return nil, ErrInactiveHeaderTime
	}
	return p.current, nil
}

func (p *EvaluatedHeaderTime) IsInterfaceNil() bool { return p == nil }

// WithHeaderTime runs inside the caller's existing T04 rollback boundary.
// The native operation capability is checked across callbacks and writes.
// A reentrant installation invalidates the context; the final check therefore
// turns an otherwise successful callback into rollback, never a committed debit.
func WithHeaderTime(source HeaderTimeSource, context *HeaderTimeContext,
	execute func() (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	if check.IfNil(source) || context == nil {
		return nil, ErrInactiveHeaderTime
	}
	current, err := source.EvaluatedHeaderTimeContext()
	if err != nil {
		return nil, err
	}
	if current != context {
		return nil, ErrInactiveHeaderTime
	}
	if context.acquire != nil {
		release, err := context.acquire()
		if err != nil {
			return nil, err
		}
		defer release()
	}
	output, err := execute()
	if err != nil {
		return output, err
	}
	if _, err = context.Milliseconds(); err != nil {
		return nil, err
	}
	return output, nil
}
