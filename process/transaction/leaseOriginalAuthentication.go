package transaction

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"

	"github.com/multiversx/mx-chain-go/common"
)

// Construction C of DEFECTS item 25 (DEFECT25_CONSTRUCTIONS.md). Owner, 29
// November 2026, entry 80: "Approve C as a conditional engineering direction,
// not as acceptance. Keep the receipt-transport decision open." The receipt's
// transport through the pool is not touched by this file.

// ErrLeaseOriginalNotAuthenticated says that a lease-bound original the node
// holds did not pass the node's own check of its signatures at execution, or
// that the check was asked for a transaction that is not one.
var ErrLeaseOriginalNotAuthenticated = errors.New("DRWA lease-bound original not authenticated at execution")

// ErrLeaseOriginalSourceIncomplete signals that the NODE's validation source
// lacks a provider the check needs. It says nothing about the transaction:
// the caller must treat it as a fault of this node's construction, never as
// a denial of the transaction - a node that denied every lease-bound
// original for its own missing provider would disagree with every other
// node about the same block.
var ErrLeaseOriginalSourceIncomplete = errors.New("DRWA lease-original authentication source is incomplete")

// LeaseOriginalAuthentication is what an executing node established about a
// lease-bound original by checking it itself. It has no exported fields and
// no constructor but AuthenticateLeaseOriginal.
type LeaseOriginalAuthentication struct {
	hash             []byte
	guarded, relayed bool
	leaseBound       bool
	nativeSource     *NativeOriginalSourceAuthorization
}

// LeaseBound tells that the authenticated original is one of the reserved
// calls of the ESDT system contract that only a lease executes
// (RequiresDRWANativeValidationReceipt). The function authenticates whatever
// original its caller holds; which originals may reach a lease is decided by
// the caller (the metachain transaction processor's DRWA entry), and a
// caller that must not act on any other original can ask here.
func (a *LeaseOriginalAuthentication) LeaseBound() bool { return a != nil && a.leaseBound }

// Hash is the hash of exactly the bytes that were checked.
func (a *LeaseOriginalAuthentication) Hash() []byte {
	if a == nil {
		return nil
	}
	return bytes.Clone(a.hash)
}

// Guarded tells that the original carries the guarded option and that the
// guardian's co-signature over it was checked.
func (a *LeaseOriginalAuthentication) Guarded() bool { return a != nil && a.guarded }

// Relayed tells that the original names a relayer (the relayed form of
// version 3) and that the relayer's signature over it was checked. A
// lease-bound original cannot be of the two older relayed forms: its
// function is the lease's, not relayedTx or relayedTxV2.
func (a *LeaseOriginalAuthentication) Relayed() bool { return a != nil && a.relayed }

// AuthenticateLeaseOriginal checks, on the node's own providers, what a lease
// binds its call to — who signed these bytes, who co-signed them, and whether
// they were relayed — after the parts of the native integrity check that do
// not depend on an epoch:
//
//   - the transaction's version rule, its own integrity (a signature and a
//     value that is not negative, user names within their bound) and the
//     length of both addresses, exactly as the interception's integrity
//     check asks them (interceptedTransaction.go, integrity), and its chain
//     identifier;
//   - the sender's signature over the transaction;
//   - when the transaction carries the guarded option, the guardian's
//     co-signature; when it does not, that it names no guardian and carries no
//     guardian signature;
//   - when the transaction names a relayer or carries a relayer signature,
//     that both are well-formed and the relayer's signature verifies.
//
// It evaluates nothing that depends on the economics of an epoch: no fee
// value, no gas limit, no maximum gas price (that rule concerns set-guardian
// calls only, which a lease-bound original is not), and no flag that admits
// or refuses relayed transactions. Those are the source shard's, which has
// charged the transaction; the destination of an ordinary cross-shard
// transaction re-checks none of them either. The one
// epoch-dependent input is source.EnableSignedTxWithHash — whether a
// signature over the transaction's hash is admitted — which the caller gives
// for the epoch of execution; every node executing the same block gives the
// same value, so every node reaches the same answer for the same bytes.
//
// No verified cache is consulted or updated, no receipt is read, and nothing
// comes from a store. It authenticates whatever original the caller holds and
// reports whether that original is lease-bound (LeaseBound); it does not
// decide which originals may reach a lease. The checks it omits were weighed
// for lease-bound originals (the set-guardian gas price and the two older
// relayed forms are recognised by function names a lease-bound original
// cannot have): a caller that used the result for any other original would
// have to weigh them again. A refusal with ErrLeaseOriginalNotAuthenticated
// is a property of the transaction's bytes under that one flag: the caller
// must treat it as a denial of the transaction, never as an execution fault.
// ErrLeaseOriginalSourceIncomplete is the opposite: a fault of this node.
func AuthenticateLeaseOriginal(source NativeValidationSource, tx *nativeTransaction.Transaction) (*LeaseOriginalAuthentication, error) {
	// The node's own providers first: their absence is not a property of any
	// transaction.
	if err := source.CheckCompleteForLeaseAuthentication(); err != nil {
		return nil, err
	}
	if tx == nil || !bytes.Equal(tx.ChainID, []byte(source.ChainID)) {
		return nil, ErrLeaseOriginalNotAuthenticated
	}
	// The parts of the native integrity check that no epoch changes.
	if err := source.VersionChecker.CheckTxVersion(tx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLeaseOriginalNotAuthenticated, err)
	}
	if err := tx.CheckIntegrity(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLeaseOriginalNotAuthenticated, err)
	}
	if len(tx.RcvAddr) != source.Converter.Len() || len(tx.SndAddr) != source.Converter.Len() {
		return nil, ErrLeaseOriginalNotAuthenticated
	}
	encoded, err := source.ProtoMarshalizer.Marshal(tx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLeaseOriginalNotAuthenticated, err)
	}
	// The intercepted form gives the native signature checks their providers.
	// Its CheckValidity is NOT called: only the three checks below run.
	held, err := NewInterceptedTransaction(encoded, source.ProtoMarshalizer, source.SignMarshalizer, source.Hasher, source.KeyGen,
		source.Signer, source.Converter, source.Coordinator, source.FeeHandler, neverVerified{}, source.ArgsParser, []byte(source.ChainID),
		source.EnableSignedTxWithHash, source.TxSignHasher, source.VersionChecker, source.EnableEpochsHandler)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLeaseOriginalNotAuthenticated, err)
	}
	if err = held.verifySig(held.tx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLeaseOriginalNotAuthenticated, err)
	}
	if err = held.VerifyGuardianSig(held.tx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLeaseOriginalNotAuthenticated, err)
	}
	out := &LeaseOriginalAuthentication{hash: bytes.Clone(held.Hash()), guarded: source.VersionChecker.IsGuardedTransaction(held.tx),
		leaseBound: RequiresDRWANativeValidationReceipt(held.tx)}
	if common.IsRelayedTxV3(held.tx) {
		if !common.IsValidRelayedTxV3(held.tx) {
			return nil, ErrLeaseOriginalNotAuthenticated
		}
		if err = held.verifyRelayerSig(held.tx); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLeaseOriginalNotAuthenticated, err)
		}
		out.relayed = true
	}
	return out, nil
}

// CheckCompleteForLeaseAuthentication tells whether the node's validation
// source has every provider AuthenticateLeaseOriginal needs. A node that
// enforces DRWA checks it once at construction and refuses to be built
// without them; the function checks it again on every call.
func (source NativeValidationSource) CheckCompleteForLeaseAuthentication() error {
	if check.IfNil(source.ProtoMarshalizer) || check.IfNil(source.SignMarshalizer) || check.IfNil(source.Hasher) ||
		check.IfNil(source.TxSignHasher) || check.IfNil(source.KeyGen) || check.IfNil(source.Signer) ||
		check.IfNil(source.Converter) || check.IfNil(source.VersionChecker) || check.IfNil(source.Coordinator) ||
		check.IfNil(source.FeeHandler) || check.IfNil(source.ArgsParser) || check.IfNil(source.EnableEpochsHandler) ||
		source.ChainID == "" {
		return ErrLeaseOriginalSourceIncomplete
	}
	return nil
}
