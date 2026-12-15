package drwa

import (
	"math/big"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The R4 native-asset escrow route is withdrawn. Source-funded C8 phases use
// RootGasPhaseOwner and validated transaction gas units.
const RootStartFundingFunctionName = "DRWAStartFundedRoot"

type RootStartFundingQuote struct {
	StartGas, RetainedGas        uint64
	PriceIdentity, EscrowAddress []byte
}
type RootStartFundingLimits struct {
	Reservations  uint32
	RetainedBytes uint64
}
type RootStartFundingQuoteSource interface {
	RootStartFundingQuote(RootSelectedRecord) (RootStartFundingQuote, error)
	IsInterfaceNil() bool
}
type RootStartFundingState struct {
	Payer, Original, PriceIdentity, EscrowAddress []byte
	GasPrice, RetainedGas                         uint64
	RetainedValue                                 *big.Int
}
type RootStartFundingOwner struct{}

func NewRootStartFundingOwner(*RootNativeWriter, RootStartFundingQuoteSource, RootStartFundingLimits) (*RootStartFundingOwner, error) {
	return nil, ErrCarrierFunding
}
func (o *RootStartFundingOwner) IsInterfaceNil() bool { return o == nil }
func InstallRootStartFundingOwner(*MetaClassification, *RootStartFundingOwner) error {
	return ErrCarrierFunding
}
func (o *RootStartFundingOwner) Read(RootSelectedRecord) (RootStartFundingState, error) {
	return RootStartFundingState{}, ErrCarrierFunding
}
func (o *RootStartFundingOwner) Release(RootSelectedRecord) error { return ErrCarrierFunding }
func (o *RootStartFundingOwner) Drive(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
	return nil, 0, ErrCarrierFunding
}
