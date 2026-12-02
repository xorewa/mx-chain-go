package processing

import "github.com/multiversx/mx-chain-go/process/drwa"

// SetRound20bReceiptInputsForTest supplies the synthetic journal dependency
// exclusively in test builds; no native or production configuration changes.
func (pcf *processComponentsFactory) SetRound20bReceiptInputsForTest(allocation drwa.NativeReceiptAllocation, maxBytes int) {
	pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{
		nativeReceiptJournal: &drwaNativeReceiptJournalInputs{allocation: allocation, maxBytes: maxBytes},
	}
}
