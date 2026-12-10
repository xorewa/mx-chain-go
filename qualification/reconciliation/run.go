package reconciliation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
)

// Envelope records exact input identities. It is a metadata-only result and
// must be retained with the original submitted files for review.
type Envelope struct {
	InventorySHA256 string `json:"inventory_sha256"`
	InputSHA256     string `json:"input_sha256"`
	Report          Report `json:"report"`
}

// Run reads the two immutable input documents, binds the inventory digest to
// the expected lock, and writes a machine-readable reconciliation report.
// An incomplete report is valid output, not a passed qualification.
func Run(inventoryReader, inputReader io.Reader, files fs.FS, out io.Writer) error {
	inventoryBytes, err := io.ReadAll(inventoryReader)
	if err != nil {
		return err
	}
	inputBytes, err := io.ReadAll(inputReader)
	if err != nil {
		return err
	}
	inventory, err := Decode[Inventory](bytes.NewReader(inventoryBytes))
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	input, err := Decode[Input](bytes.NewReader(inputBytes))
	if err != nil {
		return fmt.Errorf("input: %w", err)
	}
	invHash := fmt.Sprintf("%x", sha256.Sum256(inventoryBytes))
	report, err := Reconcile(inventory, input, files)
	if err != nil {
		return err
	}
	if input.ExpectedLock.Components["inventory"] != invHash {
		report.Issues = append(report.Issues, Issue{"", "inventory_lock", "expected lock does not bind this exact inventory"})
		for i := range report.Slots {
			report.Slots[i].Status = "INCOMPLETE"
		}
		for i := range report.Groups {
			report.Groups[i].Status = "INCOMPLETE"
			report.Groups[i].Incomplete += report.Groups[i].Synthetic + report.Groups[i].MetadataMatched
			report.Groups[i].Synthetic = 0
			report.Groups[i].MetadataMatched = 0
		}
	}
	result := Envelope{invHash, fmt.Sprintf("%x", sha256.Sum256(inputBytes)), report}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}
