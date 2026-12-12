package adoptionmaterialization

import (
	"fmt"
	"strings"
)

func RenderPlanText(plan Plan) (string, error) {
	lines := []string{
		"Adoption materialization plan",
		"State: ready",
		"Project: " + plan.ProjectID,
		"Transaction: " + plan.Transaction.TransactionID,
		"Desired state: " + plan.Transaction.DesiredStateID,
		fmt.Sprintf("Operations: %d", len(plan.Transaction.Operations)),
	}
	for _, operation := range plan.Transaction.Operations {
		lines = append(lines, fmt.Sprintf("- %s %s", operation.Action, operation.Path))
	}
	size := 0
	for _, line := range lines {
		size += len(line) + 1
	}
	// Keep the full header and the longest prefix of whole operations that
	// fits alongside an exact omission count. Never abbreviate a path.
	if size > MaximumTextBytes || len(lines) > MaximumTextLines {
		for omitted := 1; omitted <= len(plan.Transaction.Operations); omitted++ {
			last := len(lines) - 1
			size -= len(lines[last]) + 1
			lines = lines[:last]
			notice := fmt.Sprintf("Omitted operations: %d. Review the full plan with --format json before applying.", omitted)
			if size+len(notice)+1 <= MaximumTextBytes && len(lines)+1 <= MaximumTextLines {
				return boundedText(append(lines, notice))
			}
		}
		return "", fmt.Errorf("adoption materialization plan header and omission notice exceed the text limit")
	}
	return boundedText(lines)
}

func RenderReceiptText(receipt Receipt) (string, error) {
	lines := []string{
		"Adoption materialization receipt",
		"Operation: " + receipt.Operation,
		"State: " + receipt.State,
	}
	if receipt.ExpectedTransactionID != "" {
		lines = append(lines, "Expected transaction: "+receipt.ExpectedTransactionID)
	}
	if result := receipt.TransactionResult; receipt.State == ReceiptStateRecoveryRequired && result != nil && result.TransactionID != "" {
		lines = append(lines, "Pending transaction: "+result.TransactionID)
	}
	if receipt.ExpectedDesiredStateID != "" {
		lines = append(lines, "Expected desired state: "+receipt.ExpectedDesiredStateID)
	}
	if receipt.FailureClass != "" {
		lines = append(lines, "Failure: "+receipt.FailureClass)
	}
	if receipt.TransactionResult != nil {
		lines = append(lines, "Transaction state: "+receipt.TransactionResult.State)
		if receipt.TransactionResult.AppliedCountKnown {
			lines = append(lines, fmt.Sprintf("Applied: %d", receipt.TransactionResult.AppliedCount))
		}
		if receipt.TransactionResult.RecoveredBy != "" {
			lines = append(lines, "Recovery: "+receipt.TransactionResult.RecoveredBy)
		}
	}
	return boundedText(lines)
}

func boundedText(lines []string) (string, error) {
	if len(lines) > MaximumTextLines {
		return "", fmt.Errorf("adoption materialization text exceeds its line limit")
	}
	text := strings.Join(lines, "\n") + "\n"
	if len(text) > MaximumTextBytes {
		return "", fmt.Errorf("adoption materialization text exceeds its byte limit")
	}
	return text, nil
}
