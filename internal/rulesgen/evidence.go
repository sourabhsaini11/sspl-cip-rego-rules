package rulesgen

import (
	"fmt"
	"strings"
)

// ReviewEvidence is what the pipeline records about the merge request that approved a ruleset
// change. The Landing Zone's Policy Governance Service refuses a proposal without it and uses
// Author to stop the author from approving their own change (PDE architecture document, Journey 8).
type ReviewEvidence struct {
	MRURL      string   `json:"mr_url"`
	Author     string   `json:"author"`
	Reviewers  []string `json:"reviewers"`
	ApprovedAt string   `json:"approved_at,omitempty"`
}

// ReadReviewEvidence reads and checks an evidence file. Unknown fields, a missing merge request or
// author, and a review done only by the author are all refused: this is checked here as well as in
// the Landing Zone so a bad file fails in the pipeline, close to its cause.
func ReadReviewEvidence(path string) (*ReviewEvidence, error) {
	var e ReviewEvidence
	if err := readStrict(path, &e); err != nil {
		return nil, fmt.Errorf("rulesgen: review evidence: %w", err)
	}
	e.MRURL, e.Author = strings.TrimSpace(e.MRURL), strings.TrimSpace(e.Author)
	if e.MRURL == "" || e.Author == "" {
		return nil, fmt.Errorf("rulesgen: review evidence needs mr_url and author")
	}
	independent := false
	for _, r := range e.Reviewers {
		if r = strings.TrimSpace(r); r != "" && !strings.EqualFold(r, e.Author) {
			independent = true
		}
	}
	if !independent {
		return nil, fmt.Errorf("rulesgen: review evidence needs at least one reviewer other than the author")
	}
	return &e, nil
}
