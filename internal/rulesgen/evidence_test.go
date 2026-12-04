package rulesgen_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sspl/sspl-cip-rego-rules/internal/rulesgen"
)

func evidenceFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mr.json")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

const goodEvidence = `{"mr_url":"https://gitlab.example/rules/-/merge_requests/7","author":"alice","reviewers":["bob"],"approved_at":"2026-12-04T10:00:00Z"}`

func TestEvidenceFileIsFilledIntoEveryProposal(t *testing.T) {
	root := miniRoot(t, factsWithAmount)

	got, err := rulesgen.Proposals(rulesgen.ProposalOptions{Root: root, GitCommit: commit, EvidenceFile: evidenceFile(t, goodEvidence)})

	require.NoError(t, err)
	require.Len(t, got, 2)
	for _, p := range got {
		b, err := json.Marshal(p.Review.Evidence)
		require.NoError(t, err)
		require.JSONEq(t, goodEvidence, string(b))
	}
}

func TestWithoutAnEvidenceFileTheEvidenceStaysEmpty(t *testing.T) {
	root := miniRoot(t, factsWithAmount)
	got, err := rulesgen.Proposals(rulesgen.ProposalOptions{Root: root, GitCommit: commit})
	require.NoError(t, err)
	for _, p := range got {
		require.Nil(t, p.Review.Evidence, "the Landing Zone refuses a proposal without evidence; the repository never invents it")
	}
}

func TestEvidenceThatProvesNoIndependentReviewIsRefused(t *testing.T) {
	cases := map[string]string{
		"no merge request":    `{"author":"alice","reviewers":["bob"]}`,
		"no author":           `{"mr_url":"https://x/mr/1","reviewers":["bob"]}`,
		"no reviewers":        `{"mr_url":"https://x/mr/1","author":"alice","reviewers":[]}`,
		"only the author":     `{"mr_url":"https://x/mr/1","author":"alice","reviewers":["Alice"]}`,
		"unknown field":       `{"mr_url":"https://x/mr/1","author":"alice","reviewers":["bob"],"note":"x"}`,
		"not json":            `author=alice`,
		"blank reviewer only": `{"mr_url":"https://x/mr/1","author":"alice","reviewers":[" "]}`,
	}
	root := miniRoot(t, factsWithAmount)
	for name, body := range cases {
		_, err := rulesgen.Proposals(rulesgen.ProposalOptions{Root: root, GitCommit: commit, EvidenceFile: evidenceFile(t, body)})
		require.Error(t, err, name)
	}
	_, err := rulesgen.Proposals(rulesgen.ProposalOptions{Root: root, GitCommit: commit, EvidenceFile: filepath.Join(t.TempDir(), "missing.json")})
	require.Error(t, err, "a named evidence file that is not there is an error, not an empty proposal")
}
