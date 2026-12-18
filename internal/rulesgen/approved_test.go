package rulesgen_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sspl/sspl-cip-rego-rules/internal/rulesgen"
)

// approvedList writes what the Landing Zone's GET /policy/rulesets?status=APPROVED returns, built
// from the digests of the repository as it is now.
func approvedList(t *testing.T, root string, skip ...string) string {
	t.Helper()
	ps, err := rulesgen.Proposals(rulesgen.ProposalOptions{Root: root, GitCommit: commit})
	require.NoError(t, err)
	var items []map[string]any
nextProposal:
	for _, p := range ps {
		for _, s := range skip {
			if p.Ruleset.Version == s {
				continue nextProposal
			}
		}
		items = append(items, map[string]any{
			"proposal_ref": "RSP-" + p.Ruleset.Version, "profile": p.Ruleset.Profile, "version": p.Ruleset.Version,
			"package": p.Ruleset.Package, "entrypoint": p.Ruleset.Entrypoint, "input_contract": p.InputContract,
			"content_digest": p.ContentDigest, "status": "APPROVED",
		})
	}
	b, err := json.Marshal(map[string]any{"items": items})
	require.NoError(t, err)
	f := filepath.Join(t.TempDir(), "approved.json")
	require.NoError(t, os.WriteFile(f, b, 0o600))
	return f
}

func assembleWith(t *testing.T, root, approved string) (string, error) {
	t.Helper()
	d := t.TempDir()
	cat := write(t, d, "catalogue.json", catalogue)
	prof := write(t, d, "profile.json", upiProfile("R-UPI-TXN-MAX"))
	out := filepath.Join(t.TempDir(), "bundle")
	_, err := rulesgen.Generate(rulesgen.Options{Root: root, Catalogue: cat, Profiles: []string{prof}, Out: out, ApprovedFile: approved})
	return out, err
}

func TestAssemblyAcceptsEveryVersionApprovedWithTheSameDigest(t *testing.T) {
	root := miniRoot(t, factsWithAmount)

	out, err := assembleWith(t, root, approvedList(t, root))

	require.NoError(t, err)
	require.DirExists(t, out)
}

func TestAssemblyRefusesAVersionNobodyApproved(t *testing.T) {
	root := miniRoot(t, factsWithAmount)

	out, err := assembleWith(t, root, approvedList(t, root, "v5"))

	require.ErrorContains(t, err, "BRIDGE-UPI v5")
	require.ErrorContains(t, err, "not approved")
	require.NoDirExists(t, out, "a refused assembly leaves no partial bundle")
}

func TestAssemblyRefusesARulesetChangedAfterItWasApproved(t *testing.T) {
	root := miniRoot(t, factsWithAmount)
	approved := approvedList(t, root)
	require.NoError(t, os.WriteFile(filepath.Join(root, "rulesets/bridge_upi/v5/policy.rego"),
		[]byte("package cip.pde.bridge_upi.v5\n# edited after approval\n"), 0o600))

	_, err := assembleWith(t, root, approved)

	require.ErrorContains(t, err, "BRIDGE-UPI v5")
	require.ErrorContains(t, err, "changed since it was approved")
	require.NotContains(t, err.Error(), "BRIDGE-UPI v4", "the untouched version is fine")
}

func TestAssemblyReportsEveryProblemAtOnce(t *testing.T) {
	root := miniRoot(t, factsWithAmount)
	empty := filepath.Join(t.TempDir(), "approved.json")
	require.NoError(t, os.WriteFile(empty, []byte(`{"items":[]}`), 0o600))

	_, err := assembleWith(t, root, empty)

	require.ErrorContains(t, err, "BRIDGE-UPI v4")
	require.ErrorContains(t, err, "BRIDGE-UPI v5")
}

func TestOnlyAnApprovedRowCounts(t *testing.T) {
	root := miniRoot(t, factsWithAmount)
	ps, err := rulesgen.Proposals(rulesgen.ProposalOptions{Root: root, GitCommit: commit})
	require.NoError(t, err)
	var items []map[string]any
	for _, p := range ps {
		items = append(items, map[string]any{"profile": p.Ruleset.Profile, "version": p.Ruleset.Version, "content_digest": p.ContentDigest, "status": "REJECTED"})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	f := filepath.Join(t.TempDir(), "approved.json")
	require.NoError(t, os.WriteFile(f, b, 0o600))

	_, err = assembleWith(t, root, f)

	require.ErrorContains(t, err, "not approved")
}

func TestAnUnreadableApprovedListIsAnError(t *testing.T) {
	root := miniRoot(t, factsWithAmount)
	bad := filepath.Join(t.TempDir(), "approved.json")
	require.NoError(t, os.WriteFile(bad, []byte(`not json`), 0o600))

	_, err := assembleWith(t, root, bad)
	require.Error(t, err)
	_, err = assembleWith(t, root, filepath.Join(t.TempDir(), "missing.json"))
	require.Error(t, err)
}

func TestAssemblyRefusesAnIdentityChangeThatLeavesTheShippedFilesAlone(t *testing.T) {
	for name, edit := range map[string][2]string{
		"input contract": {`"input_contract":"v1"`, `"input_contract":"v2"`},
		"package":        {`"package":"cip.pde.bridge_upi.v5"`, `"package":"cip.pde.bridge_upi.v5x"`},
	} {
		root := miniRoot(t, factsWithAmount)
		approved := approvedList(t, root)
		mf := filepath.Join(root, "rulesets/manifest.template.json")
		b, err := os.ReadFile(mf)
		require.NoError(t, err)
		require.Contains(t, string(b), edit[0], name)
		require.NoError(t, os.WriteFile(mf, []byte(strings.Replace(string(b), edit[0], edit[1], 1)), 0o600))

		_, err = assembleWith(t, root, approved)

		require.ErrorContains(t, err, "package, entry point or input contract differs", name)
	}
}

func TestAnApprovedRowWithoutIdentityFieldsApprovesNothing(t *testing.T) {
	root := miniRoot(t, factsWithAmount)
	ps, err := rulesgen.Proposals(rulesgen.ProposalOptions{Root: root, GitCommit: commit})
	require.NoError(t, err)
	var items []map[string]any
	for _, p := range ps {
		items = append(items, map[string]any{"profile": p.Ruleset.Profile, "version": p.Ruleset.Version, "content_digest": p.ContentDigest, "status": "APPROVED"})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	f := filepath.Join(t.TempDir(), "approved.json")
	require.NoError(t, os.WriteFile(f, b, 0o600))

	_, err = assembleWith(t, root, f)

	require.Error(t, err, "fail closed: a list that does not say what was approved approves nothing")
}
