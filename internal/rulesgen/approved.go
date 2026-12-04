package rulesgen

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The Landing Zone's Policy Governance Service decides which ruleset versions may ship (PDE
// architecture document v4, section 7.1.1; docs/policy-binding.md B-7, B-8). Assembly checks the
// repository against its answer: a version that nobody approved, or that changed after approval,
// stops the build. The check is on the manifest this repository already keeps, not a replacement
// for it.

type approvedFile struct {
	Items []struct {
		Profile       string `json:"profile"`
		Version       string `json:"version"`
		Package       string `json:"package"`
		Entrypoint    string `json:"entrypoint"`
		InputContract string `json:"input_contract"`
		ContentDigest string `json:"content_digest"`
		Status        string `json:"status"`
	} `json:"items"`
}

// checkApproved returns an error naming every manifest ruleset that is not APPROVED with the digest
// the repository now has. It reads the response of GET /policy/rulesets?status=APPROVED, saved to a file.
func checkApproved(root string, m *manifestFile, approvedPath string) error {
	var f approvedFile
	if err := readJSON(approvedPath, &f); err != nil {
		return fmt.Errorf("rulesgen: approved list: %w", err)
	}
	// What was approved is the content digest AND the identity the bundle will advertise for it: a changed
	// package, entry point or input contract is a different policy even when the two shipped files are the same.
	type approvedRuleset struct{ digest, pkg, entrypoint, contract string }
	approved := map[string]approvedRuleset{} // "profile version" -> what was approved
	for _, it := range f.Items {
		if it.Status == "APPROVED" {
			approved[it.Profile+" "+it.Version] = approvedRuleset{it.ContentDigest, it.Package, it.Entrypoint, it.InputContract}
		}
	}
	var problems []string
	for _, r := range m.Rulesets {
		key := r.Profile + " " + r.Version
		want, ok := approved[key]
		if !ok {
			problems = append(problems, key+" is not approved")
			continue
		}
		have, err := rulesetDigest(root, r)
		if err != nil {
			return err
		}
		if have != want.digest {
			problems = append(problems, key+" changed since it was approved (approved "+want.digest+", repository has "+have+")")
		}
		if r.Package != want.pkg || entrypointOf(r) != want.entrypoint || m.InputContract != want.contract {
			problems = append(problems, key+" changed since it was approved: its package, entry point or input contract differs from the approved one")
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return errors.New("rulesgen: the bundle would ship rules the Policy Governance Service has not approved:\n  " + strings.Join(problems, "\n  "))
}
