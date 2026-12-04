// Command rules-submit sends the policy proposals `rules-gen -proposals ... -evidence ...` wrote to
// the Landing Zone's Policy Governance Service, with the conformance evidence for them. It submits
// only; a different person approves in the Landing Zone.
//
//	rules-submit -proposals DIR -conformance FILE -lz https://HOST/bridge-control/v1 -token-file PATH
//
// The token is the pipeline workload identity's bearer token. It is read from a file, never from a
// flag or the environment, and is never printed. One line per ruleset version is written to stdout:
// profile, version, proposal reference, status.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sspl/sspl-cip-rego-rules/internal/rulesubmit"
	"github.com/sspl/sspl-cip-rego-rules/internal/safefs"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules-submit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	proposals := fs.String("proposals", "", "directory written by rules-gen -proposals")
	conformance := fs.String("conformance", "", "conformance evidence file (JSON: check, conformance, pairtest, testpack_ref)")
	lz := fs.String("lz", "", "Landing Zone API base URL")
	tokenFile := fs.String("token-file", "", "file holding the pipeline's bearer token")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var missing []string
	for _, f := range []struct{ name, value string }{
		{"-proposals", *proposals}, {"-conformance", *conformance}, {"-lz", *lz}, {"-token-file", *tokenFile},
	} {
		if f.value == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(stderr, "rules-submit: required: %s\n", strings.Join(missing, ", "))
		return 2
	}
	token, err := safefs.ReadFile(*tokenFile)
	if err != nil {
		fmt.Fprintf(stderr, "rules-submit: %v\n", err)
		return 1
	}
	res, err := rulesubmit.Submit(context.Background(), rulesubmit.Options{
		LZURL: *lz, Token: strings.TrimSpace(string(token)), ProposalsDir: *proposals, ConformanceFile: *conformance,
	})
	for _, r := range res {
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", r.Profile, r.Version, r.ProposalRef, r.Status)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
