// Command rules-submit sends the policy proposals `rules-gen -proposals ... -evidence ...` wrote to
// the Landing Zone's Policy Governance Service, in two steps under two different logins:
//
//	rules-submit -step submit      -proposals DIR -lz https://HOST/bridge-control/v1 -token-file AUTHOR_TOKEN
//	rules-submit -step conformance -proposals DIR -conformance FILE -lz https://HOST/bridge-control/v1 -token-file PIPELINE_TOKEN
//
// The author's login is the maker; a different login approves in the Landing Zone. The pipeline only
// attaches test evidence. A token is read from a file, never from a flag or the environment, and is
// never printed. One line per ruleset version is written to stdout: profile, version, proposal
// reference, status.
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
	step := fs.String("step", "", "submit (the author's login) or conformance (the pipeline's login)")
	proposals := fs.String("proposals", "", "directory written by rules-gen -proposals")
	conformance := fs.String("conformance", "", "conformance evidence file (JSON: check, conformance, pairtest, testpack_ref); -step conformance only")
	lz := fs.String("lz", "", "Landing Zone API base URL")
	tokenFile := fs.String("token-file", "", "file holding the bearer token of the login running this step")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	required := []struct{ name, value string }{{"-proposals", *proposals}, {"-lz", *lz}, {"-token-file", *tokenFile}}
	switch *step {
	case "submit":
	case "conformance":
		required = append(required, struct{ name, value string }{"-conformance", *conformance})
	default:
		fmt.Fprintln(stderr, "rules-submit: -step must be submit or conformance")
		return 2
	}
	var missing []string
	for _, f := range required {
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
	opts := rulesubmit.Options{
		LZURL: *lz, Token: strings.TrimSpace(string(token)), ProposalsDir: *proposals, ConformanceFile: *conformance,
	}
	stepFn := rulesubmit.Submit
	if *step == "conformance" {
		stepFn = rulesubmit.AttachConformance
	}
	res, err := stepFn(context.Background(), opts)
	for _, r := range res {
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", r.Profile, r.Version, r.ProposalRef, r.Status)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
