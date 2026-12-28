// Command bindii-bouncer-cloud pushes Bindii's ip and cidr block decisions
// to a cloud edge: a Cloudflare account IP list or AWS WAF IP sets. L7
// scopes (correlation, session, JA4) cannot be enforced at the edge and
// are ignored.
//
// Credentials come from environment variables or files with mode 0600 and
// are never logged.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/bouncer"
	"github.com/jusso-dev/bindii/pkg/client"
)

type (
	bouncerDecision = client.Decision
	bouncerDeleted  = client.Deleted
)

var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

func usage() {
	fmt.Fprintln(os.Stderr, `usage: bindii-bouncer-cloud cloudflare|aws-waf [flags]

  cloudflare  sync a Cloudflare account IP list (token: Account Filter Lists Edit)
  aws-waf     sync AWS WAFv2 IP sets (IAM: wafv2:GetIPSet, wafv2:UpdateIPSet)

Run a subcommand with -h for its flags.`)
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "cloudflare":
		return runCloudflare(args[1:])
	case "aws-waf":
		return runAWS(args[1:])
	case "-version", "--version":
		fmt.Println(version)
		return 0
	}
	usage()
	return 2
}

func secret(envName, file string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		return v, nil
	}
	if file == "" {
		return "", fmt.Errorf("set %s or the matching -file flag", envName)
	}
	return bouncer.ReadSecretFile(file)
}

func apiClient() *http.Client {
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second}}
}

func common(fs *flag.FlagSet, name string) (*bouncer.Common, *time.Duration, *bool, *string) {
	var c bouncer.Common
	c.Register(fs, name)
	interval := fs.Duration("interval", 30*time.Second, "minimum time between pushes (batches changes; cloud APIs are rate limited)")
	broad := fs.Bool("allow-broad-cidrs", false, "allow CIDRs shorter than /16 (IPv4) or /32 (IPv6)")
	actions := fs.String("actions", "block", bouncer.ActionsUsage)
	return &c, interval, broad, actions
}

func runSync(name string, c *bouncer.Common, targets []bouncer.CloudTarget, interval time.Duration, broad bool, actions string) int {
	log := c.Logger(name)
	acts, err := bouncer.ParseActions(actions)
	if err != nil {
		log.Error("invalid --actions", "error", err.Error())
		return 2
	}
	c.Actions = acts
	ctx, stop := bouncer.SignalContext()
	defer stop()
	var syncs []*bouncer.CloudSync
	for _, t := range targets {
		s := bouncer.NewCloudSync(t, interval, broad, log)
		s.Actions = acts
		syncs = append(syncs, s)
	}
	cl, err := c.NewClient(name+"/"+version, []string{"ip", "cidr"}, fanout(syncs), log)
	if err != nil {
		log.Error("cannot start", "error", err.Error())
		return 1
	}
	for _, s := range syncs {
		go s.Run(ctx)
	}
	log.Info("running", "targets", len(targets), "api", c.API)
	cl.Run(ctx)
	return 0
}

func runCloudflare(args []string) int {
	fs := flag.NewFlagSet("bindii-bouncer-cloud cloudflare", flag.ContinueOnError)
	c, interval, broad, actions := common(fs, "bindii-bouncer-cloud")
	account := fs.String("account", os.Getenv("CLOUDFLARE_ACCOUNT_ID"), "Cloudflare account ID (env CLOUDFLARE_ACCOUNT_ID)")
	list := fs.String("list", "", "IP list ID to manage")
	tokenFile := fs.String("token-file", "", "file holding the API token, mode 0600 (or env CLOUDFLARE_API_TOKEN)")
	limit := fs.Int("limit", 10000, "list item capacity for your plan")
	comment := fs.String("comment", "bindii", "comment marking items Bindii manages (others are never touched)")
	base := fs.String("api-base", "https://api.cloudflare.com/client/v4", "Cloudflare API base URL")
	if err := bouncer.Parse(fs, args); err != nil {
		return 2
	}
	if *account == "" || *list == "" {
		fmt.Fprintln(os.Stderr, "-account and -list are required")
		return 2
	}
	tok, err := secret("CLOUDFLARE_API_TOKEN", *tokenFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	t := &bouncer.Cloudflare{Account: *account, ListID: *list, Token: tok, BaseURL: *base, HTTP: apiClient(), Limit: *limit, Comment: *comment, Log: c.Logger("bindii-bouncer-cloud")}
	return runSync("bindii-bouncer-cloud", c, []bouncer.CloudTarget{t}, *interval, *broad, *actions)
}

func runAWS(args []string) int {
	fs := flag.NewFlagSet("bindii-bouncer-cloud aws-waf", flag.ContinueOnError)
	c, interval, broad, actions := common(fs, "bindii-bouncer-cloud")
	region := fs.String("region", os.Getenv("AWS_REGION"), "AWS region (us-east-1 for CLOUDFRONT scope; env AWS_REGION)")
	scope := fs.String("scope", "REGIONAL", "REGIONAL or CLOUDFRONT")
	v4 := fs.String("ipv4-set", "", "IPv4 IP set as name:id")
	v6 := fs.String("ipv6-set", "", "IPv6 IP set as name:id (optional)")
	endpoint := fs.String("endpoint", "", "WAFv2 endpoint (default https://wafv2.<region>.amazonaws.com)")
	if err := bouncer.Parse(fs, args); err != nil {
		return 2
	}
	if *region == "" || *v4 == "" {
		fmt.Fprintln(os.Stderr, "-region and -ipv4-set are required")
		return 2
	}
	if *scope != "REGIONAL" && *scope != "CLOUDFRONT" {
		fmt.Fprintln(os.Stderr, "-scope must be REGIONAL or CLOUDFRONT")
		return 2
	}
	ep := *endpoint
	if ep == "" {
		ep = "https://wafv2." + *region + ".amazonaws.com"
	}
	creds := func() (bouncer.AWSCredentials, error) {
		c := bouncer.AWSCredentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
		if c.AccessKeyID == "" || c.SecretAccessKey == "" {
			return c, errors.New("set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (for example from a credential process or instance role helper)")
		}
		return c, nil
	}
	if _, err := creds(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var targets []bouncer.CloudTarget
	for fam, spec := range map[string]string{"IPV4": *v4, "IPV6": *v6} {
		if spec == "" {
			continue
		}
		name, id, ok := strings.Cut(spec, ":")
		if !ok || name == "" || id == "" {
			fmt.Fprintf(os.Stderr, "IP set %q must be name:id\n", spec)
			return 2
		}
		targets = append(targets, &bouncer.AWSWAF{Region: *region, Scope: *scope, SetName: name, ID: id, Family: fam,
			Endpoint: ep, Creds: creds, HTTP: apiClient(), Now: time.Now})
	}
	return runSync("bindii-bouncer-cloud", c, targets, *interval, *broad, *actions)
}

// fanout feeds several cloud syncs from one client.
type fanout []*bouncer.CloudSync

func (f fanout) Snapshot(ds []bouncerDecision) {
	for _, s := range f {
		s.Snapshot(ds)
	}
}

func (f fanout) Apply(a []bouncerDecision, d []bouncerDeleted) {
	for _, s := range f {
		s.Apply(a, d)
	}
}
