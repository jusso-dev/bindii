// Command bindii-bouncer-nft enforces Bindii's ip and cidr block
// decisions in the kernel firewall: an nftables table "inet bindii" with
// timeout sets, or ipset plus iptables where nftables is unavailable. It
// needs CAP_NET_ADMIN and never touches rules outside its own table.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/jusso-dev/bindii/internal/bouncer"
)

var version = "dev"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("bindii-bouncer-nft", flag.ContinueOnError)
	var c bouncer.Common
	c.Register(fs, "bindii-bouncer-nft")
	backend := fs.String("backend", "auto", "auto, nftables or ipset")
	allowBroad := fs.Bool("allow-broad-cidrs", false, "allow CIDRs shorter than /16 (IPv4) or /32 (IPv6)")
	actions := fs.String("actions", "block", bouncer.ActionsUsage)
	uninstall := fs.Bool("uninstall", false, "remove the bouncer's table (or ipsets and chain) and exit")
	keep := fs.Bool("keep-on-exit", true, "leave blocked addresses in place on exit (they expire by timeout); false removes the table")
	showVersion := fs.Bool("version", false, "print the version")
	if err := bouncer.Parse(fs, args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	log := c.Logger("bindii-bouncer-nft")
	acts, err := bouncer.ParseActions(*actions)
	if err != nil {
		log.Error("invalid --actions", "error", err.Error())
		return 2
	}
	c.Actions = acts
	ctx, stop := bouncer.SignalContext()
	defer stop()
	if *uninstall {
		removed, err := bouncer.Uninstall(ctx, bouncer.ExecRunner{}, *backend)
		if err != nil {
			log.Error("uninstall failed", "error", err.Error())
			return 1
		}
		log.Info("removed", "backends", removed)
		return 0
	}
	b, err := bouncer.DetectBackend(ctx, bouncer.ExecRunner{}, *backend)
	if err != nil {
		log.Error("no firewall backend", "error", err.Error())
		return 1
	}
	if err := b.Setup(ctx); err != nil {
		log.Error("firewall setup failed (CAP_NET_ADMIN is required)", "backend", b.Name(), "error", err.Error())
		return 1
	}
	fw := bouncer.NewFirewall(b, *allowBroad, log)
	fw.Actions = acts
	cl, err := c.NewClient("bindii-bouncer-nft/"+version, []string{"ip", "cidr"}, fw, log)
	if err != nil {
		log.Error("cannot start", "error", err.Error())
		return 1
	}
	log.Info("running", "backend", b.Name(), "api", c.API)
	cl.Run(ctx)
	fw.Stop()
	if !*keep {
		tctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := b.Teardown(tctx); err != nil {
			log.Warn("teardown failed", "error", err.Error())
		}
	}
	return 0
}
