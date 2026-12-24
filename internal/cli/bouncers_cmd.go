package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/decision"
)

// The bouncers commands manage API keys in the decision database under
// state.data_dir. The running daemon picks up changes within seconds.

func newBouncersCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "bouncers", Short: "Manage Decision API keys for bouncers and admin clients"}
	cmd.AddCommand(newBouncersAddCmd(g), newBouncersListCmd(g), newBouncersDeleteCmd(g))
	return cmd
}

func openKeys(g *globalOptions) (*decision.Keys, *decision.DB, error) {
	cfg, err := loadConfigForCLI(g)
	if err != nil {
		return nil, nil, &ExitError{Code: ExitValidation, Err: err}
	}
	if err := actAsOwner(g, cfg.State.DataDir); err != nil {
		return nil, nil, &ExitError{Code: ExitFailure, Err: err}
	}
	db, err := decision.OpenDB(cfg.State.DataDir, slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, nil, &ExitError{Code: ExitFailure, Err: err}
	}
	k, err := decision.NewKeys(db.SQL(), cfg.DecisionAPI.MaxBouncers)
	if err != nil {
		_ = db.Close(context.Background())
		return nil, nil, &ExitError{Code: ExitFailure, Err: err}
	}
	return k, db, nil
}

func newBouncersAddCmd(g *globalOptions) *cobra.Command {
	var perm string
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Create an API key (shown once)",
		Long: `Create an API key for a bouncer or admin client. The key is printed once and
only its SHA-256 hash is stored. Bouncers need --perm read (the default);
clients that add or delete decisions need --perm write.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			k, db, err := openKeys(g)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close(context.Background()) }()
			key, err := k.Add(cmd.Context(), args[0], perm)
			if err != nil {
				code := ExitFailure
				if errors.Is(err, decision.ErrInvalidName) || errors.Is(err, decision.ErrExists) || errors.Is(err, decision.ErrTooMany) {
					code = ExitValidation
				}
				return &ExitError{Code: code, Err: err}
			}
			_ = decision.Audit(cmd.Context(), db.SQL(), "cli", "bouncer.add", fmt.Sprintf(`{"name":%q,"perm":%q}`, args[0], perm))
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "API key for %s (%s). Store it now; it cannot be shown again:\n", args[0], perm)
			return g.emit(cmd, map[string]string{"name": args[0], "perm": perm, "key": key}, "%s\n", key)
		},
	}
	cmd.Flags().StringVar(&perm, "perm", decision.PermRead, "permission: read (bouncers) or write (admin clients)")
	return cmd
}

func newBouncersListCmd(g *globalOptions) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List API keys (names and prefixes, never keys)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, db, err := openKeys(g)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close(context.Background()) }()
			list, err := k.List(cmd.Context())
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if g.wantJSON(asJSON) {
				return writeJSON(cmd.OutOrStdout(), list)
			}
			if len(list) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no bouncers yet; create a key with: bindii bouncers add NAME")
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tPERM\tKEY PREFIX\tCREATED\tLAST SEEN\tLAST IP")
			for _, b := range list {
				seen := "never"
				if !b.LastSeen.IsZero() {
					seen = b.LastSeen.Format(time.RFC3339)
				}
				row(tw, b.Name, b.Perm, b.KeyPrefix+"...", b.CreatedAt.Format(time.RFC3339), seen, b.LastIP)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newBouncersDeleteCmd(g *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <name>",
		Short: "Revoke an API key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			k, db, err := openKeys(g)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close(context.Background()) }()
			if err := k.Delete(cmd.Context(), args[0]); err != nil {
				if errors.Is(err, decision.ErrNotFound) {
					return &ExitError{Code: ExitValidation, Err: fmt.Errorf("no bouncer named %q", args[0])}
				}
				return &ExitError{Code: ExitFailure, Err: err}
			}
			_ = decision.Audit(cmd.Context(), db.SQL(), "cli", "bouncer.delete", fmt.Sprintf(`{"name":%q}`, args[0]))
			return g.emit(cmd, map[string]string{"revoked": args[0]}, "revoked %s\n", args[0])
		},
	}
}
