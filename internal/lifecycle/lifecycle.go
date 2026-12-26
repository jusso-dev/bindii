// Package lifecycle starts components in order, waits for termination
// signals and stops components in reverse order within a deadline.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Component is a long-running part of the daemon.
type Component interface {
	Name() string
	// Start must return once the component is running. Long-running work
	// belongs in goroutines owned by the component.
	Start(ctx context.Context) error
	// Stop stops accepting new work and drains in-flight work until ctx is
	// done.
	Stop(ctx context.Context) error
}

// Failer is optionally implemented by components that can fail after Start
// returned, such as a listener whose Serve loop exits. A value on the
// channel triggers shutdown and Run returns the error.
type Failer interface {
	Failed() <-chan error
}

// ErrDrainTimeout is returned by Run when components did not stop before
// the shutdown timeout.
var ErrDrainTimeout = errors.New("shutdown drain timed out")

// Group runs a set of components.
type Group struct {
	Components      []Component
	ShutdownTimeout time.Duration
	// ShutdownDelay is how long the components go on after SIGTERM before
	// they are stopped. Whoever sends them requests, a load balancer for
	// example, may take a while to hear that they are going away.
	ShutdownDelay time.Duration
	Log           *slog.Logger
	// OnReload is called on SIGHUP, if set.
	OnReload func()
}

// Run starts every component in order and blocks until ctx is cancelled or
// SIGINT/SIGTERM is received. It then stops components in reverse order, after
// ShutdownDelay if it was SIGTERM. It returns ErrDrainTimeout if stopping overran ShutdownTimeout.
func (g *Group) Run(ctx context.Context) error {
	log := g.Log
	if log == nil {
		log = slog.Default()
	}
	log = log.With("component", "lifecycle")

	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	hup := make(chan os.Signal, 1)
	notifyHUP(hup)
	defer signal.Stop(hup)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	failed := make(chan error, len(g.Components))
	started := make([]Component, 0, len(g.Components))
	for _, c := range g.Components {
		if err := c.Start(runCtx); err != nil {
			log.Error("component failed to start", "name", c.Name(), "error", err.Error())
			stopErr := g.stop(log, started)
			return errors.Join(fmt.Errorf("start %s: %w", c.Name(), err), stopErr)
		}
		log.Debug("component started", "name", c.Name())
		started = append(started, c)
		if f, ok := c.(Failer); ok {
			go func(name string, ch <-chan error) {
				select {
				case err := <-ch:
					if err != nil {
						failed <- fmt.Errorf("%s failed: %w", name, err)
					}
				case <-runCtx.Done():
				}
			}(c.Name(), f.Failed())
		}
	}
	log.Info("bindii started")

	var runErr error
loop:
	for {
		select {
		case err := <-failed:
			log.Error("component failed, shutting down", "error", err.Error())
			runErr = err
			break loop
		case <-ctx.Done():
			log.Info("shutdown requested")
			break loop
		case s := <-sigs:
			log.Info("signal received, shutting down", "signal", s.String())
			if s == syscall.SIGTERM && g.ShutdownDelay > 0 {
				runErr = g.linger(ctx, log, sigs, failed)
			}
			break loop
		case <-hup:
			if g.OnReload != nil {
				log.Info("SIGHUP received, reloading")
				g.OnReload()
			}
		}
	}
	cancel()
	// A second SIGINT or SIGTERM during the drain aborts it immediately.
	stopCtx, abort := context.WithCancel(context.Background())
	defer abort()
	go func() {
		select {
		case s := <-sigs:
			log.Warn("second signal received, aborting drain", "signal", s.String())
			abort()
		case <-stopCtx.Done():
		}
	}()
	return errors.Join(runErr, g.stopWith(stopCtx, log, started))
}

// linger waits for ShutdownDelay, or until another signal or a failure.
func (g *Group) linger(ctx context.Context, log *slog.Logger, sigs <-chan os.Signal, failed <-chan error) error {
	log.Info("still serving, for those who have not heard of the shutdown yet", "for", g.ShutdownDelay.String())
	select {
	case <-time.After(g.ShutdownDelay):
	case <-ctx.Done():
	case s := <-sigs:
		log.Info("another signal received, not waiting any longer", "signal", s.String())
	case err := <-failed:
		log.Error("component failed", "error", err.Error())
		return err
	}
	return nil
}

func (g *Group) stop(log *slog.Logger, started []Component) error {
	return g.stopWith(context.Background(), log, started)
}

func (g *Group) stopWith(parent context.Context, log *slog.Logger, started []Component) error {
	timeout := g.ShutdownTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	var errs []error
	for i := len(started) - 1; i >= 0; i-- {
		c := started[i]
		if err := c.Stop(ctx); err != nil {
			log.Error("component failed to stop cleanly", "name", c.Name(), "error", err.Error())
			errs = append(errs, fmt.Errorf("stop %s: %w", c.Name(), err))
		}
	}
	if ctx.Err() != nil {
		errs = append(errs, ErrDrainTimeout)
	}
	if len(errs) == 0 {
		log.Info("bindii stopped")
	}
	return errors.Join(errs...)
}

// Func adapts plain functions to Component.
type Func struct {
	N       string
	StartFn func(context.Context) error
	StopFn  func(context.Context) error
}

// Name implements Component.
func (f Func) Name() string { return f.N }

// Start implements Component.
func (f Func) Start(ctx context.Context) error {
	if f.StartFn == nil {
		return nil
	}
	return f.StartFn(ctx)
}

// Stop implements Component.
func (f Func) Stop(ctx context.Context) error {
	if f.StopFn == nil {
		return nil
	}
	return f.StopFn(ctx)
}
