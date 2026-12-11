package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"

	"github.com/hugr-lab/tresor-server/internal/kube"
	"github.com/hugr-lab/tresor-server/internal/seed"
)

// seedArgs is `tresor-server seed`'s command line (spec 044).
type seedArgs struct {
	url, tokenFile, file, handoffs, namespace, caFile string
	deleteHandoffs                                    bool
	wait                                              time.Duration
}

// handoffsKubernetes is -handoffs' value for the Kubernetes Secrets of a namespace.
const handoffsKubernetes = "kubernetes"

func parseSeedArgs(args []string) (seedArgs, error) {
	var a seedArgs
	flags := flag.NewFlagSet("tresor-server seed", flag.ContinueOnError)
	flags.StringVar(&a.url, "url", "", "the service's URL, with its base path (required)")
	flags.StringVar(&a.tokenFile, "token-file", "", "a file holding the bearer token of an administrator of every "+
		"secret, read at each request (required)")
	flags.StringVar(&a.file, "file", "", "the seed file: secrets: [{name, type, provider, scope, params, comment, "+
		"handoff, types, redactKeys, grants}] (required)")
	flags.StringVar(&a.handoffs, "handoffs", "", `where the hand-offs are: "kubernetes" (Secrets of -namespace, `+
		"through the Kubernetes API), or a directory holding one directory of files per hand-off")
	flags.StringVar(&a.namespace, "namespace", "", "the hand-offs' namespace (-handoffs kubernetes): the pod's own "+
		"when unset")
	flags.StringVar(&a.caFile, "ca-file", "", "PEM certificates trusted for the service, besides the system's")
	flags.BoolVar(&a.deleteHandoffs, "delete-handoffs", false, "drop each hand-off once its secret exists in tresor")
	flags.DurationVar(&a.wait, "wait", 5*time.Minute, "how long the service may take to answer at the start")
	if err := flags.Parse(args); err != nil {
		return a, err
	}
	switch {
	case flags.NArg() > 0:
		return a, fmt.Errorf("unexpected arguments %q", flags.Args())
	case a.url == "" || a.tokenFile == "" || a.file == "":
		return a, errors.New("tresor-server seed needs -url, -token-file and -file")
	}
	if u, err := url.Parse(a.url); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return a, errors.New("-url is an http or https URL")
	}
	return a, nil
}

// runSeed seeds the file's secrets through the service's API (spec 044). The file is read and checked first,
// so a malformed one makes no request.
func runSeed(a seedArgs, log *slog.Logger) error {
	raw, err := os.ReadFile(a.file)
	if err != nil {
		return fmt.Errorf("the seed file: %w", err)
	}
	f, err := seed.Parse(raw)
	if err != nil {
		return err
	}
	var handoffs seed.Handoffs
	switch a.handoffs {
	case "":
		for _, s := range f.Secrets {
			if s.Handoff != "" {
				return fmt.Errorf("secret %q names a hand-off, and -handoffs is not set", s.Name)
			}
		}
		handoffs = seed.Dir("") // never read: no secret names one
	case handoffsKubernetes:
		cfg, err := kube.Config()
		if err != nil {
			return err
		}
		ns, err := kube.Namespace(a.namespace)
		if err != nil {
			return errors.New("-namespace is required outside a pod")
		}
		dyn, err := dynamic.NewForConfig(cfg)
		if err != nil {
			return err
		}
		handoffs = seed.NewKube(dyn, ns)
	default:
		// a directory that is not there would make every hand-off one not given yet
		if info, err := os.Stat(a.handoffs); err != nil || !info.IsDir() {
			return errors.New("-handoffs: not a directory")
		}
		handoffs = seed.Dir(a.handoffs)
	}
	httpClient, err := seed.HTTPClient(a.caFile)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c := &seed.Client{Base: a.url, Token: seed.TokenFile(a.tokenFile), HTTP: httpClient, Log: log, Wait: a.wait}
	if err := c.Run(ctx, f, handoffs, a.deleteHandoffs); err != nil {
		return err
	}
	log.Info("tresor-server seed: done", "secrets", len(f.Secrets))
	return nil
}
