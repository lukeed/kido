package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kido-sh/kido/internal/runtime"
)

func init() {
	register("fork", "Fork a new running container from a snapshot or running container", ctrFork)
}

func ctrFork(ctx context.Context, args []string) int {
	fs := ctrFlags("fork", "[OPTIONS] SNAPSHOT|CONTAINER")
	name := fs.String("name", "", "name for the new forked container")
	var ports ctrList
	fs.Var(&ports, "p", "publish a port: [IP:]HOST:GUEST[/tcp|udp] (host IP defaults to 127.0.0.1)")
	fs.Var(&ports, "publish", "publish a port: [IP:]HOST:GUEST[/tcp|udp]")
	network := fs.String("network", "", "network for the forked container (default, none, unix:PATH on kvm, or a user network on vz)")
	autoRemove := fs.Bool("rm", false, "remove the container when it exits (routes --disk-mode=auto to ephemeral)")
	noDaemon := fs.Bool("no-daemon", false, "bypass the kido-d slot pool and launch kido-vmm directly")
	diskMode := fs.String("disk-mode", runtime.DiskModeAuto, "root disk CoW mode: auto, ephemeral, or persistent")
	diskRAMBudget := fs.String("disk-ram-budget", "", "soft RAM ceiling for ephemeral disk overlay (default 128M)")
	diskQuota := fs.String("disk-quota", "", "hard write quota for ephemeral disk overlay (default 2G)")
	hugepages := fs.Bool("hugepages", false, "opt in to MADV_HUGEPAGE transparent hugepages for forked VM memory")
	isolation := fs.String("isolation", runtime.IsolationStandard, "host isolation profile: standard or strict")
	if err := fs.Parse(ctrInterspersed(fs, args)); err != nil {
		return 125
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 125
	}
	opts := runtime.ForkOptions{
		Name:          *name,
		Network:       *network,
		AutoRemove:    *autoRemove,
		NoDaemon:      *noDaemon,
		DiskMode:      *diskMode,
		DiskRAMBudget: *diskRAMBudget,
		DiskQuota:     *diskQuota,
		Hugepages:     *hugepages,
		Isolation:     *isolation,
	}
	for _, s := range ports {
		p, err := ctrPort(s)
		if err != nil {
			return ctrFail(err)
		}
		opts.Ports = append(opts.Ports, p)
	}
	forkCtx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	defer cancel()
	if !opts.NoDaemon {
		res, derr := runtime.TryDirectDaemonFork(forkCtx, runtime.DefaultHome(), fs.Arg(0), opts)
		if derr == nil {
			fmt.Println(res.ID)
			return 0
		}
		if !errors.Is(derr, runtime.ErrDaemonUnreachable) {
			return ctrFail(derr)
		}
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	defer ctrGuard()()
	c, err := rt.Fork(forkCtx, fs.Arg(0), opts)
	if err != nil {
		return ctrFail(err)
	}
	fmt.Println(c.ID)
	return 0
}
