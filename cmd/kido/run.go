package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/runtime"
)

const ctrAttachCmd = "__attach"

func init() {
	register("run", "Create a container from an image and run a command in it", ctrRun)
	if len(os.Args) > 1 && os.Args[1] == ctrAttachCmd {
		register(ctrAttachCmd, "", ctrAttachMain)
	}
}

// ctrPort parses -p [IP:]HOST:GUEST[/tcp|udp] or GUEST[/proto] (random host port).
func ctrPort(s string) (engine.PortMapping, error) {
	p := engine.PortMapping{Protocol: "tcp"}
	spec := s
	if i := strings.LastIndex(spec, "/"); i >= 0 {
		p.Protocol = strings.ToLower(spec[i+1:])
		spec = spec[:i]
	}
	parts := strings.Split(spec, ":")
	var host, guest string
	switch len(parts) {
	case 1:
		guest = parts[0]
	case 2:
		host, guest = parts[0], parts[1]
	case 3:
		p.HostIP, host, guest = parts[0], parts[1], parts[2]
		if net.ParseIP(p.HostIP).To4() == nil {
			return p, fmt.Errorf("-p %s: %q is not an IPv4 address", s, p.HostIP)
		}
	default:
		return p, fmt.Errorf("-p %s: want [IP:]HOST:GUEST[/tcp|udp]", s)
	}
	var err error
	if host != "" {
		if p.HostPort, err = strconv.Atoi(host); err != nil || p.HostPort < 1 || p.HostPort > 65535 {
			return p, fmt.Errorf("-p %s: invalid host port %q", s, host)
		}
	}
	if p.GuestPort, err = strconv.Atoi(guest); err != nil || p.GuestPort < 1 || p.GuestPort > 65535 {
		return p, fmt.Errorf("-p %s: invalid container port %q", s, guest)
	}
	if p.Protocol != "tcp" && p.Protocol != "udp" {
		return p, fmt.Errorf("-p %s: protocol must be tcp or udp", s)
	}
	return p, nil
}

// ctrMemory parses --memory as MB, with an optional m or g suffix.
func ctrMemory(s string) (int, error) {
	return ctrMemoryFlag("--memory", s)
}

func ctrMemoryFlag(flag, s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	orig := s
	mult := 1
	switch strings.ToLower(s[len(s)-1:]) {
	case "g":
		mult, s = 1024, s[:len(s)-1]
	case "m":
		s = s[:len(s)-1]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > math.MaxInt/mult {
		return 0, fmt.Errorf("invalid %s %q (MB, or a number with an m or g suffix)", flag, orig)
	}
	return n * mult, nil
}

func ctrRun(ctx context.Context, args []string) int { return ctrRunOrCreate(ctx, "run", args) }

// ctrRunOrCreate is kido run, or with cmdName "create" kido create, which makes the container without
// booting it.
func ctrRunOrCreate(ctx context.Context, cmdName string, args []string) int {
	create := cmdName == "create"
	fs := ctrFlags(cmdName, "[OPTIONS] IMAGE [COMMAND] [ARG...]")
	interactive := fs.Bool("i", false, "keep stdin open")
	fs.BoolVar(interactive, "interactive", false, "keep stdin open")
	tty := fs.Bool("t", false, "allocate a pseudo-terminal")
	fs.BoolVar(tty, "tty", false, "allocate a pseudo-terminal")
	detach := fs.Bool("d", false, "run in the background and print the container ID")
	fs.BoolVar(detach, "detach", false, "run in the background and print the container ID")
	var entrypoint ctrOptString
	fs.Var(&entrypoint, "entrypoint", "overwrite the image's ENTRYPOINT (and drop its CMD); \"\" clears it")
	autoRemove := fs.Bool("rm", false, "remove the container when it exits")
	name := fs.String("name", "", "container name")
	var env, envFiles, ports ctrList
	fs.Var(&env, "e", "set an environment variable (KEY=VALUE)")
	fs.Var(&env, "env", "set an environment variable (KEY=VALUE)")
	fs.Var(&envFiles, "env-file", "read in a file of environment variables")
	fs.Var(&ports, "p", "publish a port: [IP:]HOST:GUEST[/tcp|udp] (host IP defaults to 127.0.0.1)")
	fs.Var(&ports, "publish", "publish a port: [IP:]HOST:GUEST[/tcp|udp]")
	dir := fs.String("w", "", "working directory inside the container")
	fs.StringVar(dir, "workdir", "", "working directory inside the container")
	user := fs.String("u", "", "user name or uid[:gid]")
	fs.StringVar(user, "user", "", "user name or uid[:gid]")
	cpus := fs.Int("cpus", 0, "virtual CPUs (default 2)")
	network := fs.String("network", "", "a network from 'kido network create' (vz backend), none: no outside access (published ports still work), or unix:PATH (kvm backend): TCP connections and DNS lookups go to the socket at PATH")
	memory := fs.String("memory", "", "memory in MB, or with an m/g suffix (default 1024)")
	fs.StringVar(memory, "m", "", "memory (same as --memory)")
	gpu := fs.Bool("gpu", false, "enable Metal GPU passthrough (vz backend on macOS 27+ or kvm backend on Linux)")
	gpuMemory := fs.String("gpu-memory", "", "GPU shared memory limit in MB, or with an m/g suffix (requires --gpu)")
	gpuWorker := fs.String("gpu-worker", "", "path to a Metal GPU worker binary (Linux kvm backend, requires --gpu)")
	gpuTrace := fs.String("gpu-trace", "", "write a Perfetto/Chrome Trace JSON of GPU execution to PATH (requires --gpu)")
	gpuMode := fs.String("gpu-mode", "", "GPU capability mode: auto, compute, or graphics (requires --gpu)")
	gpuMinMetal := fs.String("gpu-min-metal", "", "minimum Metal API level: 2, 3, or 4 (requires --gpu)")
	gpuMaxMetal := fs.String("gpu-max-metal", "", "maximum Metal API level cap: 2, 3, or 4 (requires --gpu)")
	gpuMinFamily := fs.String("gpu-min-family", "", "minimum GPU family: apple1..apple10, common1..common3, mac2 (requires --gpu)")
	gpuMaxFamily := fs.String("gpu-max-family", "", "maximum GPU family cap: apple1..apple10, common1..common3, mac2 (requires --gpu)")
	display := fs.Bool("display", false, "open a live native macOS Metal display window (requires --gpu)")
	displaySize := fs.String("display-size", "", "initial display window size as WxH, e.g. 1280x720 (requires --display)")
	displayTitle := fs.String("display-title", "", "display window title (requires --display)")
	displayCapture := fs.String("display-capture", "", "save a PNG screenshot of presented frame to PATH (requires --display)")
	pull := fs.String("pull", "missing", `pull the image before running ("missing" or "never")`)
	restart := fs.String("restart", "no", "restart the main process when it exits: no, on-failure[:max-retries], always or unless-stopped (needs -d)")
	diskMode := fs.String("disk-mode", runtime.DiskModeAuto, "root disk CoW mode: auto, ephemeral, or persistent")
	diskRAMBudget := fs.String("disk-ram-budget", "", "soft RAM ceiling for ephemeral disk overlay (default 128M)")
	diskQuota := fs.String("disk-quota", "", "hard write quota for ephemeral disk overlay (default 2G)")
	hugepages := fs.Bool("hugepages", false, "enable MADV_HUGEPAGE transparent hugepages for VM memory")
	isolation := fs.String("isolation", runtime.IsolationStandard, "host isolation profile: standard or strict")
	mounts := ctrMountFlags(fs)
	valued := []string{"name", "e", "env", "p", "publish", "w", "workdir", "u", "user", "cpus", "network", "memory", "m", "gpu-memory", "gpu-worker", "gpu-trace", "gpu-mode", "gpu-min-metal", "gpu-max-metal", "gpu-min-family", "gpu-max-family", "display-size", "display-title", "display-capture", "entrypoint", "v", "volume", "mount", "env-file", "pull", "restart", "disk-mode", "disk-ram-budget", "disk-quota", "isolation"}
	if err := fs.Parse(ctrExpand(args, "itd", valued...)); err != nil {
		return 125
	}
	if fs.NArg() < 1 {
		fs.Usage()
		return 125
	}
	if err := checkPullPolicy(*pull); err != nil {
		return ctrFail(err)
	}
	policy, err := ctrRestartPolicy(*restart)
	if err != nil {
		return ctrFail(err)
	}
	if policy != "" && *autoRemove {
		return ctrFail(errors.New("--restart and --rm cannot be used together"))
	}
	if policy != "" && !*detach && !create {
		return ctrFail(errors.New("--restart needs -d"))
	}
	fileEnv, err := ctrReadEnvFiles(envFiles)
	if err != nil {
		return ctrFail(err)
	}
	mem, err := ctrMemory(*memory)
	if err != nil {
		return ctrFail(err)
	}
	gpuMem, err := ctrMemoryFlag("--gpu-memory", *gpuMemory)
	if err != nil {
		return ctrFail(err)
	}
	workerPath := *gpuWorker
	if workerPath != "" {
		workerPath, err = filepath.Abs(workerPath)
		if err != nil {
			return ctrFail(err)
		}
	}
	tracePath := *gpuTrace
	if tracePath != "" {
		tracePath, err = filepath.Abs(tracePath)
		if err != nil {
			return ctrFail(err)
		}
	}
	if !*gpu {
		if *gpuMode != "" {
			return ctrFail(errors.New("--gpu-mode requires --gpu"))
		}
		if *gpuMinMetal != "" {
			return ctrFail(errors.New("--gpu-min-metal requires --gpu"))
		}
		if *gpuMaxMetal != "" {
			return ctrFail(errors.New("--gpu-max-metal requires --gpu"))
		}
		if *gpuMinFamily != "" {
			return ctrFail(errors.New("--gpu-min-family requires --gpu"))
		}
		if *gpuMaxFamily != "" {
			return ctrFail(errors.New("--gpu-max-family requires --gpu"))
		}
		if *display {
			return ctrFail(errors.New("--display requires --gpu"))
		}
	} else {
		prof, err := runtime.ParseGPUProfile(*gpuMode, *gpuMinMetal, *gpuMaxMetal, *gpuMinFamily, *gpuMaxFamily)
		if err != nil {
			return ctrFail(err)
		}
		if *display && prof.Mode == runtime.GPUModeCompute {
			return ctrFail(errors.New("--display requires graphics capability (cannot be combined with --gpu-mode compute)"))
		}
	}
	if !*display {
		if *displaySize != "" {
			return ctrFail(errors.New("--display-size requires --display"))
		}
		if *displayTitle != "" {
			return ctrFail(errors.New("--display-title requires --display"))
		}
		if *displayCapture != "" {
			return ctrFail(errors.New("--display-capture requires --display"))
		}
	}
	normDisplaySize, err := runtime.ParseDisplaySize(*displaySize)
	if err != nil {
		return ctrFail(err)
	}
	capturePath := *displayCapture
	if capturePath != "" {
		capturePath, err = filepath.Abs(capturePath)
		if err != nil {
			return ctrFail(err)
		}
	}
	opts := engine.CreateOptions{Name: *name, Image: fs.Arg(0), CPUs: *cpus, MemoryMB: mem, GPU: *gpu, GPUMemoryMB: gpuMem,
		GPUWorker: workerPath, GPUTrace: tracePath, GPUMode: *gpuMode, GPUMinMetal: *gpuMinMetal, GPUMaxMetal: *gpuMaxMetal,
		GPUMinFamily: *gpuMinFamily, GPUMaxFamily: *gpuMaxFamily, Display: *display, DisplaySize: normDisplaySize,
		DisplayTitle: *displayTitle, DisplayCapture: capturePath, Network: *network, CopyMounts: mounts.copyDirs,
		AutoRemove: *autoRemove, DiskMode: *diskMode, DiskRAMBudget: *diskRAMBudget, DiskQuota: *diskQuota,
		Hugepages: *hugepages, Isolation: *isolation}
	for _, s := range ports {
		p, err := ctrPort(s)
		if err != nil {
			return ctrFail(err)
		}
		opts.Ports = append(opts.Ports, p)
	}
	if opts.Mounts, err = mounts.parse(); err != nil {
		return ctrFail(err)
	}
	rt, err := ctrOpen()
	if err != nil {
		return ctrFail(err)
	}
	img, err := imageOrPull(ctx, rt, opts.Image, *pull, os.Stderr)
	if err != nil {
		return ctrFail(err)
	}
	mainProc := &runtime.Process{
		Args: ctrMainArgs(img.Config, &entrypoint, fs.Args()[1:]),
		Env:  slices.Concat(img.Config.Env, fileEnv, ctrEnv(env)),
		Dir:  img.Config.WorkingDir,
		User: img.Config.User,
		TTY:  *tty,
	}
	if *dir != "" {
		mainProc.Dir = *dir
	}
	if *user != "" {
		mainProc.User = *user
	}
	if len(mainProc.Args) == 0 && !*detach && !create {
		return ctrFail(errors.New("no command specified (the image has no default command)"))
	}

	defer ctrGuard()()
	bootCtx, stopBoot := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGHUP)
	var c *engine.Container
	if create {
		c, err = rt.CreateStopped(bootCtx, opts)
	} else {
		c, err = rt.Create(bootCtx, opts)
	}
	stopBoot()
	if c != nil {
		rt.Update(c.ID, func(i *runtime.Info) {
			i.Main, i.Detached, i.AutoRemove, i.Restart = mainProc, *detach, *autoRemove, policy
		})
	}
	if err != nil {
		if c != nil && *autoRemove {
			rt.Remove(context.Background(), c.ID, true)
		}
		return ctrFail(err)
	}
	if create {
		fmt.Println(c.ID)
		return 0
	}

	if *detach {
		if len(mainProc.Args) > 0 {
			if status, err := ctrSpawnMain(rt, c.ID); err != nil {
				fmt.Fprintln(os.Stderr, "kido:", err)
				return status
			}
		}
		fmt.Println(c.ID)
		return 0
	}

	// --rm discards the disk, so the VM is killed instead of shut down cleanly.
	return ctrForeground(ctx, rt, c.ID, mainProc, *interactive, *autoRemove)
}

// ctrSpawnMain starts `kido __attach ID` in its own session: it runs the container's main process,
// writes its output to main.log, and stops the VM when the process exits. It reports on fd 3 once the
// process has started, so a missing executable fails here, even with -d.
func ctrSpawnMain(rt *runtime.Runtime, id string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 125, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return 125, err
	}
	defer pr.Close()
	cmd := exec.Command(self, ctrAttachCmd, id)
	cmd.Env = append(os.Environ(), "KIDO_HOME="+rt.Home)
	cmd.ExtraFiles = []*os.File{pw}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	pw.Close()
	if err != nil {
		return 125, err
	}
	cmd.Process.Release()
	pr.SetReadDeadline(time.Now().Add(60 * time.Second))
	line, _ := bufio.NewReader(pr).ReadString('\n')
	line = strings.TrimSpace(line)
	switch {
	case line == "ok":
		return 0, nil
	case strings.HasPrefix(line, "err "):
		f := strings.SplitN(line, " ", 3)
		status, _ := strconv.Atoi(f[1])
		if status == 0 {
			status = 125
		}
		msg := "main process failed to start"
		if len(f) == 3 {
			msg = f[2]
		}
		return status, errors.New(msg)
	}
	return 125, fmt.Errorf("main process did not report back; see kido logs %s", id)
}

func ctrAttachMain(ctx context.Context, args []string) int {
	if len(args) != 1 {
		return 2
	}
	report := os.NewFile(3, "report")
	reported := false
	say := func(format string, a ...any) {
		if report != nil && !reported {
			fmt.Fprintf(report, format+"\n", a...)
			report.Close()
			reported = true
		}
	}
	rt, err := ctrOpen()
	if err != nil {
		say("err 125 %s", err)
		return 125
	}
	info, err := rt.Get(args[0])
	if err != nil || info.Main == nil || len(info.Main.Args) == 0 {
		say("err 125 container %s has no main process", args[0])
		return 125
	}
	logw, err := runtime.OpenCappedLog(filepath.Join(rt.ContainerDir(info.ID), "main.log"))
	if err != nil {
		say("err 125 %s", err)
		return 125
	}
	defer logw.Close()
	var delay time.Duration
	for {
		m := info.Main
		p := engine.ProcessSpec{Args: m.Args, Env: m.Env, Dir: m.Dir, User: m.User, TTY: m.TTY}
		stdio := engine.Stdio{Stdout: logw, Stderr: logw}
		vmPID := rt.VMPID(info.ID)
		started := time.Now()
		status, execErr := rt.ExecNotify(context.Background(), info.ID, p, stdio, func(pid int) {
			rt.SetOwner(info.ID, pid)
			say("ok")
		})
		if execErr != nil && !(reported && rt.StoppedByOthers(info.ID, vmPID, 2*time.Second)) {
			fmt.Fprintln(logw, "kido:", execErr)
			say("err %d %s", status, strings.ReplaceAll(execErr.Error(), "\n", " "))
		}
		status = ctrFinish(rt, info.ID, vmPID, status, execErr, info.AutoRemove)
		if !reported || info.AutoRemove {
			return 0
		}
		delay = ctrRestartDelay(delay, time.Since(started))
		if !ctrAwaitRestart(rt, info.ID, status, delay, logw) {
			return 0
		}
		if err := rt.Start(context.Background(), info.ID); err != nil {
			fmt.Fprintln(logw, "kido: restart:", err)
			return 0
		}
		rt.Update(info.ID, func(i *runtime.Info) { i.Restarts++ })
		if info, err = rt.Get(info.ID); err != nil {
			return 0
		}
	}
}
