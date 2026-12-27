//! Multi-node test harness: real binaries in network namespaces on one
//! machine.
//!
//! Each node is a network namespace with one veth link (`eth0`) to a
//! bridge in a separate "switch" namespace, and one address in
//! `10.77.0.0/24`. A node runs one daemon; its socket directory is in a
//! temporary directory of the run. Faults: `tc netem` on the node's
//! `eth0` (drop, delay, reorder), kill and restart of the daemon, and a
//! cut link (the switch side of the veth goes down).
//!
//! Needs root (`ip netns`). The tests that use it are `#[ignore]`; run
//! them with `sockowl-harness/run.sh`. [`Harness`] cleans up in `Drop`,
//! also on panic.

use std::{
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, bail};

/// The environment variable with the directory of the daemon binaries.
pub const BIN_DIR_ENV: &str = "SOCKOWL_HARNESS_BIN_DIR";
/// The clock offset of a node in milliseconds (`sockowl-fleet` feature
/// `test-clock`).
pub const CLOCK_ENV: &str = "SOCKOWL_TEST_CLOCK_OFFSET_MS";
/// The prefix length of the node network.
pub const PREFIX_LEN: u8 = 24;
/// The interface of a node.
pub const DEV: &str = "eth0";
const BRIDGE: &str = "br0";
/// How long [`Harness::start`] waits for the socket of a daemon.
const START_TIMEOUT: Duration = Duration::from_secs(10);

static RUNS: AtomicU32 = AtomicU32::new(0);

/// The role of a node. Hosts and controllers are numbered from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Hub,
    Host(u8),
    Aggregator,
    Controller(u8),
}

impl Role {
    /// The short name, in namespace names and directories.
    pub fn name(self) -> String {
        match self {
            Role::Hub => "hub".into(),
            Role::Host(n) => format!("h{n}"),
            Role::Aggregator => "agg".into(),
            Role::Controller(n) => format!("c{n}"),
        }
    }
}

/// The standard topology: hub, 3 hosts, an aggregator and `controllers`
/// controllers, in this order.
pub fn topology(controllers: u8) -> Vec<Role> {
    let mut v = vec![Role::Hub];
    v.extend((1..=3).map(Role::Host));
    v.push(Role::Aggregator);
    v.extend((1..=controllers).map(Role::Controller));
    v
}

/// The address of the node at `index` in the topology: `10.77.0.(index + 1)`.
pub fn addr(index: usize) -> Ipv4Addr {
    assert!(index < 254, "at most 254 nodes");
    Ipv4Addr::new(10, 77, 0, index as u8 + 1)
}

/// What a node runs. In `args`, `{dir}` is the node directory and
/// `{addr}` the node address. Later steps set other binaries per role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSpec {
    pub role: Role,
    /// A file name in the binary directory, or a path with a `/`.
    pub bin: String,
    pub args: Vec<String>,
    /// The socket file in the node directory; the node is up when it
    /// exists.
    pub socket: String,
    /// The line [`Harness::reach`] sends first; the daemon answers it.
    pub hello: String,
    pub env: Vec<(String, String)>,
}

impl NodeSpec {
    /// `sockowl-demo {dir}`, the daemon that needs no kernel.
    pub fn demo(role: Role) -> Self {
        NodeSpec {
            role,
            bin: "sockowl-demo".into(),
            args: vec!["{dir}".into()],
            socket: "demo.sock".into(),
            // sockowl-demo reads the hello of a UI and does not check it.
            hello: r#"{"Hello":{"version":0,"light":true}}"#.into(),
            env: Vec::new(),
        }
    }

    /// Moves the wall clock of the node by `ms` milliseconds.
    pub fn clock_offset_ms(mut self, ms: i64) -> Self {
        self.env.retain(|(k, _)| k != CLOCK_ENV);
        self.env.push((CLOCK_ENV.into(), ms.to_string()));
        self
    }

    /// The arguments with `{dir}` and `{addr}` filled in.
    pub fn args_for(&self, dir: &Path, addr: Ipv4Addr) -> Vec<String> {
        let d = dir.to_string_lossy();
        self.args
            .iter()
            .map(|a| a.replace("{dir}", &d).replace("{addr}", &addr.to_string()))
            .collect()
    }
}

/// A `tc netem` fault on the `eth0` of a node (outgoing packets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Drops this percent of the packets.
    Drop(u8),
    /// Delays each packet.
    Delay { ms: u32 },
    /// Sends this percent of the packets at once, the rest after `delay_ms`.
    Reorder { percent: u8, delay_ms: u32 },
}

/// The directory of the daemon binaries: [`BIN_DIR_ENV`], else
/// `target/debug` of the workspace.
pub fn bin_dir() -> PathBuf {
    match std::env::var_os(BIN_DIR_ENV) {
        Some(d) => PathBuf::from(d),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/debug"),
    }
}

/// The path of `bin`: as it is with a `/`, else in `dir`.
pub fn bin_path(dir: &Path, bin: &str) -> PathBuf {
    if bin.contains('/') {
        PathBuf::from(bin)
    } else {
        dir.join(bin)
    }
}

/// The namespace name of a node: `<run>-<role>`.
pub fn ns_name(run: &str, role: Role) -> String {
    format!("{run}-{}", role.name())
}

/// The namespace name of the switch.
pub fn switch_name(run: &str) -> String {
    format!("{run}-sw")
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// The commands that create the switch, the nodes and their links.
pub fn setup_commands(run: &str, roles: &[Role]) -> Vec<Vec<String>> {
    let sw = switch_name(run);
    let mut c = vec![
        argv(&["ip", "netns", "add", &sw]),
        argv(&["ip", "-n", &sw, "link", "add", BRIDGE, "type", "bridge"]),
        argv(&["ip", "-n", &sw, "link", "set", BRIDGE, "up"]),
    ];
    for (i, &role) in roles.iter().enumerate() {
        let ns = ns_name(run, role);
        let port = format!("v{i}");
        let cidr = format!("{}/{PREFIX_LEN}", addr(i));
        c.push(argv(&["ip", "netns", "add", &ns]));
        c.push(argv(&["ip", "-n", &ns, "link", "set", "lo", "up"]));
        c.push(argv(&[
            "ip", "-n", &sw, "link", "add", &port, "type", "veth", "peer", "name", DEV, "netns",
            &ns,
        ]));
        c.push(argv(&[
            "ip", "-n", &sw, "link", "set", &port, "master", BRIDGE,
        ]));
        c.push(argv(&["ip", "-n", &sw, "link", "set", &port, "up"]));
        c.push(argv(&["ip", "-n", &ns, "addr", "add", &cidr, "dev", DEV]));
        c.push(argv(&["ip", "-n", &ns, "link", "set", DEV, "up"]));
    }
    c
}

/// The `tc` command that sets `fault` on a node, or clears it (`None`).
pub fn netem_command(ns: &str, fault: Option<Fault>) -> Vec<String> {
    let mut c = argv(&["tc", "-n", ns, "qdisc"]);
    match fault {
        None => c.extend(argv(&["del", "dev", DEV, "root"])),
        Some(f) => {
            c.extend(argv(&["replace", "dev", DEV, "root", "netem"]));
            match f {
                Fault::Drop(p) => c.extend(["loss".into(), format!("{p}%")]),
                Fault::Delay { ms } => c.extend(["delay".into(), format!("{ms}ms")]),
                Fault::Reorder { percent, delay_ms } => c.extend([
                    "delay".into(),
                    format!("{delay_ms}ms"),
                    "reorder".into(),
                    format!("{percent}%"),
                ]),
            }
        }
    }
    c
}

/// The command that takes the switch port of node `index` down or up.
pub fn link_command(run: &str, index: usize, up: bool) -> Vec<String> {
    let sw = switch_name(run);
    argv(&[
        "ip",
        "-n",
        &sw,
        "link",
        "set",
        &format!("v{index}"),
        if up { "up" } else { "down" },
    ])
}

fn sh(c: &[String]) -> anyhow::Result<()> {
    let out = Command::new(&c[0])
        .args(&c[1..])
        .output()
        .with_context(|| format!("run {}", c.join(" ")))?;
    if !out.status.success() {
        bail!(
            "{}: {}",
            c.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// A temporary directory, removed in `Drop` unless the thread panics (the
/// logs help then).
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("harness: logs kept in {}", self.0.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

struct Node {
    spec: NodeSpec,
    ns: String,
    dir: PathBuf,
    child: Option<Child>,
}

/// One run: the namespaces, links and processes. `Drop` kills the
/// processes and deletes the namespaces.
pub struct Harness {
    run: String,
    bin_dir: PathBuf,
    nodes: Vec<Node>,
    extra: Vec<Child>,
    namespaces: Vec<String>,
    // Removed after Harness::drop, when the processes are gone.
    dir: TempDir,
}

impl Harness {
    /// Creates the namespaces and links of `specs`. Starts no process.
    pub fn new(specs: Vec<NodeSpec>) -> anyhow::Result<Self> {
        let pid = std::process::id();
        let run = format!("so{pid}-{}", RUNS.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().join(format!("sockowl-harness-{run}"));
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        let roles: Vec<Role> = specs.iter().map(|s| s.role).collect();
        for (i, r) in roles.iter().enumerate() {
            if roles[..i].contains(r) {
                bail!("role {r:?} twice");
            }
        }
        let mut namespaces = vec![switch_name(&run)];
        namespaces.extend(roles.iter().map(|&r| ns_name(&run, r)));
        let nodes = specs
            .into_iter()
            .map(|spec| Node {
                ns: ns_name(&run, spec.role),
                dir: dir.join(spec.role.name()),
                spec,
                child: None,
            })
            .collect();
        // Built before the first command, so that Drop cleans up a half setup.
        let h = Harness {
            bin_dir: bin_dir(),
            nodes,
            extra: Vec::new(),
            namespaces,
            dir: TempDir(dir),
            run,
        };
        for c in setup_commands(&h.run, &roles) {
            sh(&c)?;
        }
        Ok(h)
    }

    /// [`Harness::new`] with `sockowl-demo` on every node of [`topology`].
    pub fn demo(controllers: u8) -> anyhow::Result<Self> {
        Harness::new(
            topology(controllers)
                .into_iter()
                .map(NodeSpec::demo)
                .collect(),
        )
    }

    fn index(&self, role: Role) -> usize {
        self.nodes
            .iter()
            .position(|n| n.spec.role == role)
            .unwrap_or_else(|| panic!("no node {role:?}"))
    }

    /// The temporary directory of the run, with one directory per node.
    pub fn dir(&self) -> &Path {
        &self.dir.0
    }

    /// The roles of the nodes, in order.
    pub fn roles(&self) -> Vec<Role> {
        self.nodes.iter().map(|n| n.spec.role).collect()
    }

    /// The address of a node.
    pub fn addr(&self, role: Role) -> Ipv4Addr {
        addr(self.index(role))
    }

    /// The namespace of a node.
    pub fn ns(&self, role: Role) -> &str {
        &self.nodes[self.index(role)].ns
    }

    /// The daemon socket of a node.
    pub fn socket(&self, role: Role) -> PathBuf {
        let n = &self.nodes[self.index(role)];
        n.dir.join(&n.spec.socket)
    }

    /// Starts the daemon of every node.
    pub fn start_all(&mut self) -> anyhow::Result<()> {
        for r in self.roles() {
            self.start(r)?;
        }
        Ok(())
    }

    /// Starts the daemon of a node and waits until its socket exists.
    pub fn start(&mut self, role: Role) -> anyhow::Result<()> {
        let i = self.index(role);
        let node = &self.nodes[i];
        if node.child.is_some() {
            bail!("{} runs already", role.name());
        }
        std::fs::create_dir_all(&node.dir)?;
        let sock = node.dir.join(&node.spec.socket);
        // A socket file of an earlier process must not count as up.
        let _ = std::fs::remove_file(&sock);
        let log = std::fs::File::create(node.dir.join("out.log"))?;
        let bin = bin_path(&self.bin_dir, &node.spec.bin);
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", &node.ns])
            .arg(&bin)
            .args(node.spec.args_for(&node.dir, addr(i)))
            .envs(node.spec.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        let child = cmd
            .spawn()
            .with_context(|| format!("start {} in {}", bin.display(), node.ns))?;
        let node = &mut self.nodes[i];
        let child = node.child.insert(child);
        let t0 = Instant::now();
        // The socket file exists after bind() but before listen(): wait
        // until a connect works, not until the file is there.
        while UnixStream::connect(&sock).is_err() {
            if let Some(st) = child.try_wait()? {
                node.child = None;
                bail!(
                    "{} exited with {st}, log in {}",
                    role.name(),
                    node.dir.join("out.log").display()
                );
            }
            if t0.elapsed() > START_TIMEOUT {
                bail!(
                    "{}: no socket {} after {START_TIMEOUT:?}",
                    role.name(),
                    sock.display()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// Kills the daemon of a node.
    pub fn kill(&mut self, role: Role) -> anyhow::Result<()> {
        let i = self.index(role);
        let mut c = self.nodes[i]
            .child
            .take()
            .with_context(|| format!("{} does not run", role.name()))?;
        c.kill()?;
        c.wait()?;
        Ok(())
    }

    /// Kills and starts the daemon of a node.
    pub fn restart(&mut self, role: Role) -> anyhow::Result<()> {
        self.kill(role)?;
        self.start(role)
    }

    /// Connects to the daemon socket of a node, sends the hello of its
    /// spec and returns the first line of the answer, which must be JSON.
    pub fn reach(&self, role: Role) -> anyhow::Result<serde_json::Value> {
        let sock = self.socket(role);
        let mut s =
            UnixStream::connect(&sock).with_context(|| format!("connect {}", sock.display()))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        writeln!(s, "{}", self.nodes[self.index(role)].spec.hello)?;
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line)?;
        serde_json::from_str(&line)
            .with_context(|| format!("{}: first line is not JSON: {line:?}", role.name()))
    }

    /// Sets a netem fault on the `eth0` of a node.
    pub fn fault(&self, role: Role, fault: Fault) -> anyhow::Result<()> {
        sh(&netem_command(self.ns(role), Some(fault)))
    }

    /// Removes the netem fault of a node.
    pub fn clear(&self, role: Role) -> anyhow::Result<()> {
        sh(&netem_command(self.ns(role), None))
    }

    /// Cuts the link of a node: its switch port goes down.
    pub fn cut(&self, role: Role) -> anyhow::Result<()> {
        sh(&link_command(&self.run, self.index(role), false))
    }

    /// Restores the link of a node.
    pub fn restore(&self, role: Role) -> anyhow::Result<()> {
        sh(&link_command(&self.run, self.index(role), true))
    }

    /// Starts a helper process in a node, killed in `Drop`.
    pub fn spawn_in(&mut self, role: Role, program: &Path, args: &[&str]) -> anyhow::Result<()> {
        let c = Command::new("ip")
            .args(["netns", "exec", self.ns(role)])
            .arg(program)
            .args(args)
            .stdin(Stdio::null())
            .spawn()
            .with_context(|| format!("start {} in {}", program.display(), role.name()))?;
        self.extra.push(c);
        Ok(())
    }

    /// Runs a command in a node until it ends; true if it succeeded.
    pub fn run_in(&self, role: Role, program: &Path, args: &[&str]) -> anyhow::Result<bool> {
        let st = Command::new("ip")
            .args(["netns", "exec", self.ns(role)])
            .arg(program)
            .args(args)
            .stdin(Stdio::null())
            .status()
            .with_context(|| format!("run {} in {}", program.display(), role.name()))?;
        Ok(st.success())
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        for c in self
            .nodes
            .iter_mut()
            .filter_map(|n| n.child.as_mut())
            .chain(self.extra.iter_mut())
        {
            let _ = c.kill();
            let _ = c.wait();
        }
        // Deleting a node namespace deletes its veth pair too.
        for ns in self.namespaces.iter().rev() {
            let _ = Command::new("ip")
                .args(["netns", "del", ns])
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topology_and_names() {
        let t = topology(2);
        assert_eq!(t.len(), 7);
        let names: Vec<String> = t.iter().map(|r| r.name()).collect();
        assert_eq!(names, ["hub", "h1", "h2", "h3", "agg", "c1", "c2"]);
        assert_eq!(topology(3).len(), 8);
        assert_eq!(topology(3)[7], Role::Controller(3));
    }

    #[test]
    fn address_plan() {
        assert_eq!(addr(0), Ipv4Addr::new(10, 77, 0, 1));
        assert_eq!(addr(6), Ipv4Addr::new(10, 77, 0, 7));
        assert_eq!(addr(253), Ipv4Addr::new(10, 77, 0, 254));
        let all: std::collections::HashSet<_> = (0..8).map(addr).collect();
        assert_eq!(all.len(), 8);
    }

    #[test]
    #[should_panic(expected = "at most 254 nodes")]
    fn address_plan_is_bounded() {
        addr(254);
    }

    #[test]
    fn namespace_names() {
        assert_eq!(
            ns_name("so4194304-12", Role::Controller(3)),
            "so4194304-12-c3"
        );
        assert_eq!(switch_name("so1-0"), "so1-0-sw");
        let names: std::collections::HashSet<_> = topology(3)
            .into_iter()
            .map(|r| ns_name("so1-0", r))
            .collect();
        assert_eq!(names.len(), 8);
        assert!(!names.contains(&switch_name("so1-0")));
    }

    #[test]
    fn setup() {
        let c = setup_commands("so1-0", &[Role::Hub, Role::Host(1)]);
        let s: Vec<String> = c.iter().map(|a| a.join(" ")).collect();
        assert_eq!(s.len(), 3 + 2 * 7);
        assert_eq!(s[0], "ip netns add so1-0-sw");
        assert_eq!(s[1], "ip -n so1-0-sw link add br0 type bridge");
        assert!(s.contains(&"ip netns add so1-0-hub".into()));
        assert!(s.contains(
            &"ip -n so1-0-sw link add v1 type veth peer name eth0 netns so1-0-h1".into()
        ));
        assert!(s.contains(&"ip -n so1-0-sw link set v1 master br0".into()));
        assert!(s.contains(&"ip -n so1-0-h1 addr add 10.77.0.2/24 dev eth0".into()));
        assert!(s.contains(&"ip -n so1-0-hub addr add 10.77.0.1/24 dev eth0".into()));
        // Each namespace exists before a command uses it.
        let add = |ns: &str| {
            s.iter()
                .position(|l| *l == format!("ip netns add {ns}"))
                .unwrap()
        };
        let first = |ns: &str| s.iter().position(|l| l.contains(ns)).unwrap();
        for ns in ["so1-0-sw", "so1-0-hub", "so1-0-h1"] {
            assert_eq!(add(ns), first(ns));
        }
    }

    #[test]
    fn netem() {
        let j = |f| netem_command("n", f).join(" ");
        assert_eq!(
            j(Some(Fault::Drop(100))),
            "tc -n n qdisc replace dev eth0 root netem loss 100%"
        );
        assert_eq!(
            j(Some(Fault::Delay { ms: 200 })),
            "tc -n n qdisc replace dev eth0 root netem delay 200ms"
        );
        assert_eq!(
            j(Some(Fault::Reorder {
                percent: 25,
                delay_ms: 10
            })),
            "tc -n n qdisc replace dev eth0 root netem delay 10ms reorder 25%"
        );
        assert_eq!(j(None), "tc -n n qdisc del dev eth0 root");
    }

    #[test]
    fn links() {
        assert_eq!(
            link_command("so1-0", 3, false).join(" "),
            "ip -n so1-0-sw link set v3 down"
        );
        assert_eq!(
            link_command("so1-0", 3, true).join(" "),
            "ip -n so1-0-sw link set v3 up"
        );
    }

    #[test]
    fn node_spec() {
        let s = NodeSpec::demo(Role::Hub)
            .clock_offset_ms(-1500)
            .clock_offset_ms(250);
        assert_eq!(s.env, [(CLOCK_ENV.to_string(), "250".to_string())]);
        assert_eq!(s.args_for(Path::new("/t/hub"), addr(0)), ["/t/hub"]);
        let s = NodeSpec {
            args: vec!["--listen".into(), "{addr}:7466".into()],
            ..s
        };
        assert_eq!(
            s.args_for(Path::new("/t"), addr(2)),
            ["--listen", "10.77.0.3:7466"]
        );
    }

    #[test]
    fn binaries() {
        assert_eq!(
            bin_path(Path::new("/b"), "sockowl-demo"),
            Path::new("/b/sockowl-demo")
        );
        assert_eq!(
            bin_path(Path::new("/b"), "/usr/bin/x"),
            Path::new("/usr/bin/x")
        );
        assert_eq!(bin_path(Path::new("/b"), "./x"), Path::new("./x"));
    }
}
