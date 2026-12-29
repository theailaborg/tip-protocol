"""Three real nodes. Node 3 loses its data and joins again over a slow link while nodes 1 and 2 go on.
The link recovers when node 3 is more than one window behind. It must then catch up, and all three nodes must hold the same history.
usage (as root, Linux): slow_joiner.py <folder made by prepare.sh> <before|after> [link in kbit/s]
Nodes 1 and 2 use Postgres (PGHOST, PGPORT, PGUSER, PGPASSWORD; it makes tip_slow1 and tip_slow2 anew), node 3 uses SQLite.
Node 3 runs in a network namespace of its own; only what is sent to it is slowed down."""
import json, os, re, shutil, signal, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request
W, WHICH = os.path.abspath(sys.argv[1]), sys.argv[2]; KBIT = int(sys.argv[3]) if len(sys.argv) > 3 else 2200
TREE = f"{W}/{WHICH}"; RUN = f"{W}/run-{WHICH}-{int(time.time())}"; HERE = os.path.dirname(os.path.abspath(__file__)); T0 = time.time()
WINDOW = 300; HOST_IP, JOIN_IP, NS = "10.92.0.1", "10.92.0.2", "tipslow"
API = {1: "http://127.0.0.1:4000", 2: "http://127.0.0.1:4100", 3: f"http://{JOIN_IP}:4200"}
ENV_FILE = {1: ".env", 2: "node2-env/node-2.env", 3: "node3-env/node-3.env"}
PGE = {k: os.environ.get(k, v) for k, v in {"PGHOST": "127.0.0.1", "PGPORT": "5432", "PGUSER": "tip", "PGPASSWORD": "local-test-only"}.items()}
checks, sent, procs = [], [], {}; up = {1, 2, 3}; stop = threading.Event()

def say(*a): print(f"[{time.time()-T0:6.1f}s]", *a, flush=True)
def check(name, ok, detail=""): checks.append((name, bool(ok))); say("PASS" if ok else "FAIL", name, "" if ok else str(detail)[:400])
def sh(*a, ok=True): return subprocess.run(a, check=ok, capture_output=True, text=True)
def sql(q, db="postgres"): return subprocess.run(["psql", "-d", db, "-tAc", q], capture_output=True, text=True, env={**os.environ, **PGE})

# Link to node 3
def net_up():
    net_down(); sh("ip", "netns", "add", NS); sh("ip", "link", "add", "tipslow0", "type", "veth", "peer", "name", "tipslow1"); sh("ip", "link", "set", "tipslow1", "netns", NS)
    sh("ip", "addr", "add", f"{HOST_IP}/24", "dev", "tipslow0"); sh("ip", "link", "set", "tipslow0", "up")
    for a in (("addr", "add", f"{JOIN_IP}/24", "dev", "tipslow1"), ("link", "set", "tipslow1", "up"), ("link", "set", "lo", "up")): sh("ip", "netns", "exec", NS, "ip", *a)
def net_down(): sh("ip", "netns", "del", NS, ok=False); sh("ip", "link", "del", "tipslow0", ok=False)
def slow(kbit):
    sh("tc", "qdisc", "del", "dev", "tipslow0", "root", ok=False)
    if kbit: sh("tc", "qdisc", "add", "dev", "tipslow0", "root", "tbf", "rate", f"{kbit}kbit", "burst", "32kb", "latency", "800ms")

# Nodes
def start(n):
    d = f"{RUN}/n{n}"; os.makedirs(d, exist_ok=True); t = open(f"{TREE}/{ENV_FILE[n]}").read().replace("/ip4/172.30.0.10/", f"/ip4/{HOST_IP}/")
    v = {"TIP_PUBLIC_IP": JOIN_IP if n == 3 else HOST_IP, "HOST": "0.0.0.0", "TIP_ENABLE_MDNS": "false", "TIP_DATA_DIR": d, "TIP_DB_PATH": f"{d}/tip.db", "TIP_MEDIA_FS_PATH": f"{d}/media", "TIP_LOG_DIR": f"{d}/logs",
         "TIP_LOG_LEVEL": "info", "TIP_CONSOLE_LEVEL": "info", "TIP_RATE_LIMIT_MAX": "1000000", "TIP_CRYPTO_POOL_SIZE": "1", "DB_DRIVER": "sqlite", "TIP_CERT_RETENTION_MIN_ROUNDS": WINDOW, "TIP_BATCH_WAIT_MS": 300}
    if n != 3: v.update(DB_DRIVER="postgres", DB_HOST=PGE["PGHOST"], DB_PORT=PGE["PGPORT"], DB_NAME=f"tip_slow{n}", DB_USER=PGE["PGUSER"], DB_PASSWORD=PGE["PGPASSWORD"])
    for k, x in v.items(): t = re.sub(rf"^{k}=.*$", lambda _: f"{k}={x}", t, flags=re.M) if re.search(rf"^{k}=", t, flags=re.M) else f"{t}\n{k}={x}\n"
    f = f"{RUN}/node{n}.env"; open(f, "w").write(t); log = open(f"{RUN}/node{n}.log", "ab")
    env = {k: x for k, x in os.environ.items() if not k.startswith(("TIP_", "DB_", "PG")) and "proxy" not in k.lower()}
    cmd = ["node", "--max-old-space-size=1200", "node/src/index.js"]
    procs[n] = subprocess.Popen((["ip", "netns", "exec", NS] if n == 3 else []) + cmd, cwd=TREE, env={**env, "DOTENV_PATH": f}, stdout=log, stderr=log, start_new_session=True)
def halt(n, sig=signal.SIGTERM):
    procs[n].send_signal(sig)
    try: procs[n].wait(90)
    except subprocess.TimeoutExpired: procs[n].kill(); procs[n].wait()
def get(url, body=None, timeout=15):
    b = None if body is None else json.dumps(body).encode()
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(urllib.request.Request(url, b, {"content-type": "application/json"}), timeout=timeout) as r: return r.read().decode()
def ask(n, path, body=None):
    try: return json.loads(get(API[n] + path, body)).get("data") or {}
    except Exception: return {}
def narwhal(n): return (ask(n, "/v1/health").get("consensus") or {}).get("narwhal") or {}
def rnd(n): return narwhal(n).get("round", -1)
def in_memory(n):
    try: return int(float(re.search(r"^tip_dag_cert_count(?:\{[^}]*\})? (\S+)", get(API[n] + "/metrics"), re.M)[1]))
    except Exception: return -1
def in_database(n): return int(sql("select count(*) from certificates", f"tip_slow{n}").stdout or -1)
def log_of(n): return re.sub(r"\x1b\[[0-9;]*m", "", open(f"{RUN}/node{n}.log", errors="replace").read())
def until(test, seconds):
    t = time.time()
    while time.time() - t < seconds:
        if test(): return True
        time.sleep(.5)
    return False
def moving(nodes, seconds=150):
    if not until(lambda: all(narwhal(n).get("joinState") == "ready" for n in nodes), seconds): return False
    a = {n: rnd(n) for n in nodes}; return until(lambda: all(rnd(n) >= a[n] + 4 for n in nodes), seconds)

# Records
class Signer:
    def __init__(s): s.p = subprocess.Popen(["node", f"{HERE}/signer.cjs", TREE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); s.p.stdout.readline()
    def __call__(s, op, **k):
        s.p.stdin.write(json.dumps({"op": op, **k}) + "\n"); s.p.stdin.flush(); r = json.loads(s.p.stdout.readline()); assert "ok" in r, r; return r["ok"]
def traffic():
    i = 0
    while not stop.is_set():
        i += 1; n = i % 2 + 1
        if n in up:
            x = ask(n, "/v1/identity/register", sign("identity", seed=os.urandom(32).hex()))
            if x.get("tx_id"): sent.append(x["tx_id"])
        time.sleep(.2)

signal.signal(signal.SIGTERM, lambda *_: sys.exit(143)); os.makedirs(RUN); net_up()
for n in (1, 2): sql(f"drop database if exists tip_slow{n} with (force)"); r = sql(f"create database tip_slow{n}"); assert r.returncode == 0, r.stderr
sign = Signer()
try:
    for n in (1, 2, 3): start(n); time.sleep(2)
    assert moving((1, 2, 3)), "the network did not start"; say("three nodes run;", WHICH, "window", WINDOW, "rounds")
    writer = threading.Thread(target=traffic, daemon=True); writer.start()
    r0, t = rnd(1), time.time(); time.sleep(20); say(f"{(rnd(1)-r0)/(time.time()-t):.1f} rounds a second")
    up.discard(3); halt(3, signal.SIGKILL); shutil.rmtree(f"{RUN}/n3"); say("node 3 stopped, its data removed"); assert until(lambda: rnd(1) > r0 + 1.5 * WINDOW, 900), "nodes 1 and 2 do not go on"
    say("round", rnd(1), "in memory", [in_memory(n) for n in (1, 2)]); slow(KBIT); start(3); say(f"node 3 joins again at {KBIT} kbit/s")
    joined, most, held, last = rnd(1), {1: 0, 2: 0}, {1: 0, 2: 0}, 0
    while rnd(1) < joined + WINDOW + 130:
        for n in (1, 2): most[n] = max(most[n], in_memory(n)); held[n] = max(held[n], in_database(n))
        if time.time() - last > 20: last = time.time(); say("round", rnd(1), "| most certificates in memory", most, "in the database", held)
        time.sleep(1); assert time.time() - T0 < 1200, "the network stands still"
    bound = 2 * (WINDOW + 2 * 10 + 20)   # two nodes seal: the window, what comes between two clean-ups, and the rounds not committed yet
    say("round", rnd(1), "| most certificates in memory", most, "in the database", held, "| limit for memory", bound)
    check("a node kept more than the window for the slow joiner", re.search("retention held at round", log_of(1) + log_of(2)) and max(held.values()) > bound, held)
    check("memory stayed at the window on both nodes", max(most.values()) <= bound, most)
    slow(0); say("link at full speed"); check("node 3 catches up and all three nodes go on", moving((1, 2, 3), 400)); up.add(3)
    stop.set(); writer.join(30); left = list(sent); total = len(left)
    def done(): left[:] = [x for x in left if not all(ask(n, f"/v1/dag/tx/{x}/outcome").get("status") == "committed" for n in API)]; return not left
    until(done, 120); check(f"all {total} accepted records are committed on all three nodes", total and not left, left[:4])
    r = subprocess.run(["node", f"{TREE}/node/scripts/compare-history.js", *API.values()], capture_output=True, text=True, timeout=120); out = ((r.stdout + r.stderr).strip().splitlines() or [""])[-1]
    check("the history is the same on all three nodes", r.returncode == 0 and "SAME" in out, out); say(" ", out[:180])
    for n in (1, 2, 3): say(f"node {n}:", {k: len(re.findall(k, log_of(n))) for k in ("retention held", "no longer kept", "Snapshot: installed")})
finally:
    stop.set(); sign.p.kill()
    for p in procs.values():
        if p.poll() is None: p.kill()
    net_down()
good = sum(ok for _, ok in checks); say(f"RESULT ({WHICH}): {good} of {len(checks)} checks passed")
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f: f.write(f"### {WHICH}: {good} of {len(checks)} checks passed\n\n" + "\n".join(f"- {'pass' if ok else '**FAIL**'}: {n}" for n, ok in checks) + "\n")
failed = [n for n, ok in checks if not ok]
sys.exit(failed != (["memory stayed at the window on both nodes"] if WHICH == "before" else []))   # 2.10.1 is run to show the problem
