"""Mirgate: first prototype of the four core parts, using made-up data only.
Run:  python mirgate_core.py     (needs: pip install mindspore "numpy<2")
"""
import re
import zlib
import numpy as np
import mindspore as ms
from mindspore import nn, ops, Tensor

# ---------- 1. Design validator ----------
REQUIRED = {"host", "users", "shares", "service_account"}
ATTACK_STEPS = {"port scan", "user list", "shared folders", "service accounts"}
WINDOWS_NAME = re.compile(r"(?!\d+$)[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?", re.I)

def validate(design, real_hosts, real_names):
    """Return a list of problems. An empty list means it can be built."""
    problems = [f"missing: {k}" for k in sorted(REQUIRED - design.keys())]
    host, shares = design.get("host", ""), design.get("shares", [])
    if not WINDOWS_NAME.fullmatch(host):
        problems.append("not a legal Windows computer name")
    if host.lower() in {h.lower() for h in real_hosts}:
        problems.append("computer name already in use")
    accounts = [u["name"].lower() for u in design.get("users", [])]
    accounts.append(design.get("service_account", "").lower())
    problems += [f"real account name: {n}" for n in accounts
                 if n in {r.lower() for r in real_names}]
    folders = [s["name"].lower() for s in shares]
    if len(set(accounts)) < len(accounts) or len(set(folders)) < len(folders):
        problems.append("duplicate names")
    files, bait = [f for s in shares for f in s["files"]], design.get("bait", {})
    if not files:
        problems.append("no files to open")
    if not bait.get("gain"):
        problems.append("nothing for the attacker to gain")
    if bait.get("found_by") not in ATTACK_STEPS:
        problems.append("not on the attacker's path")
    if bait.get("file") and bait["file"] not in files:
        problems.append("bait file is not in any share")
    return problems

# ---------- 2. What the attacker's tools would return for one computer ----------
def attacker_view(d):
    users = " ".join(f"user {u['name']} {u['about']}" for u in d["users"])
    shares = " ".join(f"share {s['name']} {s['comment']} {' '.join(s['files'])}" for s in d["shares"])
    return f"host {d['host']} {users} {shares} service {d['service_account']}"

def tokens(text, size=48, vocab=4096):
    words = re.findall(r"[a-z]+|\d+", text.lower())[:size]
    ids = [zlib.crc32(w.encode()) % (vocab - 1) + 1 for w in words]
    return ids + [0] * (size - len(ids))

# ---------- 3. Checker (MindSpore) ----------
class Checker(nn.Cell):
    """Scores one computer from the attacker's view: 0 = real, 1 = decoy."""
    def __init__(self, vocab=4096, width=32):
        super().__init__()
        self.words = nn.Embedding(vocab, width)
        self.layers = nn.SequentialCell(
            nn.Dense(width, 16), nn.ReLU(), nn.Dense(16, 1))

    def construct(self, ids):
        mask = (ids > 0).astype(ms.float32).expand_dims(-1)
        average = (self.words(ids) * mask).sum(1) / mask.sum(1)
        return ops.sigmoid(self.layers(average)).squeeze(-1)

def train(checker, texts, labels, steps=60):
    x = Tensor(np.array([tokens(t) for t in texts], np.int32))
    y = Tensor(np.array(labels, np.float32))
    loss_fn, opt = nn.BCELoss(reduction="mean"), nn.Adam(checker.trainable_params(), 0.01)
    step = ms.value_and_grad(lambda a, b: loss_fn(checker(a), b), None, opt.parameters)
    history = []
    for _ in range(steps):
        loss, grads = step(x, y)
        opt(grads)
        history.append(float(loss.asnumpy()))
    return history

def score(checker, design):
    ids = Tensor(np.array([tokens(attacker_view(design))], np.int32))
    return float(checker(ids).asnumpy()[0])

def accuracy(second_checker, designs, labels):
    """Final test. Use a checker that the design loop never saw: the loop only
    stops when it has fooled the first one, so the first one proves nothing."""
    right = [(score(second_checker, d) > 0.5) == bool(y) for d, y in zip(designs, labels)]
    return sum(right) / len(right)

# ---------- 4. Design, check, rebuild ----------
def design_loop(profile, designer, check, score, limit=0.6, max_rebuilds=5):
    """Return only decoys that pass the validator and get past the checker."""
    designs = designer.create(profile)
    for turn in range(max_rebuilds + 1):
        hosts = [d.get("host", "").lower() for d in designs]
        weak = [d for d, h in zip(designs, hosts)
                if check(d) or hosts.count(h) > 1 or score(d) > limit]
        if not weak or turn == max_rebuilds:
            break
        designs = designer.rebuild(designs, weak)
    return [d for d in designs if d not in weak]  # weak ones are never installed

# ---------- 5. Trap rule: fixed, no AI ----------
TRIGGERS = {"login", "login_failed", "file_open"}

def handle(event, decoys, protected):
    if event["target"] not in decoys:
        return "ignore"
    if event["type"] not in TRIGGERS:
        return "log"        # a scan alone never cuts anyone off
    if event["source"] in protected:
        return "alert"      # key machines and approved tools: alarm only
    return "cut_off"

# ---------- Tests ----------
def sample(host, name, about, share, comment, files, svc):
    return {"host": host, "users": [{"name": name, "about": about}],
            "shares": [{"name": share, "comment": comment, "files": files}], "service_account": svc}

if __name__ == "__main__":
    ms.set_seed(1)
    good = sample("ACC-PC-07", "n.saleh", "Senior accountant", "Tax 2026", "Client tax files",
                  ["vat_q3.txt", "backup.ps1"], "svc_backup")
    no_bait = ["nothing for the attacker to gain", "not on the attacker's path"]
    assert validate(good, set(), set()) == no_bait
    good["bait"] = {"found_by": "shared folders", "gain": "password for svc_backup",
                    "file": "backup.ps1"}
    assert validate(good, {"ACC-PC-01"}, {"a.hassan"}) == []
    assert validate(good, {"ACC-PC-07"}, set()) == ["computer name already in use"]
    assert validate(good, set(), {"n.saleh"}) == ["real account name: n.saleh"]
    assert validate(good, set(), {"SVC_Backup"}) == ["real account name: svc_backup"]
    for bad in ("", "ACC-PC-07-ACCOUNTS", "acc pc", "-ACC", "12345"):
        assert "not a legal Windows computer name" in validate({**good, "host": bad}, set(), set())
    assert validate({**good, "users": good["users"] * 2}, set(), set()) == ["duplicate names"]
    assert validate({**good, "bait": {**good["bait"], "file": "other.txt"}}, set(), set()) == [
        "bait file is not in any share"]
    assert validate({"host": "X"}, set(), set()) == [
        "missing: service_account", "missing: shares", "missing: users", "no files to open"] + no_bait

    decoys, protected = {"ACC-PC-07"}, {"DC-01", "BACKUP-01"}
    ev = lambda t, s="PC-3", d="ACC-PC-07": {"type": t, "source": s, "target": d}
    assert handle(ev("scan"), decoys, protected) == "log"
    assert handle(ev("login"), decoys, protected) == "cut_off"
    assert handle(ev("login_failed"), decoys, protected) == "cut_off"
    assert handle(ev("file_open"), decoys, protected) == "cut_off"
    assert handle(ev("login", "DC-01"), decoys, protected) == "alert"
    assert handle(ev("login", "BACKUP-01"), decoys, protected) == "alert"
    assert handle(ev("login", d="ACC-PC-01"), decoys, protected) == "ignore"

    template = [sample(f"DECOY-{i}", "admin", "admin account", "share", "files", ["test.txt"], "svc") for i in range(8)]
    normal = [sample(f"ACC-PC-0{i}", n, a, s, c, f, "svc_print") for i, (n, a, s, c, f) in enumerate([
        ("s.nabil", "Payroll", "Payroll", "Monthly payroll", ["oct.xlsx"]), ("r.adel", "Junior accountant", "Clients", "Client files", ["list.xlsx"]),
        ("h.samir", "Office manager", "Office", "Forms and letters", ["leave.docx"]), ("k.omar", "Partner", "Contracts", "Signed contracts", ["2025.pdf"])] * 2)]
    checker = Checker()
    h = train(checker, [attacker_view(d) for d in normal + template], [0] * 8 + [1] * 8)
    assert h[-1] < h[0]
    assert score(checker, template[0]) > score(checker, normal[0])

    second = Checker()              # trained separately, never used by the loop
    train(second, [attacker_view(d) for d in normal + template], [0] * 8 + [1] * 8)
    assert 0 <= accuracy(second, [good, normal[0]], [1, 0]) <= 1

    better = {**normal[1], "host": "ACC-PC-08", "service_account": "svc_scan",
              "bait": {"found_by": "shared folders", "gain": "client list", "file": "list.xlsx"}}
    template[0]["bait"] = {"found_by": "shared folders", "gain": "test", "file": "test.txt"}
    check = lambda d: validate(d, {"ACC-PC-01"}, {"a.hassan"})
    looks = lambda d: 0.9 if d["host"].startswith("DECOY") else 0.1

    class FakeDesigner:             # stands in for the language model on MaaS
        def __init__(self, stubborn=False): self.rebuilds, self.stubborn = 0, stubborn
        def create(self, profile): return [template[0], good]
        def rebuild(self, designs, weak):
            self.rebuilds += 1
            return designs if self.stubborn else [better if d in weak else d for d in designs]
    maker = FakeDesigner()
    assert design_loop({}, maker, check, looks) == [better, good] and maker.rebuilds == 1
    maker = FakeDesigner(stubborn=True)      # never improves: the bad decoy is dropped
    assert design_loop({}, maker, check, looks) == [good] and maker.rebuilds == 5
    twins = FakeDesigner(stubborn=True)
    twins.create = lambda profile: [good, {**good, "service_account": "svc_x"}]
    assert design_loop({}, twins, check, looks) == []        # same computer name twice
    assert design_loop({}, FakeDesigner(), check, lambda d: score(checker, d)) is not None
    print("All tests passed. This shows the parts run together; it is not an accuracy result.")
