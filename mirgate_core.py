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

def validate(design, real_hosts, real_names):
    """Return a list of problems. An empty list means it can be built."""
    problems = [f"missing: {k}" for k in sorted(REQUIRED - design.keys())]
    if design.get("host") in real_hosts:
        problems.append("computer name already in use")
    for user in design.get("users", []):
        if user["name"] in real_names:
            problems.append(f"real person's name: {user['name']}")
    if not any(s.get("files") for s in design.get("shares", [])):
        problems.append("no files to open")
    bait = design.get("bait", {})
    if not bait.get("gain"):
        problems.append("nothing for the attacker to gain")
    if bait.get("found_by") not in ATTACK_STEPS:
        problems.append("not on the attacker's path")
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

# ---------- 4. Design, check, rebuild ----------
def design_loop(profile, designer, score, limit=0.6, max_rounds=5):
    designs = designer.create(profile)
    for _ in range(max_rounds):
        spotted = [d for d in designs if score(d) > limit]
        if not spotted:
            break
        designs = designer.rebuild(designs, spotted)
    return designs

# ---------- 5. Trap rule: fixed, no AI ----------
TRIGGERS = {"login", "file_open"}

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
    good = sample("ACC-PC-07", "m.farouk", "Senior accountant", "Tax 2026", "Client tax files",
                  ["vat_q3.txt", "backup.ps1"], "svc_backup")
    no_bait = ["nothing for the attacker to gain", "not on the attacker's path"]
    assert validate(good, set(), set()) == no_bait
    good["bait"] = {"found_by": "shared folders", "gain": "password for svc_backup in backup.ps1"}
    assert validate(good, {"ACC-PC-01"}, {"a.hassan"}) == []
    assert validate(good, {"ACC-PC-07"}, set()) == ["computer name already in use"]
    assert validate(good, set(), {"m.farouk"}) == ["real person's name: m.farouk"]
    assert validate({"host": "X"}, set(), set()) == [
        "missing: service_account", "missing: shares", "missing: users", "no files to open"] + no_bait

    decoys, protected = {"ACC-PC-07"}, {"DC-01", "BACKUP-01"}
    ev = lambda t, s="PC-3", d="ACC-PC-07": {"type": t, "source": s, "target": d}
    assert handle(ev("scan"), decoys, protected) == "log"
    assert handle(ev("login"), decoys, protected) == "cut_off"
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

    class FakeDesigner:             # stands in for the language model on MaaS
        rebuilds = 0
        def create(self, profile): return [template[0], good]
        def rebuild(self, designs, spotted):
            self.rebuilds += 1
            return [normal[1] if d in spotted else d for d in designs]
    maker = FakeDesigner()
    final = design_loop({"sector": "accounting"}, maker, lambda d: score(checker, d))
    assert maker.rebuilds >= 1 and template[0] not in final
    print("All tests passed. This shows the parts run together; it is not an accuracy result.")
