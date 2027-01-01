import sys, types, pathlib, hashlib, os
root = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "Backend"), str(root / "SPECTRA")]
from app import ti
import agent

def test_decide():
    c = ti.DEFAULTS
    r = lambda **k: [{"source": n, "score": s} for n, s in k.items()]
    f = lambda vt, **other: ti.decide("hash", [{"source": "VirusTotal", "score": 1 if vt else 0, "detail": f"{vt}/72 engine"}] + [{"source": n, "score": s} for n, s in other.items()], c)[1]
    assert [f(0), f(4), f(5), f(30)] == ["ALLOW", "ALERT", "QUARANTINE", "QUARANTINE"]
    assert f(0, HybridAnalysis=100) == "ALERT" and f(0, ThreatFox=75) == "ALERT" and f(0, MalwareBazaar=95) == "QUARANTINE"
    assert ti.decide("hash", r(HybridAnalysis=100), c)[1] == "ALLOW"
    assert [ti.decide("ip", r(AbuseIPDB=n), c)[1] for n in (40, 41, 71)] == ["ALLOW", "ALERT", "REVIEW"]
    assert [ti.decide("domain", r(VirusTotal=n), c)[1] for n in (1, 2, 10)] == ["ALLOW", "ALERT", "BLOCK"]

def test_respond(tmp_path):
    agent.ALL_DRIVES, agent.AGENT_DIR = False, tmp_path / "Agent"  # jangan sentuh setting dan allowlist asli
    agent.WATCH, agent.QUAR = [tmp_path / "w"], tmp_path / "q"
    agent.WATCH[0].mkdir(); f = agent.WATCH[0] / "a.bin"; f.write_bytes(b"x")
    h = hashlib.sha256(b"x").hexdigest()
    assert not agent.respond("DELETE", f, "0" * 64)[0] and f.exists()
    out = tmp_path / "luar"; out.write_bytes(b"x")
    assert not agent.respond("DELETE", out, h)[0] and out.exists()
    assert agent.respond("QUARANTINE", f, h)[0] and not f.exists()
    agent.restore(next(agent.QUAR.glob("*.json")).stem)
    assert f.read_bytes() == b"x"
