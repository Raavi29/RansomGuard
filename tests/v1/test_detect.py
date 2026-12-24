"""M4: rule detector, entropy-only baseline, ML with leak check (synthetic events, no kernel needed)."""

import os
import random

import pytest

from ransomguard.detect import ml
from ransomguard.detect.rules import EntropyOnlyDetector, RuleDetector, Thresholds
from ransomguard.emulator import corpus
from ransomguard.sensor.events import Event

S = 1_000_000_000  # one second in ns


@pytest.fixture
def base(tmp_path):
    root = tmp_path / "data" / "corpus"
    b = corpus.generate(root, seed=5, n_files=60)
    return b


def _originals(b, types=None):
    out = [os.path.join(b["root"], r) for r, i in sorted(b["files"].items()) if types is None or i["type"] in types]
    return out


def _damage(det, fam, path, t, typ="unknown"):
    det.on_event(Event("open_w", t, fam, fam, family=fam, path=path))
    det.on_event(Event("write", t + 1, fam, fam, family=fam, path=path, nbytes=4096))
    return det.on_event(Event("content", t + 2, fam, fam, family=fam, path=path,
                              extra={"ent": [0.999, 0.998], "type": typ, "encoded": False, "size": 4096}))


def test_fast_attack_goes_suspicious_then_confirmed(base):
    det = RuleDetector(base)
    files = _originals(base, {"text", "pdf"})
    states = []
    for i, p in enumerate(files[:10]):
        d = _damage(det, 100, p, i * S // 10)
        if d:
            states.append((i + 1, d["state"]))
    assert states[0] == (3, "SUSPICIOUS")
    assert states[1] == (8, "CONFIRMED")
    d = det.decision(det.fam[100], "x", det.scorecard(100, 2 * S), 2 * S)
    assert d["first_damage_t"] == 2 and d["thresholds"]["confirmed_short"] == 8.0


def test_benign_new_high_entropy_files_stay_normal(base, tmp_path):
    """A backup writing many compressed/encrypted NEW files is not damage."""
    det = RuleDetector(base)
    out = str(tmp_path / "data" / "backup")
    for i in range(200):
        p = f"{out}/part{i:03d}.gz"
        d = det.on_event(Event("content", i * S // 100, 200, family=200, path=p,
                               extra={"ent": [0.999], "type": "gzip", "encoded": False}))
        assert d is None
    assert det.state_of(200) == "NORMAL"


def test_entropy_only_baseline_fires_on_the_same_backup(base, tmp_path):
    eo = EntropyOnlyDetector(n=10)
    fired = None
    for i in range(30):
        fired = fired or eo.on_event(Event("content", i * S // 100, 200, family=200, path=f"/x/{i}.gz",
                                           extra={"ent": [0.999]}))
    assert fired and fired["detector"] == "entropy-only"  # the false alarm the paper compares against


def test_canary_is_instant(base, tmp_path):
    canary = os.path.join(base["root"], "Documents", "tax_return_2026_123.pdf")
    det = RuleDetector(base, canaries={canary})
    d = det.on_event(Event("open_w", 5, 300, family=300, path=canary))
    assert d["state"] == "CONFIRMED" and d["reason"] == "canary file touched"


def test_copy_then_delete_counts_as_replaced(base):
    det = RuleDetector(base)
    files = _originals(base)
    last = None
    for i, p in enumerate(files[:8]):
        t = i * S // 10
        det.on_event(Event("content", t, 400, family=400, path=p + ".locked",
                           extra={"ent": [0.999], "type": "unknown"}))
        last = det.on_event(Event("unlink", t + 1, 400, family=400, path=p)) or last
    sc = det.scorecard(400, S)
    assert sc["replaced_total"] == 8
    assert det.state_of(400) == "CONFIRMED"


def test_rename_chain_keeps_origin(base):
    """E6: rename original -> tmp -> .enc, then encrypt: still counted against the original."""
    det = RuleDetector(base)
    p = _originals(base, {"pdf"})[0]
    det.on_event(Event("rename", 1, 500, family=500, path=p, path2=p + ".tmp"))
    det.on_event(Event("rename", 2, 500, family=500, path=p + ".tmp", path2=p + ".enc"))
    det.on_event(Event("content", 3, 500, family=500, path=p + ".enc", extra={"ent": [0.999], "type": "unknown"}))
    f = det.fam[500]
    assert p in f.damaged and p in f.renamed_ext
    assert det.original_of(p + ".enc") == p
    assert set(det.touched(500)) >= {p, p + ".tmp", p + ".enc"}


def test_slow_attack_caught_by_long_window(base):
    """E3: one file every 30 s never trips the short window, the long one does."""
    det = RuleDetector(base)
    files = _originals(base, {"text"})
    states = {}
    for i, p in enumerate(files[:15]):
        d = _damage(det, 600, p, i * 30 * S)
        if d:
            states[d["state"]] = i + 1
    assert states == {"SUSPICIOUS": 6, "CONFIRMED": 15}


def test_probation_after_thaw(base):
    det = RuleDetector(base)
    files = _originals(base, {"text"})
    for i, p in enumerate(files[:3]):
        _damage(det, 700, p, i * S)
    assert det.state_of(700) == "SUSPICIOUS"
    det.thaw(700)
    assert det.state_of(700) == "SUSPICIOUS" and det.fam[700].probation  # no second SUSPICIOUS alarm
    d = _damage(det, 700, files[3], 30 * S)
    assert d["state"] == "CONFIRMED"  # 4 >= probation bar


def test_lost_events_raise_score(base):
    th = Thresholds()
    det = RuleDetector(base, thresholds=th)
    det.on_event(Event("lost", 0, count=500))
    d = _damage(det, 800, _originals(base, {"text"})[0], 1)
    assert d is not None and d["scores"]["lost_events_short"] == 500


def test_encoded_text_counts_as_damage(base):
    det = RuleDetector(base)
    p = _originals(base, {"text"})[0]
    det.on_event(Event("content", 1, 900, family=900, path=p,
                       extra={"ent": [0.75], "type": "text", "encoded": True}))
    assert p in det.fam[900].damaged


# --------------------------------------------------------------------- ML
def _samples(seed=1):
    rnd = random.Random(seed)
    out = []
    for prof in ["P1", "P2", "P3", "P4", "P6", "P9"]:
        for r in range(6):
            dmg = rnd.randint(8, 60)
            sc = {"damaged_short": dmg, "damaged_long": dmg, "damaged_total": dmg, "dirs": rnd.randint(3, 9),
                  "exts": rnd.randint(3, 8), "files_touched": dmg * 2, "replaced_total": rnd.randint(0, 3)}
            out.append(ml.Sample(f"{prof}-r{r}", prof, 1, ml.vector(sc)))
    for prof in ["tar_gzip", "git", "gpg_many", "package_install", "sqlite_bulk", "doc_editor"]:
        for r in range(6):
            sc = {"damaged_total": rnd.choice([0, 0, 0, 1]), "dirs": rnd.randint(1, 30), "exts": rnd.randint(1, 10),
                  "files_touched": rnd.randint(5, 500)}
            out.append(ml.Sample(f"{prof}-r{r}", prof, 0, ml.vector(sc)))
    return out


def test_ml_split_has_no_leak_and_learns():
    samples = _samples()
    train_profiles = {"P1", "P2", "P3", "tar_gzip", "git", "gpg_many"}
    tr, te = ml.split(samples, train_profiles)
    model = ml.train(tr)
    res = ml.evaluate(model, te)
    assert res["random_forest"]["recall"] == 1.0
    assert res["random_forest"]["fp"] == 0


def test_ml_leak_check_fails_loudly():
    s = _samples()
    with pytest.raises(ml.LeakError):
        ml.check_no_leak(s[:10], s[5:15])


def test_ml_model_hash_change_is_refused(tmp_path):
    model = ml.train(_samples())
    p = tmp_path / "model.pkl"
    digest = ml.save(model, p)
    det = ml.MLDetector(p, digest)
    r = det.score({"damaged_short": 30, "damaged_long": 30, "damaged_total": 30, "dirs": 5, "files_touched": 60})
    assert r["alert"] and r["model_sha256"] == digest
    os.chmod(p, 0o644)
    p.write_bytes(p.read_bytes() + b"x")
    with pytest.raises(RuntimeError, match="hash changed"):
        ml.MLDetector(p, digest)


def test_unlink_before_copy_is_checked_still_counts(base):
    """Race: the original is deleted before the new copy's content check arrives."""
    det = RuleDetector(base)
    files = _originals(base)
    for i, p in enumerate(files[:8]):
        t = i * S // 10
        det.on_event(Event("unlink", t, 410, family=410, path=p))
        det.on_event(Event("content", t + 5, 410, family=410, path=p + ".locked",
                           extra={"ent": [0.999], "type": "unknown"}))
    assert det.scorecard(410, S)["replaced_total"] == 8
    assert det.state_of(410) == "CONFIRMED"


def test_replacement_by_known_container_weighs_less(base):
    """gzip -r replaces originals with .gz files: counted, but at a quarter weight."""
    det = RuleDetector(base)
    files = _originals(base)
    for i, p in enumerate(files[:20]):
        t = i * S // 20
        det.on_event(Event("content", t, 420, family=420, path=p + ".gz", extra={"ent": [0.999], "type": "gzip"}))
        det.on_event(Event("unlink", t + 1, 420, family=420, path=p))
    sc = det.scorecard(420, S)
    assert sc["replaced_total"] == 20 and sc["short"] == 5.0
    assert det.state_of(420) == "SUSPICIOUS"  # not CONFIRMED: 20 x 0.25 = 5 < 8
