import os, tempfile, sys
sys.path.insert(0, "/opt/FIM/witness")
from backup.backup import create_backup, verify_backup, restore_quarantine
from db.database import connect, init_schema

def test_roundtrip():
    d = tempfile.mkdtemp()
    db = os.path.join(d, "s.db")
    c = connect(db); init_schema(c); c.close()
    bp = os.path.join(d, "b.enc")
    m = create_backup(db, bp, "pass", "chk123", 5)
    man, pt = verify_backup(bp, "pass")
    assert man["checkpoint_digest"] == "chk123"
    assert man["witness_sequence"] == 5
    qdir = os.path.join(d, "q")
    m2, rdb = restore_quarantine(bp, "pass", qdir)
    assert os.path.exists(rdb)
    print("roundtrip OK")

def test_tamper():
    d = tempfile.mkdtemp()
    db = os.path.join(d, "s.db")
    c = connect(db); init_schema(c); c.close()
    bp = os.path.join(d, "b.enc")
    create_backup(db, bp, "pass", "chk", 1)
    # tamper
    data = bytearray(open(bp, "rb").read())
    data[-1] ^= 1
    open(bp, "wb").write(data)
    try:
        verify_backup(bp, "pass")
        print("FAIL: tamper not detected")
        sys.exit(1)
    except Exception:
        print("tamper detected OK")

def test_wrong_pass():
    d = tempfile.mkdtemp()
    db = os.path.join(d, "s.db")
    c = connect(db); init_schema(c); c.close()
    bp = os.path.join(d, "b.enc")
    create_backup(db, bp, "pass", "chk", 1)
    try:
        verify_backup(bp, "wrong")
        print("FAIL: wrong pass accepted")
        sys.exit(1)
    except Exception:
        print("wrong pass rejected OK")

if __name__ == "__main__":
    test_roundtrip()
    test_tamper()
    test_wrong_pass()
    print("ALL BACKUP TESTS PASSED")
