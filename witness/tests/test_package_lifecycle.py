import os, sys, tempfile, shutil, subprocess, sqlite3, datetime as dt, json, stat
W="/opt/FIM/witness"
d=tempfile.mkdtemp()
SRC=os.path.join(d,"src"); PREFIX=os.path.join(d,"prefix"); STATE=os.path.join(d,"state")
shutil.copytree(W,SRC,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
env={**os.environ,"WITNESS_SRC":SRC,"WITNESS_PREFIX":PREFIX,"WITNESS_STATE":STATE,
     "WITNESS_ALLOW_NONROOT":"1","WITNESS_SKIP_USER":"1"}
def installer(action):
    return subprocess.run(["bash",os.path.join(SRC,"packaging/install.sh"),action],env=env,capture_output=True,text=True)
results=[]
r=subprocess.run(["bash",os.path.join(SRC,"packaging/make-manifest.sh")],env=env,capture_output=True,text=True)
print("manifest:",r.stdout.strip() or r.stderr.strip())
r=installer("install")
ok=r.returncode==0 and os.path.exists(os.path.join(PREFIX,"service/main.py"))
print("PASS" if ok else "FAIL","clean install",r.stdout.strip()); results.append(ok)
mode=stat.S_IMODE(os.stat(STATE).st_mode); ok=mode==0o750
print("PASS" if ok else "FAIL","state dir mode 0750 (got %o)"%mode); results.append(ok)
unit=open(os.path.join(PREFIX,"packaging/fibermap-witness.service")).read()
ok="User=fibermap-witness" in unit and "--signing-cert" in unit and "--roles" in unit and "--recovery-root-cert" in unit and "--crl" in unit
print("PASS" if ok else "FAIL","non-root unit + required args"); results.append(ok)
# integrity rejection
target=os.path.join(SRC,"db/database.py"); original=open(target).read()
open(target,"a").write("\n# tampered\n")
r=installer("upgrade")
ok=r.returncode==4 and "integrity" in r.stdout+r.stderr
print("PASS" if ok else "FAIL","tampered package rejected",r.stdout.strip()); results.append(ok)
open(target,"w").write(original)
# v1 state DB preserved and migrated
db=os.path.join(STATE,"state.db")
c=sqlite3.connect(db)
c.execute("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY, applied_at TEXT)")
c.execute("CREATE TABLE installation_state(installation_profile_id TEXT PRIMARY KEY,trust_epoch INTEGER,witness_generation INTEGER,minimum_release_sequence INTEGER,highest_accepted_release_sequence INTEGER,root_fingerprint TEXT,current_state_digest TEXT,schema_version INTEGER,updated_at TEXT)")
c.execute("INSERT INTO installation_state VALUES (?,?,?,?,?,?,?,?,?)",("p",1,7,4,9,"rootfp","digest7",1,dt.datetime.now().isoformat()))
c.commit(); c.close()
r=installer("upgrade")
ok=r.returncode==0
print("PASS" if ok else "FAIL","upgrade with existing state",r.stdout.strip()); results.append(ok)
c=sqlite3.connect(db); cols={row[1] for row in c.execute("PRAGMA table_info(installation_state)")}
row=c.execute("SELECT witness_generation,minimum_release_sequence,current_state_digest FROM installation_state").fetchone()
versions=[r[0] for r in c.execute("SELECT version FROM schema_version")]
c.close()
ok="token_body" in {r[1] for r in sqlite3.connect(db).execute("PRAGMA table_info(recovery_authorization)")} and "last_receipt_digest" in cols and row==(7,4,"digest7") and set(versions)>= {1,2,3}
print("PASS" if ok else "FAIL","schema migration + floor preserved",row,versions); results.append(ok)
# rollback attempt with older package must not reduce floor; continuity rejects below minimum
sys.path.insert(0,"/opt/FIM")
import importlib.util
spec=importlib.util.spec_from_file_location("wav","/opt/FIM/scripts/release/witness-aware-verifier.py")
wav=importlib.util.module_from_spec(spec); spec.loader.exec_module(wav)
class E: pass
receipt={"installationProfileId":"p","previousWitnessReceiptSha256":"prev","requestId":"r","requestNonce":"n","requestDigestSha256":"d","receiptSha256":"x","minimumReleaseSequence":1,"releaseSequence":2,"witnessSequence":3,"witnessGeneration":8,"trustEpoch":1,"stateDigest":"digest7","witnessRootFingerprint":"rootfp","signerCertificateFingerprint":"fp"}
floor={"profileId":"p","minimumReleaseSequence":4,"releaseSequence":9,"witnessGeneration":7,"trustEpoch":1,"witnessReceiptSha256":"prev","stateDigest":"digest7","witnessRootFingerprint":"rootfp"}
try:
    wav.validate_replay_and_continuity(receipt,floor)
    print("FAIL rollback below floor accepted"); results.append(False)
except Exception as e:
    print("PASS rollback below preserved floor rejected:",str(e)[:70]); results.append(True)
# uninstall preserves state
r=installer("uninstall")
ok=r.returncode==0 and not os.path.exists(os.path.join(PREFIX,"service/main.py")) and os.path.exists(db)
print("PASS" if ok else "FAIL","uninstall preserves state",r.stdout.strip()); results.append(ok)
print("PACKAGE LIFECYCLE:","PASS" if all(results) else "FAIL")
