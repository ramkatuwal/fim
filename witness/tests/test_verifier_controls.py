import sys, os, tempfile, json, stat, threading, importlib.util
sys.path.insert(0, "/opt/FIM/witness")
from protocol.canonical import canonical_digest
spec=importlib.util.spec_from_file_location("wav","/opt/FIM/scripts/release/witness-aware-verifier.py")
wav=importlib.util.module_from_spec(spec); spec.loader.exec_module(wav)
d=tempfile.mkdtemp(); os.chmod(d,0o700)
floor=os.path.join(d,"floor.json")
receipt={"schema":"fibermap.witness-floor.v1","installationProfileId":"p","requestId":"r1","requestNonce":"n1",
 "requestDigestSha256":"d1","receiptSha256":"x1","witnessSequence":1,"witnessGeneration":1,"trustEpoch":1,
 "minimumReleaseSequence":1,"releaseSequence":1,"releaseManifestSha256":"rm","previousWitnessReceiptSha256":""}
receipt["receiptSha256"] = canonical_digest({k:v for k,v in receipt.items() if k!="receiptSha256"})
results=[]
def check(label, fn, expect):
    try:
        r=fn(); ok=(r==expect)
    except Exception as e:
        ok=(str(e)==expect or getattr(e,'args',(None,))[0]==expect)
    print(("PASS" if ok else "FAIL"),label,"expected",expect); results.append(ok)
check("first commit",lambda: wav.reconcile_local_floor(floor,receipt,{})["requestId"],"r1")
legacy_floor_path=os.path.join(d,"legacy-floor.json")
legacy_floor=wav.load_local_floor(floor)
legacy_floor["witnessReceipt"]=dict(receipt)
legacy_floor["witnessReceipt"]["receiptSha256"]=legacy_floor["witnessReceiptSha256"]
open(legacy_floor_path,"w").write(json.dumps(legacy_floor,sort_keys=True,separators=(",",":")))
os.chmod(legacy_floor_path,0o600)
legacy_retry=wav.reconcile_local_floor(legacy_floor_path,receipt,{})
check("legacy persisted floor retry remains compatible",lambda: legacy_retry["witnessReceiptSha256"],canonical_digest(receipt))
check("floor mode 0600",lambda: oct(stat.S_IMODE(os.stat(floor).st_mode)),"0o600")
check("atomic write no temp leftovers",lambda: [f for f in os.listdir(d) if f.startswith(".floor.")],[ ])
check("identical retry",lambda: wav.reconcile_local_floor(floor,receipt,{})["requestId"],"r1")
# insecure permissions
os.chmod(floor,0o644)
check("world-readable floor rejected",lambda: wav.reconcile_local_floor(floor,receipt,{}),"unsafe_floor_permissions")
os.chmod(floor,0o600)
os.chmod(d,0o777)
check("world-writable floor dir rejected",lambda: wav.reconcile_local_floor(floor,receipt,{}),"unsafe_floor_directory")
os.chmod(d,0o700)
# symlink
link=os.path.join(d,"link.json"); os.symlink(floor,link)
check("symlink floor rejected",lambda: wav.reconcile_local_floor(link,receipt,{}),"unsafe_floor_path")
# concurrency: two threads, new receipt, one commit one retry
r2=dict(receipt); r2.update(requestId="r2",requestNonce="n2",requestDigestSha256="d2",witnessSequence=2,witnessGeneration=2,releaseSequence=2,previousWitnessReceiptSha256=canonical_digest(receipt))
r2["receiptSha256"] = canonical_digest({k:v for k,v in r2.items() if k!="receiptSha256"})
out=[]
def worker():
    try: out.append(wav.reconcile_local_floor(floor,r2,{})["requestId"])
    except Exception as e: out.append("ERR:"+str(e))
ts=[threading.Thread(target=worker) for _ in range(2)]
[t.start() for t in ts]; [t.join() for t in ts]
ok=sorted(out)==["r2","r2"]
print(("PASS" if ok else "FAIL"),"concurrent reconciliation",out); results.append(ok)
check("post-concurrency floor seq",lambda: json.loads(open(floor).read())["witnessSequence"],2)
print("VERIFIER FLOOR CONTROLS:","PASS" if all(results) else "FAIL")
