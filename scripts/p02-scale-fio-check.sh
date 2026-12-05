#!/usr/bin/env bash
set -euo pipefail

# Destructive only to one uniquely named temporary file inside an explicitly
# designated disposable benchmark scratch mount. Never run on the current host.
: "${TEST_ISOLATED_DB:?TEST_ISOLATED_DB=true is required}"
: "${FIM_BENCH_DISPOSABLE_CONFIRMATION:?Disposable DB confirmation is required}"
: "${FIM_BENCH_CONFIRM_DATABASE:?Exact disposable DB name is required}"
: "${FIM_BENCH_RUN_ID:?Unique T39 run ID is required}"
: "${FIM_BENCH_DATABASE_URL:?Explicit benchmark DB URL is required}"
: "${FIM_BENCH_SCRATCH_PATH:?Dedicated benchmark scratch mount is required}"
: "${FIM_BENCH_DISPOSABLE_HOST:?Set true only after confirming the disposable host}"
: "${FIM_BENCH_NETWORK_ISOLATED:?Set true only after confirming the isolated network}"
: "${FIM_BENCH_IO_CONFIRMATION:?Explicit storage-test confirmation is required}"
: "${FIM_BENCH_IO_EVIDENCE:?New JSON evidence path under artifacts/p02-benchmarks is required}"

[[ "$TEST_ISOLATED_DB" == true ]] || { printf '%s\n' 'TEST_ISOLATED_DB must be true.' >&2; exit 2; }
[[ "$FIM_BENCH_DISPOSABLE_CONFIRMATION" == I_CONFIRM_THIS_IS_A_DISPOSABLE_P02_BENCHMARK_DATABASE ]] || { printf '%s\n' 'Disposable DB confirmation mismatch.' >&2; exit 2; }
[[ "$FIM_BENCH_DISPOSABLE_HOST" == true && "$FIM_BENCH_NETWORK_ISOLATED" == true ]] || { printf '%s\n' 'Disposable-host and isolated-network attestations are required.' >&2; exit 2; }
[[ "$FIM_BENCH_IO_CONFIRMATION" == I_CONFIRM_WRITE_TEST_ON_DISPOSABLE_P02_SCRATCH ]] || { printf '%s\n' 'I/O write-test confirmation mismatch.' >&2; exit 2; }
[[ "$FIM_BENCH_CONFIRM_DATABASE" =~ ^fibermap_p02_bench_[A-Za-z0-9_-]+$ ]] || { printf '%s\n' 'Database name must be fibermap_p02_bench_*.' >&2; exit 2; }
[[ "$FIM_BENCH_RUN_ID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || { printf '%s\n' 'FIM_BENCH_RUN_ID must be a UUID.' >&2; exit 2; }
python3 -c 'from urllib.parse import urlparse,unquote; import os,sys; actual=unquote(urlparse(os.environ["FIM_BENCH_DATABASE_URL"]).path.lstrip("/")); expected=os.environ["FIM_BENCH_CONFIRM_DATABASE"]; sys.exit(0 if actual==expected else 2)' || { printf '%s\n' 'Database URL must name the exact disposable target.' >&2; exit 2; }
[[ "$FIM_BENCH_IO_EVIDENCE" == artifacts/p02-benchmarks/* ]] || { printf '%s\n' 'Evidence path must be under artifacts/p02-benchmarks/.' >&2; exit 2; }
command -v fio >/dev/null || { printf '%s\n' 'fio is required on the approved benchmark host.' >&2; exit 2; }

root="$(realpath "$FIM_BENCH_SCRATCH_PATH")"
[[ -d "$root" ]] || { printf '%s\n' 'Scratch path is not a directory.' >&2; exit 2; }
mount_info="$(findmnt --noheadings --output SOURCE,FSTYPE,TARGET --target "$root")"
read -r mount_source mount_type mount_point <<<"$mount_info"
case "$mount_type" in nfs|nfs4|cifs|ceph|9p|fuse.sshfs|overlay)
  printf 'Refusing non-local scratch filesystem: %s\n' "$mount_type" >&2; exit 2;;
esac

# A read-only host gate runs before creating the fio file. Capacity failures
# stop here, before the write test touches scratch storage.
host_json="$(node scripts/p02-scale-host-check.mjs plan --path "$root" --database "$FIM_BENCH_CONFIRM_DATABASE" 2>/dev/null || true)"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]);
g=d["gates"]; assert g["freeSpace300GiB"] and g["recommendedScratch1TiB"] and g["availableRam64GiB"] and g["minimumPhysicalCores"] and g["modelFreeSpaceAndRam"], "host capacity/headroom gate failed"' "$host_json"

run_id="$(python3 -c 'import uuid; print(uuid.uuid4())')"
test_file="$root/.p02-t39-fio-$run_id.dat"
[[ ! -e "$test_file" ]] || { printf '%s\n' 'Unique fio file already exists; refusing.' >&2; exit 2; }
cleanup() {
  if [[ -f "$test_file" && "$test_file" == "$root/.p02-t39-fio-$run_id.dat" ]]; then rm -- "$test_file"; fi
}
trap cleanup EXIT

mkdir -p "$(dirname "$FIM_BENCH_IO_EVIDENCE")"
[[ ! -e "$FIM_BENCH_IO_EVIDENCE" ]] || { printf '%s\n' 'I/O evidence output already exists; choose a new path.' >&2; exit 2; }
[[ ! -e "$FIM_BENCH_IO_EVIDENCE.sha256" ]] || { printf '%s\n' 'I/O evidence checksum already exists; choose a new path.' >&2; exit 2; }
raw_dir="${FIM_BENCH_IO_EVIDENCE%.json}-fio"
[[ ! -e "$raw_dir" ]] || { printf '%s\n' 'Raw fio evidence directory already exists; choose a new path.' >&2; exit 2; }
tmp_dir="$(mktemp -d)"
trap 'cleanup; rm -rf -- "$tmp_dir"' EXIT
fio --name=seqwrite --filename="$test_file" --size=16G --rw=write --bs=1M --direct=1 --iodepth=16 --numjobs=1 --end_fsync=1 --group_reporting --output-format=json --output="$tmp_dir/seqwrite.json"
fio --name=seqread --filename="$test_file" --size=16G --rw=read --bs=1M --direct=1 --iodepth=16 --numjobs=1 --group_reporting --output-format=json --output="$tmp_dir/seqread.json"
fio --name=randread4k --filename="$test_file" --size=16G --rw=randread --bs=4k --direct=1 --iodepth=64 --numjobs=4 --runtime=60 --time_based=1 --group_reporting --output-format=json --output="$tmp_dir/randread.json"
fio --name=randwrite4k --filename="$test_file" --size=16G --rw=randwrite --bs=4k --direct=1 --iodepth=64 --numjobs=4 --runtime=60 --time_based=1 --group_reporting --output-format=json --output="$tmp_dir/randwrite.json"
mkdir -p "$raw_dir"
cp -- "$tmp_dir/seqwrite.json" "$tmp_dir/seqread.json" "$tmp_dir/randread.json" "$tmp_dir/randwrite.json" "$raw_dir/"

python3 - "$tmp_dir" "$raw_dir" "$root" "$mount_source" "$mount_type" "$mount_point" "$FIM_BENCH_CONFIRM_DATABASE" "$FIM_BENCH_RUN_ID" "$FIM_BENCH_DISPOSABLE_HOST" "$FIM_BENCH_NETWORK_ISOLATED" "$FIM_BENCH_IO_EVIDENCE" <<'PY'
import datetime, hashlib, json, pathlib, sys
directory, raw_directory, scratch, source, fs_type, mount_point, database, run_id, disposable, isolated, evidence = sys.argv[1:]
directory=pathlib.Path(directory); raw_directory=pathlib.Path(raw_directory)
def read(name): return json.loads((directory/name).read_text())['jobs'][0]
sw,sr,rr,rw=(read('seqwrite.json'),read('seqread.json'),read('randread.json'),read('randwrite.json'))
result={
  'schemaVersion':1,
  'testedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),
  'scratchPath':scratch,
  'mount':{'source':source,'filesystem':fs_type,'mountPoint':mount_point},
  'databaseName':database,
  'runId':run_id,
  'disposableHost':disposable=='true',
  'networkIsolated':isolated=='true',
  'testFileBytes':16*1024**3,
  'fioVersion':__import__('subprocess').check_output(['fio','--version'],text=True).strip(),
  'rawLogs':{p.name:{'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(raw_directory.glob('*.json'))},
  'results':{
    'sequentialWriteMiBps':sw['write']['bw_bytes']/1024**2,
    'sequentialReadMiBps':sr['read']['bw_bytes']/1024**2,
    'randomRead4kIops':rr['read']['iops'],
    'randomWrite4kIops':rw['write']['iops'],
    'randomRead4kLatencyNs':rr['read']['lat_ns']['mean'],
    'randomWrite4kLatencyNs':rw['write']['lat_ns']['mean'],
  },
}
result['passed']=(result['results']['sequentialReadMiBps']>=500 and result['results']['sequentialWriteMiBps']>=500 and
                  result['results']['randomRead4kIops']>=12000 and result['results']['randomWrite4kIops']>=12000)
payload=(json.dumps(result,indent=2)+'\n').encode()
path=pathlib.Path(evidence); path.parent.mkdir(parents=True,exist_ok=True)
with path.open('xb') as stream: stream.write(payload)
with path.with_suffix(path.suffix+'.sha256').open('x') as stream:
  stream.write(hashlib.sha256(payload).hexdigest()+'  '+path.name+'\n')
print(json.dumps({'evidence':str(path),'sha256':hashlib.sha256(payload).hexdigest(),**result},indent=2))
sys.exit(0 if result['passed'] else 2)
PY
