#!/usr/bin/env python3
"""Read-only host/resource sampler for an already authorized isolated T39 run."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


def proc_memory() -> tuple[int | None, int | None]:
    total = available = None
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, value = line.split(':', 1)
        if key == 'MemTotal': total = int(value.split()[0]) * 1024
        if key == 'MemAvailable': available = int(value.split()[0]) * 1024
    return total, available


def cgroup_memory() -> tuple[int | None, int | None]:
    try:
        current = int(Path('/sys/fs/cgroup/memory.current').read_text().strip())
        raw = Path('/sys/fs/cgroup/memory.max').read_text().strip()
        limit = None if raw == 'max' else int(raw)
        return current, limit
    except (OSError, ValueError):
        return None, None


def pid_sample(pid: int) -> dict[str, int | str | None] | None:
    base = Path(f'/proc/{pid}')
    try:
        stat = (base / 'stat').read_text()
        fields = stat[stat.rfind(')') + 2:].split()
        utime, stime = int(fields[11]), int(fields[12])
        rss = None
        for line in (base / 'status').read_text().splitlines():
            if line.startswith('VmRSS:'):
                rss = int(line.split()[1]) * 1024
                break
        return {'pid': pid, 'state': fields[0], 'cpu_ticks': utime + stime, 'rss_bytes': rss}
    except (OSError, ValueError, IndexError):
        return None


def descendants(root_pid: int) -> set[int]:
    result = {root_pid}
    pending = [root_pid]
    while pending:
        parent = pending.pop()
        try:
            children = (Path(f'/proc/{parent}/task/{parent}/children').read_text().split())
        except OSError:
            continue
        for raw in children:
            child = int(raw)
            if child not in result:
                result.add(child)
                pending.append(child)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--path', required=True, help='benchmark scratch filesystem to sample')
    parser.add_argument('--run-id', required=True, help='UUID that binds this sample to one benchmark run')
    parser.add_argument('--pid', action='append', type=int, required=True, help='PostgreSQL/loader PID; repeat as needed')
    parser.add_argument('--stop-pid', type=int, required=True, help='Stop sampling when this run-specific loader/benchmark PID exits')
    parser.add_argument('--output', required=True, help='new JSONL path under artifacts/p02-benchmarks/')
    parser.add_argument('--interval-seconds', type=float, default=1.0)
    args = parser.parse_args()
    try: uuid.UUID(args.run_id)
    except ValueError as error: raise ValueError('--run-id must be a UUID') from error
    root = Path(__file__).resolve().parent.parent
    scratch = Path(args.path).resolve(strict=True)
    output = (root / args.output).resolve()
    allowed = (root / 'artifacts/p02-benchmarks').resolve()
    if not output.is_relative_to(allowed) or output == allowed:
        raise ValueError('output must be a file under artifacts/p02-benchmarks/')
    if args.interval_seconds < 0.25 or args.interval_seconds > 10:
        raise ValueError('sampling interval must be between 0.25 and 10 seconds')
    if args.stop_pid not in args.pid:
        raise ValueError('--stop-pid must also be one of the monitored --pid values')
    if any(not Path(f'/proc/{pid}').exists() for pid in args.pid):
        raise ValueError('all requested PIDs must be active before sampling starts')
    output.parent.mkdir(parents=True, exist_ok=True)
    previous: dict[int, tuple[int, float]] = {}
    start = time.monotonic()
    with output.open('x', encoding='utf-8') as stream:
        os.chmod(output, 0o600)
        stream.write(json.dumps({'record':'start','runId':args.run_id,'at':datetime.now(timezone.utc).isoformat(),
                                 'scratchPath':str(scratch),'pids':args.pid})+'\n')
        stream.flush()
        while True:
            now = time.monotonic()
            total, available = proc_memory()
            cgroup_current, cgroup_limit = cgroup_memory()
            usage = os.statvfs(scratch)
            processes=[]
            active=0
            for pid in args.pid:
                process_ids=descendants(pid)
                if Path(f'/proc/{pid}').exists(): active+=1
                for process_id in process_ids:
                    sample=pid_sample(process_id)
                    if sample is None: continue
                    old=previous.get(process_id)
                    sample['cpu_percent_since_previous'] = None if old is None else round(
                        100*(int(sample['cpu_ticks'])-old[0])/max(1,os.sysconf('SC_CLK_TCK'))/(now-old[1]),2)
                    sample['root_pid']=pid
                    previous[process_id]=(int(sample['cpu_ticks']),now)
                    processes.append(sample)
            row={'record':'sample','runId':args.run_id,'at':datetime.now(timezone.utc).isoformat(),
                 'elapsed_seconds':round(now-start,3),'memory_total_bytes':total,
                 'memory_available_bytes':available,'cgroup_memory_current_bytes':cgroup_current,
                 'cgroup_memory_limit_bytes':cgroup_limit,
                 'scratch_free_bytes':usage.f_bavail*usage.f_frsize,'processes':processes}
            stream.write(json.dumps(row,separators=(',',':'))+'\n')
            stream.flush()
            if not Path(f'/proc/{args.stop_pid}').exists():
                break
            time.sleep(args.interval_seconds)
        stream.write(json.dumps({'record':'stop','runId':args.run_id,'at':datetime.now(timezone.utc).isoformat(),
                                 'elapsed_seconds':round(time.monotonic()-start,3)})+'\n')
        stream.flush()
        os.fsync(stream.fileno())
    digest=hashlib.sha256(output.read_bytes()).hexdigest()
    checksum=output.with_suffix(output.suffix+'.sha256')
    with checksum.open('x',encoding='utf-8') as stream:
        stream.write(f'{digest}  {output.name}\n')
    print(json.dumps({'output':str(output),'sha256':digest,'records':'complete'}))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(2)
