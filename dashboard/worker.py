"""Detached, bounded worker invoking the existing lab APIs under their OS lock."""
import hashlib
import json
import os
import sys
import threading
import time
import traceback
from pathlib import Path

from dashboard import controller as ctl
from dashboard.data_loader import file_hash, read_json, safe_path

sys.path.insert(0, str(ctl.ROOT / 'scripts'))
import lab
import live
import scenarios


class Cancelled(KeyboardInterrupt):
    pass


def recover_owned():
    """Only recover containers tied to dashboard job run IDs, preserving historical runs."""
    allowed = {j.get('run_id') for j in ctl.recent() if j.get('run_id')}
    containers = lab.run(lab.DOCKER + ['ps', '-aq', '--filter', 'label=it4015.live.project=snort3-ids-lab']).splitlines()
    recovered = set()
    for container in containers:
        info = live.inspect(container)
        run_id = info['Config']['Labels'].get('it4015.live.run')
        if run_id not in allowed:
            raise RuntimeError('Container live không thuộc demo job đã biết; cần kiểm tra CLI riêng: ' + container)
        folder = safe_path(ctl.ROOT, f'artifacts/runs/{run_id}', 'artifacts/runs')
        label = info['Config']['Labels']['it4015.live.process']
        live.finish(container, folder, label, require_success=False)
        lab.run(lab.DOCKER + ['rm', '-f', container])
        recovered.add(folder)
    for folder in recovered:
        path = folder / 'manifest.json'
        manifest = read_json(path)
        manifest.update(status='FAIL', error='Recovered interrupted dashboard worker', finished_at=ctl.now())
        lab.write_json(folder / 'validation.json', dict(status='FAIL', error=manifest['error']))
        manifest['sha256'] = {p.name: file_hash(p) for p in folder.iterdir() if p.is_file() and p.name != 'manifest.json'}
        lab.write_json(path, manifest)
    for job in ctl.recent():
        if job['state'] == 'INTERRUPTED':
            job['recovered'] = True
            ctl.atomic(ctl.job_path(job['job_id']) / 'job.json', job)


def execute(job_id):
    folder = ctl.job_path(job_id)
    job = read_json(folder / 'job.json')
    ctl.validate_request(job['action'], job['scenario'], job['profile'], job['mode'], job['source'])
    guard = threading.RLock()
    done = threading.Event()
    cancelled = False
    start = time.monotonic()

    def update(state=None, **values):
        with guard:
            if state and state != job['state']:
                job['history'].append(dict(state=state, at=ctl.now()))
                job['state'] = state
            job.update(values, heartbeat_at=ctl.now())
            ctl.atomic(folder / 'job.json', job)

    def heartbeat():
        while not done.wait(1):
            update()

    def check():
        nonlocal cancelled
        if cancelled:
            return  # Let the existing finally block collect logs and clean exact owned containers.
        if (folder / 'cancel.json').exists():
            cancelled = True
            raise Cancelled('Người dùng hủy job')
        if time.monotonic() - start > job['timeout_seconds']:
            cancelled = True
            raise TimeoutError('Job vượt timeout 300 giây')

    def audit(args, event, output):
        with (folder / 'commands.jsonl').open('a', encoding='utf-8') as handle:
            handle.write(json.dumps(dict(at=ctl.now(), args=args, event=event, output=output), ensure_ascii=False) + '\n')

    def observe(state, run_folder):
        update(state, run_id=run_folder.name)

    update(pid=os.getpid(), process_token=ctl.process_identity(os.getpid()), started_at=ctl.now())
    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    lab.CONTROL_CHECK, lab.COMMAND_AUDIT = check, audit
    final_state = 'COMPLETED'
    try:
        with lab.mutation_lock():
            check()
            if job['action'] == 'start':
                lab.start_lab()
                # Explicit start readiness probe; Refresh Status never sends requests.
                deadline = time.monotonic() + 15
                while True:
                    try:
                        lab.compose('exec', '-T', 'web', 'python', '-c',
                            "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=1).status==200")
                        break
                    except RuntimeError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(.2)
                if ctl.lab_status()['network'] != 'INTERNAL':
                    raise RuntimeError('Network isolation/readiness chưa đạt')
                update('READY', readiness_verified_at=ctl.now())
            elif job['action'] in {'stop', 'recover'}:
                recover_owned()
                lab.compose('down')
            else:
                source = None
                if job['source']:
                    source = safe_path(ctl.ROOT, f"artifacts/runs/{job['source']}/capture.pcap", 'artifacts/runs')
                result = scenarios.execute(job['scenario'], job['profile'], job['mode'], source, observer=observe)
                manifest = read_json(result / 'manifest.json')
                validation = read_json(result / 'validation.json')
                for name, digest in manifest['sha256'].items():
                    path = safe_path(ctl.ROOT, f'artifacts/runs/{result.name}/{name}', 'artifacts/runs')
                    if path.parent != result or file_hash(path) != digest:
                        raise ValueError('Evidence hash mismatch: ' + name)
                if manifest['status'] != 'PASS' or validation['status'] != 'PASS':
                    raise ValueError('Thiếu bằng chứng PASS của workflow')
                update(run_id=result.name, manifest_sha256=file_hash(result / 'manifest.json'), validation=validation)
            check()
    except BaseException as error:
        traceback.print_exc()
        final_state = 'CANCELLED' if isinstance(error, Cancelled) else 'FAILED'
        update(error=str(error) or type(error).__name__)
    finally:
        lab.CONTROL_CHECK = None
        try:
            if (folder / 'stop-lab.json').exists():
                with lab.mutation_lock():
                    recover_owned()
                    lab.compose('down')
                update(lab_stopped=True)
        except BaseException as error:
            final_state = 'FAILED'
            update(cleanup_error=str(error))
        done.set()
        thread.join(timeout=3)
        # Job records are mutable orchestration state; run evidence is finalized by the CLI.
        ctl.atomic(folder / 'audit-hashes.json', {p.name: file_hash(p) for p in folder.iterdir()
            if p.is_file() and p.name not in {'job.json', 'audit-hashes.json', 'stdout.log', 'stderr.log'}})
        update(final_state, finished_at=ctl.now())
        lab.COMMAND_AUDIT = None


if __name__ == '__main__':
    execute(sys.argv[1])
