"""Single-user durable jobs. No shell strings, arbitrary targets, or Docker on import."""
import ctypes
import json
import os
import re
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from dashboard.data_loader import file_hash, read_json, safe_path

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ['docker', '--context', 'desktop-linux']
ACTIVE = {'STARTING', 'READY', 'RUNNING'}
TERMINAL = {'COMPLETED', 'FAILED', 'CANCELLED', 'INTERRUPTED'}


def now():
    return datetime.now(timezone.utc).isoformat()


def atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    for attempt in range(50):
        try:
            os.replace(temp, path)
            return
        except PermissionError:
            if attempt == 49:
                raise
            time.sleep(.02)


def jobs_root(root=ROOT):
    return safe_path(root, 'artifacts/demo-jobs')


def job_path(job_id, root=ROOT):
    if not re.fullmatch(r'job-[a-f0-9]{32}', job_id):
        raise ValueError('Job ID không hợp lệ')
    return safe_path(root, f'artifacts/demo-jobs/{job_id}')


@contextmanager
def reservation(root=ROOT):
    base = jobs_root(root)
    base.mkdir(parents=True, exist_ok=True)
    with (base / '.controller.lock').open('a+b') as handle:
        if handle.tell() == 0:
            handle.write(b'0'); handle.flush()
        handle.seek(0)
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)


def process_identity(pid):
    """Creation token + liveness prevents PID reuse from looking like a resumed worker."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    if os.name == 'nt':
        from ctypes import wintypes
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x100000 | 0x1000, False, pid)
        if not handle:
            return None
        try:
            if kernel.WaitForSingleObject(handle, 0) != 258:
                return None
            values = [wintypes.FILETIME() for _ in range(4)]
            if not kernel.GetProcessTimes(handle, *(ctypes.byref(v) for v in values)):
                return None
            return str((values[0].dwHighDateTime << 32) | values[0].dwLowDateTime)
        finally:
            kernel.CloseHandle(handle)
    try:
        fields = Path(f'/proc/{pid}/stat').read_text().split(') ', 1)[1].split()
        return fields[19] if fields[0] != 'Z' else None
    except OSError:
        return None


def recent(root=ROOT):
    base = jobs_root(root)
    result = []
    if base.exists():
        for path in base.glob('job-*'):
            if not path.is_dir():
                continue
            try:
                state_path = safe_path(root, (path / 'job.json').relative_to(Path(root).resolve()))
                data = read_job(state_path)
                job_path(data['job_id'], root)
                if data['job_id'] != path.name or data['state'] not in ACTIVE | TERMINAL:
                    raise ValueError('Invalid job identity/state')
                if not isinstance(data['created_at'], str):
                    raise ValueError('Invalid creation time')
                result.append(data)
            except (OSError, ValueError, KeyError, TypeError) as error:
                # Unknown state is not IDLE. Fail closed before another execution.
                raise RuntimeError('UNVERIFIED · Controller state unreadable: ' + path.name) from error
    return sorted(result, key=lambda row: row['created_at'], reverse=True)


def read_job(path):
    """Read one atomic generation, without comparing stats across replacements.

    Evidence files retain stable_bytes checks. Job JSON is published exclusively
    by atomic replace, so an opened handle holds a complete old or new generation.
    Windows sharing conflicts are retried briefly; persistent failures block jobs.
    """
    for attempt in range(10):
        try:
            with path.open('rb') as handle:
                raw = handle.read(5 * 1024 * 1024 + 1)
            if len(raw) > 5 * 1024 * 1024:
                raise ValueError('Job JSON too large')
            return json.loads(raw.decode('utf-8-sig'))
        except (PermissionError, FileNotFoundError):
            if attempt == 9:
                raise
            time.sleep(.02)


def reconcile(root=ROOT):
    """Keep live detached workers across UI restarts; never assume a persisted PID is alive."""
    result = recent(root)
    for job in result:
        if job['state'] in ACTIVE:
            alive = job.get('process_token') and process_identity(job.get('pid')) == job['process_token']
            starting = not job.get('pid') and time.time() - job['created_epoch'] < 20
            if not alive and not starting:
                # The worker can finalize and exit between our snapshot and the PID query.
                # Read AFTER observing death; never overwrite a newly persisted terminal state.
                try:
                    fresh = read_job(job_path(job['job_id'], root) / 'job.json')
                except (OSError, ValueError):
                    continue  # A concurrent atomic replace will be retried at the next refresh.
                if (fresh['state'] not in ACTIVE or fresh.get('pid') != job.get('pid')
                        or fresh.get('process_token') != job.get('process_token')):
                    job.clear(); job.update(fresh)
                    continue
                job.clear(); job.update(fresh)
                job.update(state='INTERRUPTED', finished_at=now(),
                           error='Worker không còn tồn tại. Dùng Phục hồi phiên gián đoạn trước khi chạy mới.')
                atomic(job_path(job['job_id'], root) / 'job.json', job)
    return result


def registry():
    # Existing registry imports lab.py by its historic name; no commands run on import.
    scripts = str(ROOT / 'scripts')
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    from scenarios import SCENARIOS, specification
    return {key: specification(key, 'tuned', 'live') for key in SCENARIOS}


def validate_request(action, scenario=None, profile='tuned', mode='live', source=None):
    if action not in {'start', 'stop', 'scenario', 'recover'}:
        raise ValueError('Thao tác không nằm trong allowlist')
    if profile not in {'baseline', 'tuned'} or mode not in {'live', 'offline'}:
        raise ValueError('Profile/mode không được hỗ trợ')
    if action == 'scenario':
        if scenario not in registry():
            raise ValueError('Scenario không nằm trong danh mục lab')
        if source:
            if mode != 'offline':
                raise ValueError('PCAP source chỉ dùng cho offline')
            if source not in replay_sources(scenario):
                raise ValueError('PCAP source không hợp lệ hoặc khác scenario')


def replay_sources(scenario):
    result = []
    for path in (ROOT / 'artifacts/runs').glob('*/manifest.json'):
        try:
            manifest = read_json(safe_path(ROOT, path.relative_to(ROOT), 'artifacts/runs'))
            if manifest.get('scenario_id') == scenario and manifest.get('status') == 'PASS' and (path.parent / 'capture.pcap').is_file():
                result.append(path.parent.name)
        except (OSError, ValueError, TypeError):
            continue
    return sorted(result, reverse=True)


def submit(action, scenario=None, profile='tuned', mode='live', source=None, root=ROOT):
    validate_request(action, scenario, profile, mode, source)
    with reservation(root):
        jobs = reconcile(root)
        if any(job['state'] in ACTIVE for job in jobs):
            raise RuntimeError('Đang có job hoạt động; không chạy trùng.')
        if action not in {'recover', 'stop'} and any(j['state'] == 'INTERRUPTED' and not j.get('recovered') for j in jobs):
            raise RuntimeError('Có phiên gián đoạn chưa phục hồi; chọn Phục hồi trước.')
        job_id = 'job-' + uuid.uuid4().hex
        folder = job_path(job_id, root)
        folder.mkdir()
        job = dict(job_id=job_id, action=action, scenario=scenario, profile=profile, mode=mode,
                   source=source, state='STARTING', created_at=now(), created_epoch=time.time(),
                   pid=None, process_token=None, timeout_seconds=300, history=[dict(state='STARTING', at=now())])
        atomic(folder / 'job.json', job)
        env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUNBUFFERED='1')
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == 'nt' else 0
        try:
            with (folder / 'stdout.log').open('w', encoding='utf-8') as stdout, (folder / 'stderr.log').open('w', encoding='utf-8') as stderr:
                subprocess.Popen([sys.executable, '-m', 'dashboard.worker', job_id], cwd=root,
                    stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL, env=env,
                    creationflags=flags, start_new_session=os.name != 'nt')
        except OSError as error:
            job.update(state='FAILED', error=str(error), finished_at=now())
            atomic(folder / 'job.json', job)
            raise
        return job_id


def cancel(job_id, root=ROOT):
    folder = job_path(job_id, root)
    job = read_job(folder / 'job.json')
    if job['state'] in ACTIVE:
        atomic(folder / 'cancel.json', dict(requested_at=now()))


def docker(args, timeout=5):
    result = subprocess.run(DOCKER + args, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    return result.stdout


def lab_status():
    """Read-only probes; never up/build/exec or send traffic during Refresh."""
    result = dict(engine='UNAVAILABLE', network='UNKNOWN', web='UNKNOWN', traffic='UNKNOWN',
                  sensor='UNKNOWN', live_sensors=[], checked_at=now())
    try:
        result['engine'] = docker(['info', '--format', '{{.ServerVersion}} {{.OSType}}']).strip()
        result.update(web='ABSENT', traffic='ABSENT', sensor='ABSENT')
        containers = [json.loads(line) for line in docker(['ps', '-a', '--filter',
            'label=com.docker.compose.project=snort3-ids-lab', '--format', 'json']).splitlines() if line.strip()]
        for item in containers:
            for service in ('web', 'traffic', 'sensor'):
                if f'com.docker.compose.service={service}' in item.get('Labels', ''):
                    result[service] = item['State'] + ' · ' + item['Status']
        networks = docker(['network', 'ls', '--filter', 'label=com.docker.compose.project=snort3-ids-lab', '--format', '{{.Name}}']).splitlines()
        result['network'] = 'ABSENT'
        if 'snort3-ids-lab_lab' in networks:
            net = json.loads(docker(['network', 'inspect', 'snort3-ids-lab_lab']))[0]
            result['network'] = 'INTERNAL' if net['Internal'] else 'UNSAFE'
        result['live_sensors'] = docker(['ps', '--filter', 'label=it4015.live.project=snort3-ids-lab',
            '--filter', 'label=it4015.live.process=snort', '--format', '{{.ID}}']).splitlines()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        result['error'] = str(error)
    return result
