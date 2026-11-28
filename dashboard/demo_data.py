"""Adapts new demo runs without adding them to accepted evaluation datasets."""
import json
from dashboard import controller as ctl
from dashboard.data_models import Bundle, Issue
from dashboard.data_loader import (file_hash, load_alerts, normalize_alert, pcap_metadata,
                                  read_json, safe_path, stable_bytes)


def demo_bundle(root=ctl.ROOT):
    bundle = Bundle('Demo runs', 'independent-runs')
    try:
        jobs = ctl.recent(root)
    except RuntimeError as error:
        bundle.issues.append(Issue('error', 'controller', str(error)))
        return bundle
    for job in jobs:
        run_id = job.get('run_id')
        if not run_id or run_id in bundle.manifests:
            continue
        try:
            path = safe_path(root, f'artifacts/runs/{run_id}/manifest.json', 'artifacts/runs')
            if job.get('manifest_sha256') and file_hash(path) != job['manifest_sha256']:
                raise ValueError('Demo manifest hash mismatch')
            manifest = read_json(path)
            if manifest['run_id'] != run_id or manifest['scenario_id'] != job['scenario']:
                raise ValueError('Demo run/scenario identity mismatch')
            bundle.manifests[run_id] = manifest
            valid = job['state'] == 'COMPLETED' and manifest.get('status') == 'PASS'
            bundle.index.append(dict(run_id=run_id, status='VALID' if valid else 'INVALID',
                actual_alert_count=job.get('validation', {}).get('total_alerts'),
                scenario_id=manifest['scenario_id'], profile=manifest.get('rule_profile')))
        except (OSError, ValueError, KeyError, TypeError) as error:
            bundle.issues.append(Issue('error', run_id, str(error)))
    return bundle


def session_alerts(job, root=ctl.ROOT):
    """Read only this job's run. Unfinished records are explicitly provisional."""
    run_id = job.get('run_id')
    if not run_id:
        return [], 'Chưa có run được tạo.'
    if job['state'] in ctl.TERMINAL:
        bundle = demo_bundle(root)
        data = load_alerts(root, bundle, [run_id])
        return data.records, '; '.join(i.message for i in data.issues + bundle.issues if i.scope in {run_id, 'controller'})
    try:
        folder = safe_path(root, f'artifacts/runs/{run_id}', 'artifacts/runs')
        manifest = read_json(folder / 'manifest.json')
        path = safe_path(root, f'artifacts/runs/{run_id}/alert_json.txt', 'artifacts/runs')
        data = stable_bytes(path)
        try:
            info = pcap_metadata(safe_path(root, f'artifacts/runs/{run_id}/capture.pcap', 'artifacts/runs'))
        except (OSError, ValueError):
            info = {}
        lines = data.decode('utf-8').splitlines(keepends=True)
        complete = [line for line in lines if line.endswith('\n') and line.strip()]
        records = [normalize_alert(json.loads(line), run_id, manifest, info, i + 1) for i, line in enumerate(complete)]
        return records, 'Đang xử lý: records tạm thời, chưa xác minh hash cuối. Dòng chưa ghi xong được chờ ở lần refresh sau.'
    except (OSError, ValueError, KeyError, TypeError) as error:
        return [], 'Đang chờ file Snort hoàn chỉnh: ' + str(error)
