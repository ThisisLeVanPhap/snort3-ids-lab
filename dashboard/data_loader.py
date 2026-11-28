"""Bounded, read-only file adapters confined to repository evidence."""
import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

from dashboard.data_models import AlertCollection, Bundle, Issue
from scripts.evaluation import metrics as engine_metrics

SMALL_FILE_LIMIT = 5 * 1024 * 1024


def safe_path(root, relative, area='artifacts'):
    root = Path(root).resolve()
    relative = Path(relative)
    if relative.is_absolute() or '..' in relative.parts:
        raise ValueError('Đường dẫn nằm ngoài phạm vi evidence')
    path = (root / relative).resolve()
    allowed = (root / area).resolve()
    if not allowed.is_relative_to(root) or not path.is_relative_to(allowed):
        raise ValueError('Đường dẫn nằm ngoài phạm vi evidence')
    return path


def stable_bytes(path, limit=SMALL_FILE_LIMIT):
    before = path.stat()
    if before.st_size > limit:
        raise ValueError('File vượt giới hạn đọc nhỏ')
    with path.open('rb') as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError('File vượt giới hạn đọc nhỏ hoặc đang thay đổi')
    after = path.stat()
    if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
        raise ValueError('File đang thay đổi; vui lòng làm mới')
    return data


def read_json(path):
    return json.loads(stable_bytes(path).decode('utf-8-sig'))


def file_hash(path):
    before = path.stat()
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    after = path.stat()
    if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
        raise ValueError('File đang thay đổi; không thể xác minh hash')
    return digest.hexdigest()


def verify_hash(path, expected):
    observed = file_hash(path)
    return dict(path=str(path), expected=expected, observed=observed,
                status='PASS' if observed == expected else 'FAIL')


def catalog(root):
    base = safe_path(root, 'artifacts/evaluations')
    if not base.is_dir():
        return []
    result = []
    for folder in sorted(base.iterdir(), reverse=True):
        if not folder.is_dir() or not folder.resolve().is_relative_to(base):
            continue
        row = dict(id=folder.name, revision=None, status='EMPTY', derived=[])
        try:
            protocol = read_json(safe_path(root, f'artifacts/evaluations/{folder.name}/protocol_snapshot.json'))
            read_json(safe_path(root, f'artifacts/evaluations/{folder.name}/dataset_manifest.json'))
            if not isinstance(protocol, dict):
                raise ValueError('Protocol phải là JSON object')
            row.update(revision=protocol.get('revision'), status='AVAILABLE')
        except (OSError, ValueError, TypeError) as error:
            row['error'] = str(error)
        for child in folder.glob('derived-*'):
            if child.is_dir() and child.resolve().parent == folder:
                try:
                    validation = read_json(safe_path(root, f'artifacts/evaluations/{folder.name}/{child.name}/validation.json'))
                    if not isinstance(validation, dict):
                        raise ValueError('Validation phải là JSON object')
                    status = validation.get('status', 'UNVERIFIED')
                except (OSError, ValueError, TypeError):
                    status = 'UNREADABLE'
                row['derived'].append(dict(id=child.name, status=status, modified=child.stat().st_mtime_ns))
        row['derived'].sort(key=lambda item: item['modified'], reverse=True)
        result.append(row)
    return result


def fingerprint(root, evaluation_id, derived_id):
    """Metadata-only cache key, including references and selected run alert files."""
    base = safe_path(root, f'artifacts/evaluations/{evaluation_id}')
    paths = [base / 'dataset_manifest.json', base / 'protocol_snapshot.json']
    derived = safe_path(root, f'artifacts/evaluations/{evaluation_id}/{derived_id}')
    paths += list(derived.glob('*.json')) + list(derived.glob('*.csv'))
    try:
        for entry in read_json(safe_path(root, f'artifacts/evaluations/{evaluation_id}/dataset_manifest.json'))['entries']:
            manifest = safe_path(root, entry['manifest_path'], 'artifacts/runs')
            paths += [manifest, manifest.parent / 'alert_json.txt', manifest.parent / 'capture.pcap']
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    values = []
    for path in paths:
        try:
            stat = path.stat()
            values.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            values.append((str(path), None, None))
    return tuple(sorted(set(values)))


def load_bundle(root, evaluation_id, derived_id):
    bundle = Bundle(evaluation_id, derived_id)
    try:
        base = safe_path(root, f'artifacts/evaluations/{evaluation_id}')
        derived = safe_path(root, f'artifacts/evaluations/{evaluation_id}/{derived_id}')
        def source(path):
            return safe_path(root, path.relative_to(Path(root).resolve()))
        bundle.dataset = read_json(source(base / 'dataset_manifest.json'))
        bundle.protocol = read_json(source(base / 'protocol_snapshot.json'))
        validation = read_json(source(derived / 'validation.json'))
        hashes = read_json(source(derived / 'hashes.json'))
        if not all(isinstance(value, dict) for value in
                   (bundle.dataset, bundle.protocol, validation, hashes)):
            raise ValueError('Schema dataset/protocol/validation/hash phải là JSON object')
        for name in ('metrics.json', 'evidence_index.json', 'comparison.json', 'validation.json',
                     'metrics.csv', 'case_results.csv'):
            path = safe_path(root, str((derived / name).relative_to(Path(root).resolve())))
            if file_hash(path) != hashes[name]:
                raise ValueError('Derived hash mismatch ' + name)
        if file_hash(base / 'dataset_manifest.json') != validation['dataset_manifest_sha256']:
            raise ValueError('Dataset không khớp phiên derived đã chọn')
        if file_hash(base / 'protocol_snapshot.json') != validation['protocol_sha256']:
            raise ValueError('Protocol không khớp phiên derived đã chọn')
        if bundle.dataset['protocol_sha256'] != validation['protocol_sha256']:
            raise ValueError('Protocol reference không nhất quán')
        bundle.metrics = read_json(source(derived / 'metrics.json'))
        bundle.index = read_json(source(derived / 'evidence_index.json'))
        bundle.comparison = read_json(source(derived / 'comparison.json'))
        if not isinstance(bundle.index, list) or not isinstance(bundle.comparison, list):
            raise ValueError('Schema derived index không hợp lệ')
        entries = bundle.dataset['entries']
        case_ids = {case['case_id'] for case in bundle.protocol['cases']}
        seen = set()
        references = {}
        for entry in entries:
            run_id = entry.get('run_id')
            if not run_id or run_id in seen:
                raise ValueError('Missing hoặc duplicate run ID')
            seen.add(run_id)
            if entry['case_id'] not in case_ids:
                raise ValueError('Case/run reference không có trong protocol')
            references[run_id] = entry
            try:
                path = safe_path(root, entry['manifest_path'], 'artifacts/runs')
                if path.name != 'manifest.json' or path.parent.name != run_id:
                    raise ValueError('Manifest identity không hợp lệ')
                if file_hash(path) != entry['manifest_sha256']:
                    raise ValueError('Manifest hash mismatch')
                manifest = read_json(path)
                if manifest['run_id'] != run_id or manifest['scenario_id'] != entry['scenario_id']:
                    raise ValueError('Manifest/scenario identity không khớp')
                if manifest.get('rule_profile') != entry['profile']:
                    raise ValueError('Profile không khớp manifest')
                if not isinstance(manifest.get('sha256'), dict):
                    raise ValueError('Thiếu inventory hash')
                bundle.manifests[run_id] = manifest
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                bundle.issues.append(Issue('error', run_id, str(error)))
        index_ids = [row.get('run_id') for row in bundle.index if row.get('run_id')]
        if len(index_ids) != len(set(index_ids)):
            raise ValueError('Duplicate run ID trong evidence index')
        for row in bundle.index:
            entry = references.get(row.get('run_id'))
            if row.get('status') != 'UNVERIFIED':
                if not entry or any(row.get(key) != entry.get(key) for key in
                                    ('case_id', 'scenario_id', 'profile', 'repetition')):
                    raise ValueError('Case/run reference không khớp derived index')
                if row.get('manifest_sha256') and row['manifest_sha256'] != entry['manifest_sha256']:
                    raise ValueError('Derived manifest reference hash mismatch')
        for group, profiles in bundle.metrics['evaluation_A'].items():
            for profile, recorded in profiles.items():
                selected = [row for row in bundle.index if row.get('group') == group
                            and row['profile'] == profile and row.get('primary')]
                valid = [row for row in selected if row['status'] == 'VALID']
                calculated = engine_metrics(valid,
                    excluded=sum(r['status'] == 'INVALID' for r in selected),
                    unverified=sum(r['status'] == 'UNVERIFIED' for r in selected))
                if calculated != recorded:
                    raise ValueError('Metrics không khớp engine và evidence index')
        bundle.metrics_verified = not any(issue.level == 'error' for issue in bundle.issues)
        if validation.get('status') != 'PASS':
            bundle.issues.append(Issue('warning', 'evaluation',
                'Derived report ' + str(validation.get('status')) + ' — có run bị loại hoặc chưa xác minh.'))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        bundle.issues.append(Issue('error', 'dataset', str(error)))
        bundle.metrics_verified = False
    return bundle


def pcap_metadata(path):
    """Read the 40-byte header only; never buffer the whole capture."""
    result = dict(size_bytes=path.stat().st_size)
    with path.open('rb') as handle:
        data = handle.read(40)
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
               b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
    if len(data) < 40 or data[:4] not in formats:
        raise ValueError('PCAP header thiếu hoặc định dạng chưa hỗ trợ')
    endian, scale = formats[data[:4]]
    seconds, fraction = struct.unpack_from(endian + 'II', data, 24)
    result['first_packet_utc'] = datetime.fromtimestamp(seconds + fraction / scale, timezone.utc).isoformat()
    return result


def alert_time(raw, pcap_info):
    if not raw:
        return None, None
    try:
        if re.match(r'^\d{4}-', str(raw)):
            parsed = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
            if parsed.tzinfo is None:
                return None, 'Timestamp không có múi giờ'
            return parsed.astimezone(timezone.utc).isoformat(), 'Nguồn có timezone'
        year = datetime.fromisoformat(pcap_info['first_packet_utc']).year
        parsed = datetime.strptime(raw, '%m/%d-%H:%M:%S.%f').replace(year=year, tzinfo=timezone.utc)
        return parsed.isoformat(), 'Năm lấy từ PCAP; Snort UTC theo cấu hình lab'
    except (ValueError, TypeError, KeyError):
        return None, 'Không xác định đủ timestamp'


def endpoint(value):
    if not isinstance(value, str) or ':' not in value:
        return None, None
    address, port = value.rsplit(':', 1)
    return address.strip('[]'), int(port) if port.isdigit() else None


def normalize_alert(raw, run_id, manifest, pcap_info, line):
    if not isinstance(raw, dict) or not isinstance(raw.get('rule'), str):
        raise ValueError('Thiếu required field rule')
    parts = raw['rule'].split(':')
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise ValueError('Rule identity không đúng GID:SID:revision')
    gid, sid, rev = map(int, parts)
    detector = 'HTTP' if (gid, sid) == (1, 1000001) else (
        'Port Scan' if gid == 122 and 1 <= sid <= 27 else 'Khác / chưa xác định')
    src, src_port = endpoint(raw.get('src_ap'))
    dst, dst_port = endpoint(raw.get('dst_ap'))
    stamp, time_source = alert_time(raw.get('timestamp'), pcap_info)
    return dict(alert_id=run_id + '#' + str(line), run_id=run_id,
        scenario_id=manifest.get('scenario_id'), profile=manifest.get('rule_profile'),
        detector=detector, gid=gid, sid=sid, revision=rev, rule=raw['rule'],
        timestamp_raw=raw.get('timestamp'), timestamp_utc=stamp, time_source=time_source,
        message=raw.get('msg'), source_ip=src, source_port=src_port,
        destination_ip=dst, destination_port=dst_port, protocol=raw.get('proto'),
        packet_index=raw.get('pkt_num'), evidence_path=f'artifacts/runs/{run_id}/alert_json.txt',
        raw=raw)


def load_alerts(root, bundle, run_ids=None):
    result = AlertCollection()
    selected = set(run_ids) if run_ids is not None else set(bundle.manifests)
    for run_id, manifest in bundle.manifests.items():
        if run_id not in selected:
            continue
        result.inspected_runs += 1
        try:
            path = safe_path(root, f'artifacts/runs/{run_id}/alert_json.txt', 'artifacts/runs')
            data = stable_bytes(path)
            if hashlib.sha256(data).hexdigest() != manifest['sha256']['alert_json.txt']:
                raise ValueError('Alert file hash mismatch; run bị loại khỏi thống kê alert')
            try:
                info = pcap_metadata(safe_path(root, f'artifacts/runs/{run_id}/capture.pcap', 'artifacts/runs'))
            except (OSError, ValueError):
                info = {}
            lines = data.decode('utf-8-sig').splitlines()
            if not any(line.strip() for line in lines):
                result.empty_runs += 1
            parsed = []
            for number, line in enumerate(lines, 1):
                if line.strip():
                    parsed.append(normalize_alert(json.loads(line), run_id, manifest, info, number))
            row = next((row for row in bundle.index if row.get('run_id') == run_id), None)
            if row and row.get('status') == 'VALID' and len(parsed) != row.get('actual_alert_count'):
                raise ValueError('Alert count khác evidence index; run bị loại khỏi thống kê alert')
            for record in parsed:
                record['evaluation_status'] = row.get('status', 'UNVERIFIED') if row else 'UNVERIFIED'
            result.records.extend(parsed)
            if any(r['detector'] == 'Khác / chưa xác định' for r in parsed):
                result.issues.append(Issue('warning', run_id, 'Có GID/SID chưa được phân loại; giữ JSON nguồn.'))
            if any(not r['timestamp_utc'] for r in parsed):
                result.issues.append(Issue('warning', run_id, 'Timestamp thiếu/không xác định; loại khỏi biểu đồ thời gian.'))
        except (OSError, ValueError, KeyError, TypeError, UnicodeError) as error:
            result.issues.append(Issue('error', run_id, str(error)))
    return result


def evidence_files(root, bundle, run_id):
    manifest = bundle.manifests[run_id]
    values = []
    for name, expected in manifest['sha256'].items():
        try:
            path = safe_path(root, f'artifacts/runs/{run_id}/{name}', 'artifacts/runs')
            if path.parent.name != run_id:
                raise ValueError('Inventory path không hợp lệ')
            values.append(dict(name=name, size_bytes=path.stat().st_size, expected_sha256=expected,
                               path=str(path), available=True))
        except (OSError, ValueError):
            values.append(dict(name=name, size_bytes=None, expected_sha256=expected,
                               path=None, available=False))
    return values
