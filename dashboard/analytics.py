"""Display transformations only. Confusion metrics come from the existing engine."""
from datetime import datetime, timedelta, timezone


def filter_alerts(records, filters=None, search='', start=None, end=None):
    filters = filters or {}
    result = []
    for record in records:
        if any(values and record.get(key) not in values for key, values in filters.items()):
            continue
        if search and search.casefold() not in str({k: v for k, v in record.items() if k != 'raw'}).casefold():
            continue
        stamp = record.get('timestamp_utc')
        if start or end:
            if not stamp:
                continue
            parsed = datetime.fromisoformat(stamp)
            if start and parsed < start or end and parsed > end:
                continue
        result.append(record)
    return result


def overview(bundle, alerts):
    errored = {issue.scope for issue in bundle.issues + alerts.issues if issue.level == 'error'}
    valid = [row for row in bundle.index if row.get('status') == 'VALID'
             and row.get('run_id') in bundle.manifests and row['run_id'] not in errored]
    ids = {row['run_id'] for row in valid}
    records = [row for row in alerts.records if row['run_id'] in ids]
    return dict(cases=len(bundle.protocol.get('cases', [])), runs=len(valid),
        pcaps=sum(not row.get('source_run_id') for row in valid),
        alerts=len(records), detector_profiles=len({(row['group'], row['profile']) for row in valid}),
        primary_cases=len({row['case_id'] for row in valid if row.get('primary')}),
        excluded_runs=len(bundle.dataset.get('entries', [])) - len(valid), records=records, valid_rows=valid)


def display_time(stamp, zone):
    if not stamp:
        return 'N/A'
    parsed = datetime.fromisoformat(stamp)
    tz = timezone(timedelta(hours=7)) if zone == 'UTC+7 · Việt Nam' else timezone.utc
    return parsed.astimezone(tz).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]


def metric_text(value):
    return 'N/A' if value is None else f'{value:.2%}'
