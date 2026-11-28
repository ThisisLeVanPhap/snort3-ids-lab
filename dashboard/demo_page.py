"""Compact controls. Execution states come exclusively from the durable controller."""
import streamlit as st
from dashboard import controller as ctl
from dashboard import study_mode as study
from dashboard.demo_data import session_alerts
from dashboard.data_models import Bundle
from dashboard.data_loader import file_hash, read_json, safe_path


def inspect_run(page, job):
    st.session_state['page'] = page
    st.session_state['source-' + page] = 'Phiên demo'
    if page == 'Khám phá cảnh báo':
        st.session_state['demo-explorer-runs'] = [job['run_id']]
    else:
        st.session_state['evidence-scenario'] = job['scenario']
        st.session_state['evidence-run'] = job['run_id']


def launch(action, **kwargs):
    try:
        job_id = ctl.submit(action, **kwargs)
        st.session_state['demo-selected-id'] = job_id
        # A late event from the previous selector must not replace the new job.
        st.session_state['demo-selection-generation'] = st.session_state.get('demo-selection-generation', 0) + 1
        return True
    except (OSError, ValueError, RuntimeError) as error:
        st.error(str(error))
        return False


def job_summary(job):
    """Read persisted results of this job, never the configuration selector."""
    validation = job.get('validation') or {}
    expected = validation.get('expected_alert')
    return dict(expected='Có' if expected is True else 'Không' if expected is False else 'N/A',
        observed=validation.get('observed_custom_alerts', 'N/A'),
        validation=validation.get('status', 'N/A'),
        events=', '.join(validation.get('event_types', [])) or 'N/A')


def remember_selection(widget_key, generation):
    # A non-widget key survives widget cleanup when fragment/full-app paths change.
    if generation == st.session_state.get('demo-selection-generation', 0):
        st.session_state['demo-selected-id'] = st.session_state[widget_key]


def monitor(study_slot=None):
    try:
        jobs = ctl.reconcile()
    except RuntimeError as error:
        st.error(str(error))
        return
    active = next((j for j in jobs if j['state'] in ctl.ACTIVE), None)
    if bool(active) != st.session_state.get('demo-controls-busy', False):
        st.rerun(scope='app')
    st.subheader('Kết quả thực thi')
    if not jobs:
        study.explain(study_slot, 'live')
        st.info('IDLE · Chưa có job.')
        return
    ids = [j['job_id'] for j in jobs]
    if st.session_state.get('demo-selected-id') not in ids:
        st.session_state['demo-selected-id'] = ids[0]
    preferred = st.session_state['demo-selected-id']
    generation = st.session_state.get('demo-selection-generation', 0)
    widget_key = 'selected-demo-job' + (f'-{generation}' if generation else '')
    if st.session_state.get(widget_key) != preferred:
        st.session_state[widget_key] = preferred
    labels = {j['job_id']: f"{j['created_at']} · {j['scenario'] or j['action']} · {j['state']}" for j in jobs}
    selected = st.selectbox('Job để xem evidence', ids,
        index=ids.index(preferred), key=widget_key, format_func=labels.get,
        on_change=remember_selection, args=(widget_key, generation))
    job = next(j for j in jobs if j['job_id'] == selected)
    result = job_summary(job)
    columns = st.columns([1.3, 1, 1, 1], gap='small')
    columns[0].metric('Trạng thái job đã chọn', job['state'], border=True)
    columns[1].metric('Kỳ vọng alert', result['expected'], border=True)
    columns[2].metric('Matching alerts', result['observed'], border=True)
    columns[3].metric('Validation', result['validation'], border=True)
    st.caption(f"{job.get('scenario') or job['action']} · {job['mode']} · {job['profile']} · "
               f"GID:SID:REV {result['events']} · Run {job.get('run_id') or 'N/A'}")
    if active and active['job_id'] != selected:
        st.warning(f"Job đang chạy: {active['job_id']} · {active['state']}. Đang xem lịch sử: {selected}.")
    if active:
        left, right = st.columns(2)
        if left.button('Hủy job', key='cancel-demo'):
            ctl.cancel(active['job_id'])
        if right.button('Stop Lab sau khi hủy', key='stop-active'):
            ctl.atomic(ctl.job_path(active['job_id']) / 'stop-lab.json', dict(at=ctl.now()))
            ctl.cancel(active['job_id'])
        if (ctl.job_path(active['job_id']) / 'cancel.json').is_file():
            st.warning('Đã yêu cầu hủy · chờ checkpoint và cleanup (command tối đa 120 giây).')
    if job.get('error') or job.get('cleanup_error'):
        st.error(' · '.join(v for v in [job.get('error'), job.get('cleanup_error')] if v))
    records, note = session_alerts(job)
    study.explain(study_slot, "live", job=job, note=note)
    if note and job.get('action') == 'scenario':
        st.warning(note)
    if job.get('run_id'):
        st.caption(f"Alert records: {len(records) if not note else 'N/A'} · "
                   'Phát hiện chữ ký; chưa xác định xâm nhập thành công.')
    if job.get('run_id') and job['state'] == 'COMPLETED':
        left, right = st.columns(2)
        if left.button('Phân tích run này', on_click=inspect_run, args=('Khám phá cảnh báo', job), key='inspect-alert-run'):
            st.rerun()
        if right.button('Kiểm tra evidence', on_click=inspect_run, args=('Bằng chứng', job), key='inspect-evidence-run'):
            st.rerun()
    if records:
        st.dataframe([{k: r.get(k) if r.get(k) is not None else 'N/A' for k in
            ['timestamp_raw', 'rule', 'message', 'source_ip', 'source_port',
             'destination_ip', 'destination_port', 'protocol', 'run_id']} for r in records],
             width='stretch', hide_index=True)
        with st.expander('JSON alerts · nguồn Snort'):
            selected_alert = st.selectbox('JSON alert phiên này', list(range(len(records))))
            st.json(records[selected_alert]['raw'])
    elif job['state'] == 'COMPLETED' and job.get('action') == 'scenario' and not note:
        st.caption('0 alert records · xem kỳ vọng và validation của run.')
    if job.get('run_id') and job['state'] in ctl.TERMINAL:
        with st.expander('Evidence trực tiếp · manifest / PCAP / validation'):
            from dashboard.evidence_view import evidence_page
            try:
                path = safe_path(ctl.ROOT, f"artifacts/runs/{job['run_id']}/manifest.json", 'artifacts/runs')
                if job.get('manifest_sha256') and file_hash(path) != job['manifest_sha256']:
                    raise ValueError('Manifest SHA-256 mismatch')
                manifest = read_json(path)
                if manifest['run_id'] != job['run_id'] or manifest['scenario_id'] != job['scenario']:
                    raise ValueError('Manifest/run/scenario identity mismatch')
                bundle = Bundle('Selected demo', 'independent-run')
                bundle.manifests[job['run_id']] = manifest
                evidence_page(ctl.ROOT, bundle, run_id=job['run_id'], compact=True)
            except (OSError, ValueError, KeyError, TypeError) as error:
                st.warning('UNVERIFIED · ' + str(error))
    with st.expander('Controller · lịch sử / validation / diagnostic log'):
        st.code(str(ctl.job_path(job['job_id'])), language=None)
        st.json(job)
        path = ctl.job_path(job['job_id']) / 'stderr.log'
        if path.is_file():
            with path.open('rb') as handle:
                handle.seek(max(0, path.stat().st_size - 10000))
                st.code(handle.read(10000).decode('utf-8', errors='replace'), language=None)
    with st.expander('Các job gần đây'):
        st.dataframe([{k: j.get(k, 'N/A') for k in ['job_id', 'scenario', 'mode', 'profile', 'state', 'run_id']}
                      for j in jobs[:20]], width='stretch', hide_index=True)


def render(study_slot=None):
    st.title('Live Demo')
    st.caption('Snort 3 · Docker lab nội bộ · live / offline · UTC')
    try:
        jobs = ctl.reconcile()
    except RuntimeError as error:
        st.error(str(error))
        return
    busy = any(j['state'] in ctl.ACTIVE for j in jobs)
    st.session_state['demo-controls-busy'] = busy
    interrupted = any(j['state'] == 'INTERRUPTED' and not j.get('recovered') for j in jobs)
    with st.sidebar.expander('Lab · điều khiển & trạng thái'):
        if st.button('Refresh Status', key='refresh-lab'):
            st.session_state['lab_status'] = ctl.lab_status()
        status = st.session_state.get('lab_status')
        if status:
            st.caption('Snapshot UTC · ' + status['checked_at'])
            st.caption(f"Engine {status['engine']} · Network {status['network']}")
            with st.expander('Docker snapshot JSON'):
                st.json(status)
        else:
            st.caption('Docker · chưa probe')
        if st.button('Start Lab', key='start-lab', disabled=busy or interrupted):
            launch('start')
        if st.button('Stop Lab', key='stop-lab', disabled=busy):
            launch('stop')
        if st.button('Phục hồi phiên gián đoạn', key='recover-demo', disabled=busy):
            launch('recover')
    catalog = ctl.registry()
    left, middle, right = st.columns([2.2, 1.25, 1], gap='small')
    scenario = left.selectbox('Scenario demo', list(catalog),
        format_func=lambda k: k + ' · ' + catalog[k]['description'], key='demo-scenario')
    scan = scenario.startswith('SCAN')
    profile = middle.selectbox('Rule/config profile', ['tuned', 'baseline'], key='demo-profile',
        format_func=lambda p: ('High' if p == 'tuned' else 'Medium') if scan else
        ('HTTP tuned rev 2' if p == 'tuned' else 'HTTP baseline rev 1'))
    mode = right.radio('Execution mode', ['live', 'offline'], horizontal=True, key='demo-mode')
    source = None
    if mode == 'offline':
        source = st.selectbox('PCAP nguồn', ['Thu traffic mới'] + ctl.replay_sources(scenario), key='demo-source')
        source = None if source == 'Thu traffic mới' else source
    spec = catalog[scenario]
    traffic = spec['traffic_spec']
    expected = bool(spec.get(profile + '_alert'))
    if traffic['kind'] == 'http':
        summary = f"{traffic['method']} {traffic['path']} · TCP/{traffic.get('port', 8080)} · HTTP {traffic.get('response', spec.get('response', 'N/A'))}"
    elif traffic['kind'] == 'nmap':
        summary = f"TCP connect scan · ports {traffic['ports']} · max rate {traffic.get('max_rate', 'N/A')}/s"
    else:
        summary = f"TCP probes · ports {traffic.get('ports', 'N/A')} · count {traffic.get('count', 'N/A')}"
    target = ('122:1 / 122:5' if scan else '1:1000001:' + ('2' if profile == 'tuned' else '1'))
    st.caption(f"Traffic {summary} · Target {spec.get('detection_goal', 'N/A')} / {target} · "
               f"Kỳ vọng {'có' if expected else 'không'} matching alert")
    left, right = st.columns([1, 3], gap='small')
    if left.button('Run Scenario', key='run-demo', type='primary', disabled=busy or interrupted):
        if launch('scenario', scenario=scenario, profile=profile, mode=mode, source=source):
            st.rerun()
    with right.expander('Traffic specification'):
        st.json(traffic)
    if busy:
        st.caption('Đang có job hoạt động · controls cập nhật khi tải lại trang.')
    if interrupted:
        st.warning('INTERRUPTED · cần phục hồi trước khi chạy mới.')
    # Poll only while a worker is active. Re-rendering terminal evidence every
    # two seconds needlessly re-reads historical files and can queue UI updates.
    st.fragment(monitor, run_every=2 if busy else None)(study_slot)
