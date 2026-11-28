"""Shared bounded evidence inspection for analytics and selected demo runs."""
import pandas as pd
import streamlit as st
from dashboard import study_mode as study
from dashboard.data_loader import (SMALL_FILE_LIMIT, evidence_files, pcap_metadata,
    safe_path, stable_bytes, verify_hash)


def evidence_page(root, bundle, run_id=None, compact=False, study_slot=None):
    if not compact:
        st.title('Bằng chứng & tái lập')
    if not bundle.manifests:
        st.info('Không có manifest hợp lệ.')
        return
    prefix = 'inline-' if compact else ''
    if run_id is None:
        scenarios = sorted({m['scenario_id'] for m in bundle.manifests.values()})
        left, right = st.columns([1, 2], gap='small')
        scenario = left.selectbox('Chọn scenario evidence', scenarios, key='evidence-scenario')
        ids = [run for run, m in bundle.manifests.items() if m['scenario_id'] == scenario]
        run_id = right.selectbox('Run ID evidence', ids, key='evidence-run')
    manifest = bundle.manifests[run_id]
    if not isinstance(manifest.get('sha256'), dict):
        st.warning('UNVERIFIED · manifest chưa có SHA-256 inventory hoàn chỉnh.')
        with st.expander('Run manifest nguồn'):
            st.json(manifest)
        return
    st.caption(f"{manifest.get('scenario_id', 'N/A')} · {run_id} · "
        f"Profile {manifest.get('rule_profile', 'N/A')} · Mode {manifest.get('mode', 'N/A')} · "
        f"Run status {manifest.get('status', 'N/A')}")
    st.caption(f"Source {manifest.get('source', 'N/A')} → Destination {manifest.get('destination', 'N/A')} · "
               'SHA-256 toàn file: kiểm tra theo yêu cầu')
    files = evidence_files(root, bundle, run_id)
    missing = [item['name'] for item in files if not item['available']]
    if missing:
        st.warning('Thiếu file: ' + ', '.join(missing))
    available = sorted([item for item in files if item['available']], key=lambda item:
        (item['name'] not in ['alert_json.txt', 'capture.pcap', 'validation.json'], item['name']))
    if available:
        name = st.selectbox('File evidence', [item['name'] for item in available], key=prefix+'evidence-file')
        item = next(item for item in available if item['name'] == name)
        path = safe_path(root, f'artifacts/runs/{run_id}/{name}', 'artifacts/runs')
        st.caption(f"{item['size_bytes']:,} bytes · {path}")
        stamp=path.stat()
        cache_key=(str(path),item['expected_sha256'],stamp.st_mtime_ns,stamp.st_size)
        cache=st.session_state.setdefault('evidence-hash-results',{})
        if st.button('Kiểm tra SHA-256', key=prefix+'verify-file'):
            with st.spinner('Đang kiểm tra SHA-256…'):
                result=verify_hash(path,item['expected_sha256'])
            if len(cache)>=32:
                cache.clear()
            cache[cache_key]=result
        result=cache.get(cache_key)
        if result:
            st.json(result)
            if result['status']=='FAIL':
                st.error('FAIL · SHA-256 khác inventory.')
            else:
                st.success('PASS · SHA-256 khớp inventory của file đã chọn.')
        study.explain(study_slot, 'evidence', manifest=manifest, run_id=run_id, item=item, checked=result)
        st.caption('Expected SHA-256 · ' + str(item['expected_sha256']))
        allowed = {'.json', '.jsonl', '.log', '.txt', '.lua', '.rules', '.csv', '.md', '.yaml', '.pcap'}
        if path.suffix in allowed and item['size_bytes'] <= SMALL_FILE_LIMIT:
            data = stable_bytes(path)
            st.download_button('Tải file evidence nhỏ', data, file_name=name, mime='application/octet-stream',
                               key=prefix+'download-evidence')
            if path.suffix != '.pcap':
                with st.expander('Xem nội dung file'):
                    st.code(data.decode('utf-8', errors='replace'), language=None)
        else:
            st.caption('Preview/download tối đa 5 MiB · xem file lớn tại đường dẫn trên.')
    with st.expander('Version Snort / image / metadata PCAP'):
        st.code(manifest.get('image_digest', manifest.get('image_reference', 'N/A')), language=None)
        st.text(manifest.get('snort_version', 'N/A'))
        try:
            st.json(pcap_metadata(safe_path(root, f'artifacts/runs/{run_id}/capture.pcap', 'artifacts/runs')))
        except (OSError, ValueError) as error:
            st.warning(str(error))
        st.caption('Header 40 byte + file size · chưa kiểm tra toàn PCAP.')
    with st.expander('Run manifest nguồn'):
        st.json(manifest)
    with st.expander('File inventory · expected SHA-256'):
        st.dataframe(pd.DataFrame(files).reindex(columns=['name','size_bytes','available','expected_sha256']),
                     width='stretch', hide_index=True)
