"""Records the actual Windows Python child PID, then starts Streamlit loopback-only."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dashboard import controller as ctl

if __name__ == '__main__':
    wrapper_pid = os.getppid()
    ctl.atomic(ROOT / 'artifacts/launcher/server.json', dict(root=str(ROOT), pid=os.getpid(),
        process_token=ctl.process_identity(os.getpid()), wrapper_pid=wrapper_pid,
        wrapper_token=ctl.process_identity(wrapper_pid), launch_token=sys.argv[1], status='STARTING', started_at=ctl.now()))
    from streamlit.web import cli
    sys.argv = ['streamlit', 'run', str(ROOT / 'dashboard/app.py'), '--server.address', '127.0.0.1',
                '--server.port', '8501', '--server.headless', 'true', '--browser.gatherUsageStats', 'false']
    raise SystemExit(cli.main())
