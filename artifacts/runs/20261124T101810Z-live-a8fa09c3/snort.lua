stream = {}
stream_tcp = {}
http_inspect = {}
binder = {
    { when = { proto = 'tcp', ports = '8080', role = 'server' },
      use = { type = 'http_inspect' } }
}
ips = {}
alert_json = { file = true, fields = 'timestamp pkt_num proto src_ap dst_ap rule msg' }

-- Official medium preset TCP one-to-one thresholds, restricted to the lab.
port_scan = {
    protos = 'tcp', scan_types = 'portscan', watch_ip = '172.18.0.2/32',
    tcp_window = 90,
    tcp_ports = { scans = 200, rejects = 10, nets = 60, ports = 15 }
}
ips = { enable_builtin_rules = true }
