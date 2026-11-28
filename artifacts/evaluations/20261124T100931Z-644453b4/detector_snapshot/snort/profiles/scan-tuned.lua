-- Official high preset TCP one-to-one thresholds.
port_scan = {
    protos = 'tcp', scan_types = 'portscan', watch_ip = '@WEB_IP@/32',
    tcp_window = 600,
    tcp_ports = { scans = 200, rejects = 5, nets = 100, ports = 10 }
}
ips = { enable_builtin_rules = true }
