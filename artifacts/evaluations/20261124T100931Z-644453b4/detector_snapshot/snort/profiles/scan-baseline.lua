-- Official medium preset TCP one-to-one thresholds, restricted to the lab.
port_scan = {
    protos = 'tcp', scan_types = 'portscan', watch_ip = '@WEB_IP@/32',
    tcp_window = 90,
    tcp_ports = { scans = 200, rejects = 10, nets = 60, ports = 15 }
}
ips = { enable_builtin_rules = true }
