stream = {}
stream_tcp = {}
http_inspect = {}
binder = {
    { when = { proto = 'tcp', ports = '8080', role = 'server' },
      use = { type = 'http_inspect' } }
}
ips = {}
alert_json = { file = true, fields = 'timestamp pkt_num proto src_ap dst_ap rule msg' }
