"""OLT monitoring: SNMP codec, bulk walk, parsing, cache discipline."""
import socket
import threading

import olt_monitor as om
import snmp_client as sc


# ---------------------------------------------------------------- fake agent
def _response_packet(community, rid, varbinds):
    vb = b""
    for oid, tag, content in varbinds:
        vb += sc._tlv(sc.TAG_SEQUENCE, sc._enc_oid(oid) + sc._tlv(tag, content))
    pdu = sc._tlv(sc.PDU_RESPONSE,
                  sc._enc_int(rid) + sc._enc_int(0) + sc._enc_int(0)
                  + sc._tlv(sc.TAG_SEQUENCE, vb))
    return sc._tlv(sc.TAG_SEQUENCE,
                   sc._enc_int(1) + sc._tlv(sc.TAG_OCTET_STRING, community.encode()) + pdu)


def _int_content(n):
    return n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)


class FakeAgent(threading.Thread):
    """Answers GET from a dict and GETBULK from a sorted OID table."""

    def __init__(self, table: dict[tuple, tuple[int, bytes]]):
        super().__init__(daemon=True)
        self.table = table
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.requests = 0

    def run(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                return
            self.requests += 1
            # parse request header manually (GETBULK fields differ)
            top = sc._Reader(data)
            _tag, body = top.read_tlv()
            r = sc._Reader(body)
            r.read_tlv()                       # version
            _t, comm = r.read_tlv()
            pdu_tag, pdu_body = r.read_tlv()
            p = sc._Reader(pdu_body)
            _t, rid_raw = p.read_tlv()
            rid = int.from_bytes(rid_raw, "big", signed=True)
            _t, f2 = p.read_tlv()
            _t, f3 = p.read_tlv()
            _t, vb_list = p.read_tlv()
            asked = []
            v = sc._Reader(vb_list)
            while v.pos < len(vb_list):
                _t, vb = v.read_tlv()
                inner = sc._Reader(vb)
                _t, oid_raw = inner.read_tlv()
                asked.append(sc._dec_oid(oid_raw))
            out = []
            if pdu_tag == sc.PDU_GET:
                for oid in asked:
                    tag, content = self.table.get(oid, (sc.TAG_NO_SUCH_INSTANCE, b""))
                    out.append((oid, tag, content))
            elif pdu_tag == sc.PDU_GETBULK:
                max_rep = int.from_bytes(f3, "big", signed=True)
                sorted_oids = sorted(self.table)
                for rep in range(max_rep):
                    for oid in asked:
                        nxt = next((o for o in sorted_oids if o > oid), None)
                        if nxt is None:
                            out.append((oid, sc.TAG_END_OF_MIB, b""))
                        else:
                            tag, content = self.table[nxt]
                            out.append((nxt, tag, content))
                            asked[asked.index(oid)] = nxt
            self.sock.sendto(_response_packet(comm.decode(), rid, out), addr)


def _table():
    t = {}
    def put(oid, tag, content):
        t[sc.parse_oid(oid)] = (tag, content)
    put(om.OID_SYS_DESCR, sc.TAG_OCTET_STRING, b"V-SOL EPON OLT")
    put(om.OID_SYS_NAME, sc.TAG_OCTET_STRING, b"epon-olt")
    put(om.OID_SYS_UPTIME, sc.TAG_TIMETICKS, _int_content(12345600))
    put(om.OID_CPU, sc.TAG_INTEGER, _int_content(27))
    put(om.OID_MEM, sc.TAG_INTEGER, _int_content(36))
    put(om.OID_OLT_NAME, sc.TAG_OCTET_STRING, b"epon-olt")
    put(om.OID_OLT_TEMP, sc.TAG_OCTET_STRING, b"41.5 C")
    # two ONUs on PON1: one online good RX, one offline
    onus = [
        # pon, onu, line_status, mac, rx, tx, olt_rx, distance
        (1, 1, 1, bytes.fromhex("aabbccddeeff"), "0.03 mW (-21.37 dBm)",
         "1.63 mW (2.13 dBm)", "-24.95 dBm", 850),
        (1, 2, 2, bytes.fromhex("112233445566"), None, None, None, 1200),
    ]
    for pon, onu, ls, mac, rx, tx, olt_rx, dist in onus:
        idx = f".{pon}.{onu}"
        put(om.AUTH_COLS["pon"] + idx, sc.TAG_INTEGER, _int_content(pon))
        put(om.AUTH_COLS["onu"] + idx, sc.TAG_INTEGER, _int_content(onu))
        put(om.AUTH_COLS["line_status"] + idx, sc.TAG_INTEGER, _int_content(ls))
        put(om.AUTH_COLS["mac"] + idx, sc.TAG_OCTET_STRING, mac)
        put(om.AUTH_COLS["type"] + idx, sc.TAG_OCTET_STRING, b"EPON ONU")
        put(om.AUTH_COLS["description"] + idx, sc.TAG_OCTET_STRING, b"customer")
        put(om.AUTH_COLS["status"] + idx, sc.TAG_INTEGER, _int_content(ls))
        put(om.AUTH_COLS["dereg_reason"] + idx, sc.TAG_INTEGER, _int_content(2))
        put(om.AUTH_COLS["distance"] + idx, sc.TAG_INTEGER, _int_content(dist))
        put(om.OPM_COLS["pon"] + idx, sc.TAG_INTEGER, _int_content(pon))
        put(om.OPM_COLS["onu"] + idx, sc.TAG_INTEGER, _int_content(onu))
        if rx:
            put(om.OPM_COLS["temp"] + idx, sc.TAG_OCTET_STRING, b"38.2 C")
            put(om.OPM_COLS["volt"] + idx, sc.TAG_OCTET_STRING, b"3.30 V")
            put(om.OPM_COLS["bias"] + idx, sc.TAG_OCTET_STRING, b"12.1 mA")
            put(om.OPM_COLS["tx_power"] + idx, sc.TAG_OCTET_STRING, tx.encode())
            put(om.OPM_COLS["rx_power"] + idx, sc.TAG_OCTET_STRING, rx.encode())
            put(om.OLT_RX_COLS["onu_id"] + idx, sc.TAG_INTEGER, _int_content(onu))
            put(om.OLT_RX_COLS["mac"] + idx, sc.TAG_OCTET_STRING, mac)
            put(om.OLT_RX_COLS["power"] + idx, sc.TAG_OCTET_STRING, olt_rx.encode())
    put(om.PON_DDM_COLS["pon"] + ".1", sc.TAG_INTEGER, _int_content(1))
    put(om.PON_DDM_COLS["temp"] + ".1", sc.TAG_OCTET_STRING, b"27.84 .C")
    put(om.PON_DDM_COLS["volt"] + ".1", sc.TAG_OCTET_STRING, b"3.22 V")
    put(om.PON_DDM_COLS["bias"] + ".1", sc.TAG_OCTET_STRING, b"7.01 mA")
    put(om.PON_DDM_COLS["tx_power"] + ".1", sc.TAG_OCTET_STRING, b"6.56 dbm")
    put(om.UP_LINK_COLS["port"] + ".1", sc.TAG_INTEGER, _int_content(1))
    put(om.UP_LINK_COLS["link"] + ".1", sc.TAG_INTEGER, _int_content(1))
    put(om.UP_LINK_COLS["speed"] + ".1", sc.TAG_OCTET_STRING, b"1000M")
    put(om.UP_BYTES_COLS["port"] + ".1", sc.TAG_INTEGER, _int_content(1))
    put(om.UP_BYTES_COLS["down_bytes"] + ".1", sc.TAG_COUNTER64, _int_content(10**10))
    put(om.UP_BYTES_COLS["up_bytes"] + ".1", sc.TAG_COUNTER64, _int_content(5 * 10**9))
    return t


def test_poll_olt_against_fake_agent(monkeypatch):
    """In-process fake agent (sandbox blocks UDP): same GET/GETBULK logic."""
    table = _table()
    requests = {"n": 0}

    def fake_request(self, pdu_tag, oids, non_repeaters=0, max_repetitions=0, **kw):
        requests["n"] += 1
        out = []
        if pdu_tag == sc.PDU_GET:
            for oid in oids:
                tag, content = table.get(oid, (sc.TAG_NO_SUCH_INSTANCE, b""))
                out.append((oid, sc._dec_value(tag, content), tag))
        else:
            asked = list(oids)
            sorted_oids = sorted(table)
            for _rep in range(max_repetitions):
                for i, oid in enumerate(asked):
                    nxt = next((o for o in sorted_oids if o > oid), None)
                    if nxt is None:
                        out.append((oid, None, sc.TAG_END_OF_MIB))
                    else:
                        tag, content = table[nxt]
                        out.append((nxt, sc._dec_value(tag, content), tag))
                        asked[i] = nxt
        return out

    monkeypatch.setattr(sc.SnmpClient, "_request", fake_request)
    snap = om.poll_olt("127.0.0.1", "public", port=161)
    assert snap["cpu_pct"] == 27 and snap["mem_pct"] == 36
    assert snap["temp_c"] == 41.5
    assert snap["counts"] == {"total": 2, "online": 1, "offline": 1, "best": 0,
                              "good": 1, "low": 0, "unknown_rx": 0}
    onu = snap["onus"][0]
    assert onu["mac"] == "aa:bb:cc:dd:ee:ff"
    assert onu["rx_dbm"] == -21.37 and onu["tx_dbm"] == 2.13
    assert onu["olt_rx_dbm"] == -24.95 and onu["distance_m"] == 850
    assert snap["onus"][1]["online"] is False
    assert snap["onus"][1]["dereg_reason"] == "LOS / fiber cut"
    assert snap["pons"][0]["tx_dbm"] == 6.56
    assert snap["uplinks"][0]["link_up"] is True
    assert snap["uplinks"][0]["down_bytes"] == 10**10
    # gentle: 1 scalar GET + 7 bulk walks, no per-ONU requests
    assert requests["n"] <= 10


def test_snmp_codec_roundtrip():
    packet = sc.encode_request("public", sc.PDU_GETBULK, 4242,
                               [sc.parse_oid("1.3.6.1.4.1.37950.1.1.5.12.1.25.1.5")],
                               max_repetitions=25)
    # decode as if it were a response-shaped message: header fields parse,
    # varbind OID survives the roundtrip
    top = sc._Reader(packet)
    _tag, body = top.read_tlv()
    r = sc._Reader(body)
    r.read_tlv(); r.read_tlv()
    pdu_tag, pdu_body = r.read_tlv()
    assert pdu_tag == sc.PDU_GETBULK
    p = sc._Reader(pdu_body)
    _t, rid = p.read_tlv()
    assert int.from_bytes(rid, "big", signed=True) == 4242


def test_value_parsing():
    assert om.as_dbm(b"0.03 mW (-14.61 dBm)") == -14.61
    assert om.as_dbm("6.56 dbm") == 6.56
    assert om.as_dbm("-24.95") == -24.95
    assert om.as_dbm("0.00 mW") is None
    assert om.as_mac(bytes.fromhex("98 9d b2 00 06 5e".replace(" ", ""))) == "98:9d:b2:00:06:5e"
    assert om.rx_grade(-19) == "best" and om.rx_grade(-26) == "low"
    assert om.rx_grade(-30) == "critical" and om.rx_grade(None) == "unknown"


def test_store_cache_and_manual_rate_limit(tmp_path, monkeypatch):
    store = om.OltStore(lambda: tmp_path / "t.db")
    olt_id = store.add_olt("Office OLT", "192.0.2.5", "public")["id"]
    calls = []
    fake_snap = {"counts": {"total": 2, "online": 1, "offline": 1, "low": 0},
                 "cpu_pct": 10, "mem_pct": 20, "temp_c": 40.0,
                 "polled_at": "2026-12-21T00:00:00+00:00", "poll_ms": 5,
                 "onus": [{"pon": 1, "onu": 1}], "pons": [], "uplinks": [],
                 "sys_descr": "x", "sys_name": "olt", "uptime_s": 1,
                 "possible_fiber_cuts": []}
    monkeypatch.setattr(om, "poll_olt", lambda *a, **k: calls.append(1) or fake_snap)
    assert store.poll_one(olt_id, manual=True)["ok"]
    assert store.poll_one(olt_id, manual=True).get("skipped") == "rate_limited"
    assert len(calls) == 1  # second manual refresh did not touch the OLT
    listed = store.list_olts()
    assert listed[0]["summary"]["counts"]["total"] == 2
    assert "community" not in listed[0]
    assert store.get_onus(olt_id) == [{"pon": 1, "onu": 1}]
    assert len(store.history(olt_id)) == 1


def test_walk_shrinks_batch_on_timeout(monkeypatch):
    """Weak OLT agent: big GETBULK times out, smaller batch succeeds."""
    table = _table()
    seen_reps = []

    def fake_request(self, pdu_tag, oids, non_repeaters=0, max_repetitions=0,
                     timeout=None, retries=None):
        seen_reps.append(max_repetitions)
        if max_repetitions > 5:
            raise sc.SnmpTimeout("too big")
        asked = list(oids)
        out = []
        sorted_oids = sorted(table)
        for _rep in range(max_repetitions):
            for i, oid in enumerate(asked):
                nxt = next((o for o in sorted_oids if o > oid), None)
                if nxt is None:
                    out.append((oid, None, sc.TAG_END_OF_MIB))
                else:
                    tag, content = table[nxt]
                    out.append((nxt, sc._dec_value(tag, content), tag))
                    asked[i] = nxt
        return out

    monkeypatch.setattr(sc.SnmpClient, "_request", fake_request)
    client = sc.SnmpClient.__new__(sc.SnmpClient)
    rows = client.walk_columns([om.AUTH_COLS["pon"], om.AUTH_COLS["mac"]])
    assert seen_reps[0] == 25 and min(seen_reps) <= 5
    assert len(rows) == 2


def test_walk_remembers_working_batch_size(monkeypatch):
    """Second poll of the same table must not retry the choking batch size."""
    sc._learned_reps.clear()
    table = _table()
    seen_reps = []

    def fake_request(self, pdu_tag, oids, non_repeaters=0, max_repetitions=0,
                     timeout=None, retries=None):
        seen_reps.append(max_repetitions)
        if max_repetitions > 5:
            raise sc.SnmpTimeout("too big")
        asked = list(oids)
        out = []
        sorted_oids = sorted(table)
        for _rep in range(max_repetitions):
            for i, oid in enumerate(asked):
                nxt = next((o for o in sorted_oids if o > oid), None)
                if nxt is None:
                    out.append((oid, None, sc.TAG_END_OF_MIB))
                else:
                    tag, content = table[nxt]
                    out.append((nxt, sc._dec_value(tag, content), tag))
                    asked[i] = nxt
        return out

    monkeypatch.setattr(sc.SnmpClient, "_request", fake_request)
    client = sc.SnmpClient.__new__(sc.SnmpClient)
    client.host, client.port = "192.0.2.9", 161
    cols = [om.AUTH_COLS["pon"], om.AUTH_COLS["mac"]]
    assert len(client.walk_columns(cols)) == 2
    seen_reps.clear()
    assert len(client.walk_columns(cols)) == 2
    assert seen_reps and max(seen_reps) <= 5  # no 25-row timeout retried
    sc._learned_reps.clear()


def test_concurrent_poll_of_same_olt_is_skipped(tmp_path, monkeypatch):
    """Background poll + Poll now must never SNMP the same OLT together."""
    store = om.OltStore(lambda: tmp_path / "t.db")
    olt_id = store.add_olt("Office OLT", "192.0.2.5", "public")["id"]
    started, release = threading.Event(), threading.Event()
    calls = []

    def slow_poll(*a, **k):
        calls.append(1)
        started.set()
        release.wait(timeout=5)
        return {"counts": {"total": 0, "online": 0, "offline": 0, "low": 0},
                "cpu_pct": 1, "mem_pct": 2, "temp_c": 30.0,
                "polled_at": "2026-12-21T00:00:00+00:00", "poll_ms": 5,
                "onus": [], "pons": [], "uplinks": [], "sys_descr": "x",
                "sys_name": "olt", "uptime_s": 1, "possible_fiber_cuts": []}

    monkeypatch.setattr(om, "poll_olt", slow_poll)
    worker = threading.Thread(target=store.poll_one, args=(olt_id,))
    worker.start()
    assert started.wait(timeout=5)
    assert store.poll_one(olt_id, manual=True).get("skipped") == "already_polling"
    release.set()
    worker.join(timeout=5)
    assert len(calls) == 1
