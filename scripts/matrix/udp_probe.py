#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨内核原生 UDP 互操作探测（SOCKS5 UDP ASSOCIATE → 本地 UDP echo）。

用法:
  python3 udp_probe.py --socks 127.0.0.1:17880 [--echo-port 18998]

验证多包、不同包长（12B / 512B / 1350B）及回包源地址校验。
"""
import argparse
import os
import socket
import struct
import threading
import time


def start_udp_echo(bind_host: str = "127.0.0.1", port: int = 0):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind((bind_host, port))
    bound_port = srv.getsockname()[1]

    def loop():
        while True:
            try:
                data, addr = srv.recvfrom(65535)
                srv.sendto(b"echo:" + data, addr)
            except OSError:
                break

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv, bound_port


def socks5_udp_associate(socks_host: str, socks_port: int, timeout: float = 5.0):
    ctrl = socket.create_connection((socks_host, socks_port), timeout=timeout)
    ctrl.settimeout(timeout)
    ctrl.sendall(b"\x05\x01\x00")
    ver, method = ctrl.recv(2)
    if ver != 5 or method != 0:
        raise RuntimeError(f"SOCKS5 handshake failed: ver={ver} method={method}")

    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    hdr = ctrl.recv(4)
    if len(hdr) < 4 or hdr[1] != 0:
        raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {hdr!r}")
    atyp = hdr[3]
    if atyp == 1:
        addr = socket.inet_ntoa(ctrl.recv(4))
        port = struct.unpack("!H", ctrl.recv(2))[0]
    elif atyp == 3:
        ln = ctrl.recv(1)[0]
        addr = ctrl.recv(ln).decode()
        port = struct.unpack("!H", ctrl.recv(2))[0]
    elif atyp == 4:
        addr = socket.inet_ntop(socket.AF_INET6, ctrl.recv(16))
        port = struct.unpack("!H", ctrl.recv(2))[0]
    else:
        raise RuntimeError(f"Unsupported ATYP={atyp}")

    if addr in ("0.0.0.0", "::"):
        addr = socks_host
    return ctrl, (addr, port)


def pack_socks_udp(dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    return b"\x00\x00\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", dst_port) + payload


def unpack_socks_udp(pkt: bytes):
    if len(pkt) < 10 or pkt[2] != 0:
        raise RuntimeError(f"Invalid SOCKS5 UDP header: {pkt[:10]!r}")
    atyp = pkt[3]
    if atyp == 1:
        src_ip = socket.inet_ntoa(pkt[4:8])
        src_port = struct.unpack("!H", pkt[8:10])[0]
        return (src_ip, src_port), pkt[10:]
    if atyp == 4:
        src_ip = socket.inet_ntop(socket.AF_INET6, pkt[4:20])
        src_port = struct.unpack("!H", pkt[20:22])[0]
        return (src_ip, src_port), pkt[22:]
    raise RuntimeError(f"Unsupported reply ATYP={atyp}")


def run_probe(socks_addr: str, echo_port: int, timeout: float):
    host, port_s = socks_addr.rsplit(":", 1)
    socks_port = int(port_s)
    srv, bound_port = start_udp_echo("127.0.0.1", echo_port)
    try:
        ctrl, relay = socks5_udp_associate(host, socks_port, timeout=timeout)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        try:
            payloads = [
                b"hello-udp-12",
                os.urandom(512),
                b"B" * 1350,
            ]
            for idx, p in enumerate(payloads):
                pkt = pack_socks_udp("127.0.0.1", bound_port, p)
                udp.sendto(pkt, relay)
                raw, _ = udp.recvfrom(65535)
                src, data = unpack_socks_udp(raw)
                expected = b"echo:" + p
                if data != expected:
                    raise RuntimeError(f"pkt#{idx} payload mismatch: got {len(data)}B, want {len(expected)}B")
                if src != ("127.0.0.1", bound_port):
                    raise RuntimeError(f"pkt#{idx} src mismatch: got {src}, want ('127.0.0.1', {bound_port})")
        finally:
            udp.close()
            ctrl.close()
    finally:
        srv.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socks", required=True)
    ap.add_argument("--echo-port", type=int, default=0)
    ap.add_argument("--timeout", type=float, default=5.0)
    args = ap.parse_args()
    run_probe(args.socks, args.echo_port, args.timeout)
    print(f"UDP probe OK via {args.socks}")


if __name__ == "__main__":
    main()
