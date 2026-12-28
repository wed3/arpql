import argparse
import fcntl
import ipaddress
import json
import os
import selectors
import sqlite3
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000


def mac_text(mac):
    return ":".join(f"{b:02x}" for b in mac)


class Engine:
    def __init__(self, address="192.0.2.2", mac="02:00:00:00:00:02",
                 cache_ttl=60, pending_ttl=5):
        if sqlite3.sqlite_version_info < (3, 38, 0):
            raise RuntimeError("SQLite 3.38 or newer is required")
        self.address = ipaddress.IPv4Address(address).packed
        self.mac = bytes.fromhex(mac.replace(":",""))
        if len(self.mac) != 6 or self.mac == bytes(6) or self.mac[0]&1:
            raise ValueError("MAC must be a nonzero unicast address")
        if cache_ttl<1 or pending_ttl<1:
            raise ValueError("timeouts must be positive")
        self.cache_ttl = cache_ttl
        self.pending_ttl = pending_ttl
        self.query = (ROOT / "arp.sql").read_text()
        self.state = '{"cache":{},"pending":{}}'
        self.db = sqlite3.connect(":memory:")
        self.db.execute("PRAGMA query_only=ON")

    def step(self, event, packet=None, target=None, now=None):
        row = self.db.execute(self.query, {
            "event": event,
            "packet": packet,
            "target": target,
            "address": self.address,
            "mac": self.mac,
            "state": self.state,
            "now": int(time.monotonic()) if now is None else now,
            "cache_ttl": self.cache_ttl,
            "pending_ttl": self.pending_ttl,
        }).fetchone()
        action, self.state, wire, ip, mac = row
        return (
            action,
            bytes.fromhex(wire) if wire is not None else None,
            bytes.fromhex(ip) if ip is not None else None,
            bytes.fromhex(mac) if mac is not None else None,
        )

    def resolve(self, address, now=None):
        return self.step("resolve", target=ipaddress.IPv4Address(address).packed, now=now)

    def close(self):
        self.db.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", default="arpql")
    parser.add_argument("--address", default="192.0.2.2")
    parser.add_argument("--mac", default="02:00:00:00:00:02")
    parser.add_argument("--resolve", action="append", default=[])
    args = parser.parse_args()
    name = args.interface.encode()
    if not 1<=len(name)<=15:
        parser.error("invalid interface name")
    engine = Engine(args.address,args.mac)
    try:
        fd = os.open("/dev/net/tun",os.O_RDWR)
        try:
            fcntl.ioctl(fd,TUNSETIFF,struct.pack(
                "16sH22x",name,IFF_TAP|IFF_NO_PI
            ))

            def perform(result):
                action, frame, ip, mac = result
                if frame is not None:
                    if os.write(fd,frame)!=len(frame):
                        raise OSError("short TAP frame write")
                if action!="ignore":
                    ip_label = str(ipaddress.IPv4Address(ip)) if ip is not None else ""
                    mac_label = mac_text(mac) if mac is not None else ""
                    print(f"{action}: {ip_label} {mac_label}".rstrip(),flush=True)

            print(f"arpql listening on {args.interface} at {args.address} ({mac_text(engine.mac)})",flush=True)
            print("commands: resolve <ipv4>, cache, quit",flush=True)
            for address in args.resolve:
                perform(engine.resolve(address))
            with selectors.DefaultSelector() as selector:
                selector.register(fd,selectors.EVENT_READ,"tap")
                if sys.stdin.isatty():
                    selector.register(sys.stdin,selectors.EVENT_READ,"stdin")
                while True:
                    for key,_ in selector.select():
                        if key.data=="tap":
                            perform(engine.step("frame",packet=os.read(fd,65535)))
                        else:
                            line = sys.stdin.readline()
                            if not line:
                                selector.unregister(sys.stdin)
                                continue
                            parts = line.strip().split()
                            if not parts:
                                continue
                            if parts==["quit"]:
                                return
                            if parts==["cache"]:
                                engine.step("tick")
                                print(json.dumps(json.loads(engine.state),indent=2))
                            elif len(parts)==2 and parts[0]=="resolve":
                                try:
                                    perform(engine.resolve(parts[1]))
                                except ValueError as exc:
                                    print(exc)
                            else:
                                print("commands: resolve <ipv4>, cache, quit")
        finally:
            os.close(fd)
    except KeyboardInterrupt:
        pass
    finally:
        engine.close()


if __name__=="__main__":
    main()
