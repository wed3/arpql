import ipaddress
import struct


def frame(*, sha="02:00:00:00:00:01", spa="192.0.2.1",
          tha="00:00:00:00:00:00", tpa="192.0.2.2",
          eth_dst="ff:ff:ff:ff:ff:ff", eth_src=None,
          opcode=1, htype=1, ptype=0x0800, hlen=6, plen=4,
          ethertype=0x0806, pad=True):
    def mac(value):
        return bytes.fromhex(value.replace(":",""))
    def ip(value):
        return ipaddress.IPv4Address(value).packed
    raw = mac(eth_dst)+mac(eth_src or sha)+struct.pack("!H",ethertype)
    raw += struct.pack("!HHBBH",htype,ptype,hlen,plen,opcode)
    raw += mac(sha)+ip(spa)+mac(tha)+ip(tpa)
    return raw.ljust(60,b"\0") if pad else raw
