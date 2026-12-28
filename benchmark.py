import argparse
import platform
import sqlite3
import time

from arpql import Engine
from frame import frame


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("-n",type=int,default=10000)
    args=parser.parse_args()
    if args.n<1:
        parser.error("count must be positive")
    raw=frame()
    engine=Engine()
    try:
        for _ in range(100):
            engine.step("frame",packet=raw,now=1)
        start=time.perf_counter()
        for _ in range(args.n):
            if engine.step("frame",packet=raw,now=1)[0]!="reply":
                raise RuntimeError("request ignored")
        elapsed=time.perf_counter()-start
    finally:
        engine.close()
    print(f"SQLite {sqlite3.sqlite_version} / {platform.machine()}")
    print(f"Ethernet frame size: {len(raw)} bytes")
    print(f"{args.n:,} requests in {elapsed:.3f}s")
    print(f"{args.n/elapsed:,.0f} replies/sec; {elapsed/args.n*1e6:,.1f} us/reply")
    print("In-process, single-threaded, no TAP overhead")


if __name__=="__main__":
    main()
