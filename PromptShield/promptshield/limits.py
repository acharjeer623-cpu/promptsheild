"""Single-process admission control for expensive authenticated operations."""
from collections import deque
from threading import Lock
import time
from fastapi import HTTPException

class WorkLimiter:
    def __init__(self, concurrency=4, per_minute=60):
        self.concurrency=concurrency
        self.per_minute=per_minute
        self.active=0
        self.starts=deque()
        self.lock=Lock()

    def acquire(self):
        with self.lock:
            now=time.monotonic()
            while self.starts and self.starts[0]<=now-60: self.starts.popleft()
            if self.active>=self.concurrency or len(self.starts)>=self.per_minute:
                raise HTTPException(429,'Expensive request limit reached; retry later',headers={'Retry-After':'60'})
            self.starts.append(now)
            self.active+=1

    def release(self):
        with self.lock: self.active-=1

limiter=WorkLimiter()

async def heavy_work():
    limiter.acquire()
    try: yield
    finally: limiter.release()
