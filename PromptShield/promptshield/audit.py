"""Minimal SQLite metadata audit; deliberately never stores prompt/response bodies."""
import sqlite3, os, json
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone

def connect():
    p=Path(os.getenv('PS_DB','data/audit.sqlite3'))
    p.parent.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(p,timeout=5)
    c.row_factory=sqlite3.Row
    try: c.execute('CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts TEXT, request_id TEXT, source TEXT, decision TEXT, score INTEGER, rules TEXT, latency_ms REAL)')
    except BaseException:
        c.close()
        raise
    return c

def record(request_id, result, latency_ms):
    with closing(connect()) as c, c:
        c.execute('INSERT INTO events(ts,request_id,source,decision,score,rules,latency_ms) VALUES(?,?,?,?,?,?,?)', (datetime.now(timezone.utc).isoformat(),request_id,result['source'],result['decision'],result['score'],json.dumps([f['id'] for f in result['findings']]),round(latency_ms,3)))
        c.execute('DELETE FROM events WHERE id <= (SELECT coalesce(max(id),0)-10000 FROM events)')

def stats():
    with closing(connect()) as c, c:
        c.execute('BEGIN')
        counts={r['decision']:r['n'] for r in c.execute('SELECT decision,count(*) n FROM events GROUP BY decision')}
        recent=[dict(r) for r in c.execute('SELECT * FROM events ORDER BY id DESC LIMIT 50')]
        for r in recent:
            r['rules']=json.loads(r['rules'])
            if (not isinstance(r['rules'],list) or any(not isinstance(v,str) for v in r['rules'])
                or r['decision'] not in ('allow','review','block')
                or not isinstance(r['score'],int) or not 0 <= r['score'] <= 100
                or not isinstance(r['ts'],str) or not isinstance(r['request_id'],str)
                or r['source'] not in ('user','context','output')):
                raise ValueError('Invalid audit record')
        if set(counts)-{'allow','review','block'}: raise ValueError('Invalid audit decision')
        avg=c.execute('SELECT coalesce(avg(latency_ms),0) FROM events').fetchone()[0]
    return {'total':sum(counts.values()),'allow':counts.get('allow',0),'review':counts.get('review',0),'block':counts.get('block',0),'avg_scan_ms':round(avg,3),'events':recent}
