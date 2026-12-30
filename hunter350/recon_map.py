"""Persistent privacy-minimal map of browser-observed endpoint relationships."""
from __future__ import annotations
import hashlib, re, sqlite3
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from .research_knowledge import default_database_path
_SAFE = {"api","v1","v2","v3","graphql","gql","rest","auth","oauth","users","user","accounts","account","admin","orders","order","products","product","files","file","upload","download","search","payments","payment","webhooks","webhook","settings","profile","teams","team","projects","project"}
def _route(value):
    try:
        p=urlsplit(str(value or ""))
        if p.scheme not in {"http","https"} or not p.hostname or p.username or p.password: return ("","","")
        host=p.hostname.lower().rstrip(".")
        if p.port not in (None,80,443): host += ":"+str(p.port)
        parts=[]
        for part in (p.path or "/").split("/"):
            if not part: continue
            v=part.lower()
            if v in _SAFE or re.fullmatch(r"v[0-9]{1,3}",v): parts.append(v)
            elif re.fullmatch(r"[0-9]{1,18}",v): parts.append("{id}")
            elif re.fullmatch(r"[a-f0-9]{8}-[a-f0-9-]{20,}",v): parts.append("{uuid}")
            else: parts.append("{segment}")
        path="/"+"/".join(parts) if parts else "/"
        fp=hashlib.sha256((p.scheme.lower()+"|"+host+"|"+path).encode()).hexdigest()
        return (fp,host,path)
    except (TypeError,ValueError): return ("","","")
def _db_path(): return default_database_path()
def record_browser_observations(program,page_url,endpoints):
    """Record page→endpoint edges after browser.py has enforced current scope."""
    program=re.sub(r"[^A-Za-z0-9_.-]","",str(program or ""))[:100]
    page_fp,page_host,page_path=_route(page_url)
    if not program or not page_fp: return 0
    db=_db_path()
    try:
        db.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        con=sqlite3.connect(str(db),timeout=10)
        try:
            con.execute("PRAGMA busy_timeout=10000")
            con.executescript("""CREATE TABLE IF NOT EXISTS recon_nodes(program TEXT NOT NULL,fingerprint TEXT NOT NULL,host TEXT NOT NULL,path_template TEXT NOT NULL,provenance TEXT NOT NULL,first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,observations INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(program,fingerprint)); CREATE TABLE IF NOT EXISTS recon_edges(program TEXT NOT NULL,source_fingerprint TEXT NOT NULL,target_fingerprint TEXT NOT NULL,relation TEXT NOT NULL,provenance TEXT NOT NULL,first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,observations INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(program,source_fingerprint,target_fingerprint,relation)); CREATE INDEX IF NOT EXISTS idx_recon_nodes_program_host ON recon_nodes(program,host); CREATE INDEX IF NOT EXISTS idx_recon_edges_program ON recon_edges(program,last_seen);""")
            now=datetime.now(UTC).isoformat()
            def node(fp,host,path,source):
                con.execute("""INSERT INTO recon_nodes VALUES(?,?,?,?,?,?,?,1) ON CONFLICT(program,fingerprint) DO UPDATE SET last_seen=excluded.last_seen,observations=recon_nodes.observations+1,provenance=CASE WHEN instr(recon_nodes.provenance,excluded.provenance)=0 THEN substr(recon_nodes.provenance||","||excluded.provenance,1,160) ELSE recon_nodes.provenance END""",(program,fp,host,path,source[:80],now,now))
            node(page_fp,page_host,page_path,"browser_page")
            count=0
            for row in (endpoints or [])[:120]:
                if not isinstance(row,dict): continue
                fp,host,path=_route(row.get("url"))
                if not fp: continue
                source=str(row.get("source") or "browser_observed")[:80]
                node(fp,host,path,source)
                relation="same_host_request" if host==page_host else "cross_host_request"
                con.execute("""INSERT INTO recon_edges VALUES(?,?,?,?,?,?,?,1) ON CONFLICT(program,source_fingerprint,target_fingerprint,relation) DO UPDATE SET last_seen=excluded.last_seen,observations=recon_edges.observations+1""",(program,page_fp,fp,relation,source,now,now))
                count+=1
            # Keep persistent growth bounded on the 512-MiB worker.
            con.execute("DELETE FROM recon_edges WHERE rowid IN (SELECT rowid FROM recon_edges WHERE program=? ORDER BY last_seen DESC LIMIT -1 OFFSET 20000)",(program,))
            con.execute("DELETE FROM recon_nodes WHERE rowid IN (SELECT rowid FROM recon_nodes WHERE program=? ORDER BY last_seen DESC LIMIT -1 OFFSET 10000)",(program,))
            con.commit()
            return count
        finally: con.close()
    except (OSError,sqlite3.Error): return 0
def recon_map_snapshot(program,limit=200):
    """Return bounded route templates, fingerprints and discovery provenance."""
    program=re.sub(r"[^A-Za-z0-9_.-]","",str(program or ""))[:100]
    if not program: return {"status":"INVALID_PROGRAM","nodes":[],"edges":[]}
    limit=max(1,min(int(limit),500)); db=_db_path()
    if not db.exists(): return {"status":"EMPTY","nodes":[],"edges":[]}
    try:
        con=sqlite3.connect(str(db),timeout=10); con.row_factory=sqlite3.Row
        try:
            nodes=[dict(x) for x in con.execute("SELECT fingerprint,host,path_template,provenance,first_seen,last_seen,observations FROM recon_nodes WHERE program=? ORDER BY last_seen DESC LIMIT ?",(program,limit))]
            edges=[dict(x) for x in con.execute("SELECT source_fingerprint,target_fingerprint,relation,provenance,first_seen,last_seen,observations FROM recon_edges WHERE program=? ORDER BY last_seen DESC LIMIT ?",(program,limit*2))]
            return {"status":"OK","nodes":nodes,"edges":edges}
        finally: con.close()
    except sqlite3.Error: return {"status":"UNAVAILABLE","nodes":[],"edges":[]}