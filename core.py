"""Independent local encrypted job workspace."""
import csv, io, json, os, re, sqlite3, uuid, hashlib, urllib.request, urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

STAGES = ("Saved", "Applied", "Replied", "Interview", "Offer", "Closed")
FIELDS = ("title","company","url","location","description","stage","next_action","due","notes")
def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def clean(v, n=30000): return str(v or "").strip()[:n]

def safe_url(v):
    v = clean(v, 2000)
    p = urllib.parse.urlsplit(v)
    if v and (p.scheme not in ("https","http") or not p.hostname or p.username or p.password or any(ord(c)<32 for c in v)):
        raise ValueError("Invalid job URL.")
    return v

class Vault:
    def __init__(self, path, password):
        if len(password)<12: raise ValueError("Passphrase needs at least 12 characters.")
        path=Path(path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            try:
                fd=os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
                os.close(fd)
            except FileExistsError: pass
        if os.name!="nt": os.chmod(path,0o600)
        self.db=sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY,v BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY,payload BLOB NOT NULL)")
        row=self.db.execute("SELECT v FROM meta WHERE k='salt'").fetchone()
        salt=row[0] if row else os.urandom(16)
        self.aes=AESGCM(hashlib.scrypt(password.encode(),salt=salt,n=2**15,r=8,p=1,maxmem=128*1024*1024,dklen=32))
        if row:
            try:
                check=self.db.execute("SELECT v FROM meta WHERE k='check'").fetchone()
                if not check or self._open("check",check[0])!={"version":1}: raise ValueError("Damaged vault.")
            except (InvalidTag,ValueError):
                self.db.close()
                raise ValueError("Incorrect passphrase or damaged vault.") from None
        else:
            with self.db:
                self.db.executemany("INSERT INTO meta VALUES (?,?)",[("salt",salt),("check",self._seal("check",{"version":1}))])
    def _seal(self,id,obj):
        nonce=os.urandom(12)
        return nonce+self.aes.encrypt(nonce,json.dumps(obj,ensure_ascii=False).encode(),id.encode())
    def _open(self,id,data):
        return json.loads(self.aes.decrypt(data[:12],data[12:],id.encode()))
    def put(self,id,obj):
        with self.db:
            self.db.execute("INSERT INTO records VALUES (?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",(id,self._seal(id,obj)))
    def get(self,id):
        row=self.db.execute("SELECT payload FROM records WHERE id=?",(id,)).fetchone()
        return self._open(id,row[0]) if row else None
    def jobs(self):
        return sorted((self._open(i,p) for i,p in self.db.execute("SELECT id,payload FROM records")),key=lambda r:r["updated"],reverse=True)
    def close(self): self.db.close()
    def add(self,data,source="manual"):
        title,company=clean(data.get("title"),300),clean(data.get("company"),300)
        if not title or not company: raise ValueError("Title and company required.")
        url=safe_url(data.get("url"))
        ext=clean(data.get("external_id"),300)
        stage=data.get("stage") or "Saved"
        if stage not in STAGES: raise ValueError("Invalid stage.")
        for j in self.jobs():
            if (ext and ext==j.get("external_id")) or (url and url==j["url"]): return j,False
        j={k:clean(data.get(k)) for k in FIELDS}
        j.update(id=uuid.uuid4().hex,title=title,company=company,url=url,stage=stage,external_id=ext,source=source,created=now(),updated=now(),history=[{"at":now(),"from":None,"to":stage}],messages=[])
        self.put(j["id"],j)
        return j,True
    def update(self,id,data):
        j=self.get(id)
        if not j: raise ValueError("Job not found.")
        stage=data.get("stage",j["stage"])
        if stage not in STAGES: raise ValueError("Invalid stage.")
        due=clean(data.get("due",j["due"]),40)
        if due: datetime.fromisoformat(due)
        if stage!=j["stage"]: j["history"].append({"at":now(),"from":j["stage"],"to":stage})
        j.update(stage=stage,due=due,next_action=clean(data.get("next_action",j["next_action"]),1000),notes=clean(data.get("notes",j["notes"])),updated=now())
        self.put(id,j)
        return j
    def message(self,id,subject,body):
        j=self.get(id)
        if not j: raise ValueError("Job not found.")
        subject,body=clean(subject,500),clean(body)
        if not subject and not body: raise ValueError("Enter a message.")
        suggestion=classify(subject+"\n"+body)
        j["messages"].append({"at":now(),"subject":subject,"body":body,"suggestion":suggestion})
        j["updated"]=now()
        self.put(id,j)
        return suggestion
    def csv_export(self):
        out=io.StringIO()
        writer=csv.DictWriter(out,fieldnames=FIELDS)
        writer.writeheader()
        for j in self.jobs():
            writer.writerow({k:("'"+j[k] if j[k].lstrip().startswith(("=","+","-","@")) else j[k]) for k in FIELDS})
        return out.getvalue()

def classify(text):
    patterns={"Closed":r"not (?:moving|proceeding|selected)|unfortunately|other candidates|position has been filled",
              "Offer":r"offer of employment|pleased to offer|extend (?:an|you an) offer",
              "Interview":r"schedule (?:an? |your )?interview|invite you (?:to|for) an interview|interview invitation",
              "Replied":r"thank you for applying|received your application|could you|please confirm"}
    hits=[k for k,p in patterns.items() if re.search(p,text.lower())]
    return hits[0] if len(hits)==1 else "Review manually"

def followup(job):
    return f"Hello,\n\nI’m following up on the {job['title']} opportunity at {job['company']}. I remain interested and would appreciate any update on the hiring process.\n\nThank you,\n[Your name]"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def get_json(url):
    req=urllib.request.Request(url,headers={"User-Agent":"CareerOS/0.1","Accept":"application/json"})
    with urllib.request.build_opener(NoRedirect).open(req,timeout=15) as r:
        raw=r.read(12_000_001)
        if len(raw)>12_000_000: raise ValueError("Job board response too large.")
        return json.loads(raw)

def html_text(value):
    from html.parser import HTMLParser
    class Parser(HTMLParser):
        def __init__(self): super().__init__(); self.parts=[]
        def handle_data(self,data): self.parts.append(data)
    p=Parser()
    p.feed(str(value or ""))
    return " ".join(p.parts)[:30000]

def discover(provider,board,company,query="",fetch=get_json):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}",board): raise ValueError("Enter the employer board slug, not a URL.")
    company=clean(company,300) or board
    if provider=="greenhouse":
        rows=fetch(f"https://boards-api.greenhouse.io/v1/boards/{board}/jobs?content=true")["jobs"]
        def convert(r): return dict(title=r["title"],company=company,url=r["absolute_url"],location=(r.get("location") or {}).get("name",""),description=html_text(r.get("content","")),external_id=f'greenhouse:{board}:{r["id"]}')
    elif provider=="lever":
        rows=fetch(f"https://api.lever.co/v0/postings/{board}?mode=json")
        def convert(r): return dict(title=r["text"],company=company,url=r["hostedUrl"],location=(r.get("categories") or {}).get("location",""),description=r.get("descriptionPlain") or html_text(r.get("description","")),external_id=f'lever:{board}:{r["id"]}')
    else: raise ValueError("Unsupported source.")
    if not isinstance(rows,list): raise ValueError("Unexpected provider response.")
    jobs=[]
    for r in rows[:5000]:
        j=convert(r)
        if not query or query.casefold() in j["title"].casefold(): jobs.append(j)
    return jobs
