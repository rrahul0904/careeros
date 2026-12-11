"""Local browser interface. Start with python app.py."""
import argparse, getpass, secrets, hmac, html, urllib.parse, urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from core import Vault, STAGES, discover, followup

def esc(v): return html.escape(str(v or ""),quote=True)
CSS="""*{box-sizing:border-box}body{font:15px system-ui;color:#18233a;background:#f5f7fb;margin:0}header{background:#16243b;color:white;padding:18px 5%;display:flex;justify-content:space-between;align-items:center}header a{color:white}main{max-width:1200px;margin:auto;padding:24px}section,article{background:white;border:1px solid #dce2ec;border-radius:12px;padding:18px;margin-bottom:16px}h1,h2,h3{margin-top:0}h2{font-size:20px}label{display:block;margin:9px 0}input,textarea,select{display:block;width:100%;padding:9px;border:1px solid #aeb8c8;border-radius:6px;background:white;font:inherit}textarea{min-height:90px}button,.button{display:inline-block;background:#234d9d;color:white;border:0;border-radius:6px;padding:10px 15px;cursor:pointer;text-decoration:none;font:inherit}a{color:#234d9d}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}.pipeline{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px}.pipeline section{padding:12px}.job{border-bottom:1px solid #e0e5ee;padding:9px 0}.muted{color:#596579}pre{white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer}.notice{padding:12px;background:#e8eef9;border-radius:6px}"""
def field(name,label,value="",typ="text"):
    return f'<label>{esc(label)}<input name="{name}" type="{typ}" value="{esc(value)}"></label>'
def area(name,label,value=""):
    return f'<label>{esc(label)}<textarea name="{name}">{esc(value)}</textarea></label>'

def make_server(vault, port=8765):
    token=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def trusted_host(self):
            return self.headers.get("Host")==f"127.0.0.1:{self.server.server_port}"
        def authenticated(self):
            try:
                cookie=SimpleCookie(self.headers.get("Cookie",""))
                return hmac.compare_digest(cookie["careeros"].value,token)
            except (KeyError,ValueError): return False
        def send(self,code,body="",kind="text/html; charset=utf-8",extra=()):
            self.send_response(code)
            for k,v in [("Content-Type",kind),("Cache-Control","no-store"),("Referrer-Policy","no-referrer"),("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")]+list(extra):
                self.send_header(k,v)
            raw=body.encode("utf-8")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def redirect(self,path,cookie=None):
            extra=[("Location",path)]
            if cookie: extra.append(("Set-Cookie",cookie))
            self.send(303,extra=extra)
        def page(self,title,content,code=200):
            self.send(code,f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)} | CareerOS</title><style>{CSS}</style><header><strong>CareerOS / Private workspace</strong><a href="/">Dashboard</a></header><main><h1>{esc(title)}</h1>{content}</main></html>')
        def form(self,action,body,button):
            return f'<form method="post" action="{action}"><input type="hidden" name="csrf" value="{token}">{body}<button>{esc(button)}</button></form>'
        def do_GET(self):
            if not self.trusted_host(): return self.send(403,"Forbidden","text/plain")
            path=urllib.parse.urlsplit(self.path).path
            if hmac.compare_digest(path,"/unlock/"+token):
                return self.redirect("/",f"careeros={token}; HttpOnly; SameSite=Strict; Path=/")
            if not self.authenticated(): return self.send(403,"Open the startup URL printed in your terminal.","text/plain")
            if path=="/export":
                return self.send(200,vault.csv_export(),"text/csv; charset=utf-8",[("Content-Disposition",'attachment; filename="careeros-jobs.csv"')])
            if path.startswith("/job/"):
                j=vault.get(path.split("/")[-1])
                if not j: return self.page("Not found","",404)
                return self.detail(j)
            if path!="/": return self.page("Not found","",404)
            return self.dashboard()
        def dashboard(self):
            jobs=vault.jobs()
            columns=""
            for stage in STAGES:
                group=[j for j in jobs if j["stage"]==stage]
                cards="".join(f'<div class="job"><a href="/job/{j["id"]}">{esc(j["title"])}</a><div class="muted">{esc(j["company"])}</div></div>' for j in group)
                columns+=f'<section><h3>{stage} · {len(group)}</h3>{cards or "No jobs"}</section>'
            manual=field("title","Job title")+field("company","Company")+field("url","Job URL")+field("location","Location")+area("description","Job description")
            source='<label>Source<select name="provider"><option value="greenhouse">Greenhouse</option><option value="lever">Lever</option></select></label>'+field("board","Employer board slug")+field("company","Company display name")+field("query","Title contains")
            upcoming=sorted((j for j in jobs if j["due"] and j["stage"]!="Closed"),key=lambda j:j["due"])
            agenda="".join(f'<li><a href="/job/{j["id"]}">{esc(j["title"])}</a> — {esc(j["due"])} · {esc(j["next_action"])}</li>' for j in upcoming)
            self.page("Job search dashboard",f'<p class="muted">{len(jobs)} saved opportunities · No AI required · Data stays in your local vault</p><div class="pipeline">{columns}</div><section><h2>Upcoming actions</h2><ul>{agenda or "<li>No dated actions</li>"}</ul><a href="/export">Export jobs CSV (plaintext)</a></section><div class="grid"><section><h2>Add opportunity</h2>{self.form("/add",manual,"Save job")}</section><section><h2>Discover real jobs</h2><p>Fetch public employer postings. Preview and choose which to save.</p>{self.form("/discover",source,"Fetch jobs")}</section></div>')
        def detail(self,j):
            id=j["id"]
            stage='<label>Stage<select name="stage">'+"".join(f'<option {"selected" if s==j["stage"] else ""}>{s}</option>' for s in STAGES)+"</select></label>"
            edit=stage+field("next_action","Next action",j["next_action"])+field("due","Due date",j["due"],"datetime-local")+area("notes","Private notes",j["notes"])
            history="".join(f'<li>{esc(e["at"])}: {esc(e["from"])} → {esc(e["to"])}</li>' for e in j["history"])
            messages="".join(f'<article><strong>{esc(m["subject"])}</strong><p>Suggested stage: {esc(m["suggestion"])}</p><details><summary>Message</summary><pre>{esc(m["body"])}</pre></details></article>' for m in j["messages"])
            link=f'<a rel="noreferrer noopener" href="{esc(j["url"])}" target="_blank">Open employer posting</a>' if j["url"] else ""
            self.page(j["title"],f'<p>{esc(j["company"])} · {esc(j["location"])} · {esc(j["source"])} · {link}</p><div class="grid"><section><h2>Application tracking</h2>{self.form("/update/"+id,edit,"Save changes")}<h3>Stage history</h3><ul>{history}</ul></section><section><h2>Recruiter message review</h2><p>Paste a message for a local rule-based suggestion. Nothing is sent and stages never change automatically.</p>{self.form("/message/"+id,field("subject","Subject")+area("body","Message"),"Review message")}{messages}<h3>Follow-up draft</h3><textarea readonly>{esc(followup(j))}</textarea></section></div><section><h2>Job description</h2><pre>{esc(j["description"])}</pre></section>')
        def do_POST(self):
            if not self.trusted_host() or not self.authenticated(): return self.send(403,"Forbidden","text/plain")
            if self.headers.get("Origin") not in (None,f"http://127.0.0.1:{self.server.server_port}"): return self.send(403,"Forbidden origin","text/plain")
            if self.headers.get("Content-Type","").split(";")[0]!="application/x-www-form-urlencoded": return self.send(415,"Unsupported content type","text/plain")
            try:
                n=int(self.headers.get("Content-Length","0"))
                if not 0<n<=400000: return self.send(413,"Invalid body length","text/plain")
                data={k:v[-1] for k,v in urllib.parse.parse_qs(self.rfile.read(n).decode(),keep_blank_values=True,max_num_fields=30).items()}
                if not hmac.compare_digest(data.pop("csrf",""),token): return self.send(403,"Invalid CSRF token","text/plain")
                if self.path=="/add":
                    j,_=vault.add(data)
                    return self.redirect("/job/"+j["id"])
                if self.path.startswith("/update/"):
                    id=self.path.split("/")[-1]
                    vault.update(id,data)
                    return self.redirect("/job/"+id)
                if self.path.startswith("/message/"):
                    id=self.path.split("/")[-1]
                    vault.message(id,data.get("subject"),data.get("body"))
                    return self.redirect("/job/"+id)
                if self.path=="/discover":
                    jobs=discover(data.get("provider"),data.get("board",""),data.get("company"),data.get("query",""))
                    # Retain only server-fetched records in memory; never trust a submitted job payload.
                    self.server.preview={secrets.token_urlsafe(16):(j,data["provider"]) for j in jobs[:200]}
                    cards=""
                    for key,(j,provider) in self.server.preview.items():
                        cards+=f'<article><h3>{esc(j["title"])}</h3><p>{esc(j["company"])} · {esc(j.get("location"))}</p><details><summary>Job description</summary><pre>{esc(j["description"])}</pre></details>{self.form("/save/"+key,"","Keep opportunity")}</article>'
                    return self.page("Discovery results",f'<p>{len(jobs)} matching postings; showing up to 200. Results are fetched on demand, not continuously checked.</p>'+cards)
                if self.path.startswith("/save/"):
                    key=self.path.split("/")[-1]
                    item=self.server.preview.get(key)
                    if not item: raise ValueError("Preview expired. Fetch the board again.")
                    j,_=vault.add(item[0],item[1])
                    return self.redirect("/job/"+j["id"])
                return self.page("Not found","",404)
            except (ValueError,KeyError,TypeError,UnicodeError,urllib.error.URLError,TimeoutError):
                return self.page("Action failed",'<p class="notice">Check your input or provider connection and try again. No success has been assumed.</p><a href="/">Return to dashboard</a>',400)
    server=HTTPServer(("127.0.0.1",port),Handler)
    server.preview={}
    return server,f"http://127.0.0.1:{server.server_port}/unlock/{token}"

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--vault",default="~/.careeros/vault.sqlite3")
    p.add_argument("--port",type=int,default=8765)
    args=p.parse_args()
    try: vault=Vault(args.vault,getpass.getpass("Vault passphrase: "))
    except ValueError as e: raise SystemExit(str(e))
    try:
        server,url=make_server(vault,args.port)
        print("Open this private local URL (do not share):",url,flush=True)
        try: server.serve_forever()
        except KeyboardInterrupt: pass
        finally: server.server_close()
    finally: vault.close()
if __name__=="__main__": main()
