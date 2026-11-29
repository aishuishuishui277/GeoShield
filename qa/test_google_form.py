"""Visible DOM fixture only; all routes are fulfilled locally by Playwright."""
import json
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"trial"))
from google_form import submit,URL,LABEL

markup="""<div><span>Your country / region.</span><select hidden><option>AF</option><option value=JP>Japan</option></select>
<div role="listbox" onclick="document.querySelector('[role=option]').hidden=false">Afghanistan</div>
<div hidden role="option" onclick="document.querySelector('select').value='JP';this.hidden=true">Japan</div></div>
<label>ADDRESS<input></label><button onclick="send()">Continue</button>
<script>async function send(){await fetch('/fixture',{method:'POST',body:document.querySelector('input').value});
document.body.innerHTML='<h2>Report submitted</h2>'}</script>""".replace("ADDRESS",LABEL)
with sync_playwright() as p:
    browser=p.chromium.launch(channel="chrome", headless=True)
    ctx=browser.new_context()
    calls=[]
    def intercept(route):
        if route.request.url==URL:route.fulfill(content_type="text/html",body=markup)
        elif route.request.method=="POST" and route.request.url.endswith("/fixture"):
            calls.append(route.request.post_data);route.fulfill(status=200,body="ok")
        else:route.abort()
    ctx.route("**/*",intercept)
    job=dict(ip="2001:db8::1",form=URL,country="JP",family=6)
    try:submit(ctx.new_page(),dict(job,family=4))
    except ValueError:pass
    else:raise AssertionError("wrong address family accepted")
    result=submit(ctx.new_page(),job)
    assert result["outcome"]=="FORM_SUBMITTED",result
    assert calls==["2001:db8::1"] and result["responses"][0]["http"]==200
    markup="<p>Ready to get started?</p><button>Sign in</button>"
    locked=submit(ctx.new_page(),job)
    assert locked["outcome"]=="AUTH_REQUIRED" and locked["pre_dispatch_failure"] and not locked["requests"]
    assert len(calls)==1
    print(json.dumps(dict(controlled=True,real_google_requests=0,local_form_POST=len(calls),receipt=result["confirmation"])))
    browser.close()
