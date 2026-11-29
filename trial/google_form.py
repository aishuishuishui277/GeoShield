"""Submit through Google's visible single-address form when it is available."""
from pathlib import Path
import ipaddress
import os
import json
import sys
from urllib.parse import urlsplit
import time

URL = "https://support.google.com/maps/workflow/9308722?hl=en"
LABEL = "Provide a single IP address. If it's a range, please provide only one address from that range."

def open_form(page):
    page.goto(URL, wait_until="domcontentloaded", timeout=30000)
    if page.url.split("?")[0] != URL.split("?")[0]:
        raise ValueError("unexpected form URL")
    field = page.get_by_role("textbox", name=LABEL, exact=True)
    welcome = page.get_by_text("Ready to get started?", exact=True)
    field.or_(welcome).first.wait_for(state="visible", timeout=12000)
    if field.is_visible():
        return field
    if welcome.is_visible() and page.get_by_role("button", name="Sign in", exact=True).is_visible():
        return None
    field.wait_for(state="visible", timeout=5000)
    return field

def submit(page, job):
    literal = ipaddress.ip_address(job["ip"])
    if literal.version != job["family"]:
        raise ValueError("address family mismatch")
    address = str(literal)
    if job["form"] != URL or job["country"] != "JP":
        raise ValueError("unsupported form or country")
    result = dict(form=URL,address=address,country="JP",requests=[],responses=[])
    dispatching = False

    def notice(req, sequence, code=None):
        uri = urlsplit(req.url)
        if dispatching and req.method=="POST" and uri.hostname=="support.google.com":
            record=dict(at=time.time(),method="POST",host=uri.hostname,path=uri.path)
            if code is not None:record["http"]=code
            sequence.append(record)

    page.on("request",lambda req:notice(req,result["requests"]))
    page.on("response",lambda resp:notice(resp.request,result["responses"],resp.status))
    try:
        ip_field=open_form(page)
        if ip_field is None:
            return dict(result,outcome="AUTH_REQUIRED",pre_dispatch_failure=True,
                        observed_text="Google asks the reporter to sign in before entering an IP address.")
        country=page.get_by_text("Your country / region.",exact=True).locator("..")
        menu=country.get_by_role("listbox")
        menu.click(timeout=4000)
        page.get_by_role("option",name="Japan",exact=True).click(timeout=4000)
        ip_field.fill(address)
        if ip_field.input_value()!=address or country.locator("select").input_value()!="JP":
            raise ValueError("form did not retain exact address and country")
        button=page.get_by_role("button",name="Continue",exact=True)
        if not button.is_enabled():raise ValueError("address or country not accepted by form")
        dispatching=True
        result["dispatch_attempt_at"]=time.time()
        button.click(timeout=10000)
        confirmation=page.get_by_role("heading",name="Report submitted",exact=True)
        confirmation.wait_for(state="visible",timeout=25000)
        result.update(outcome="FORM_SUBMITTED",confirmation=confirmation.inner_text(),
                      observed_text="Report submitted",source="official page confirmation heading")
    except Exception as exc:
        result.update(outcome="OUTCOME_UNKNOWN" if dispatching else "NOT_SENT",
                      pre_dispatch_failure=not dispatching,observed_text=type(exc).__name__+
                      (" after final action; reconcile before retry" if dispatching else " before final action; check login and visible form"))
    return result

def run(job, profile=None, executable=None, check_only=False):
    pending=dict(form=URL,address=job["ip"],country="JP",outcome="NOT_SENT",pre_dispatch_failure=True)
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            options={"executable_path":executable} if executable else {"channel":"chrome"}
            browser=None
            if profile:
                root=Path(profile)
                if not root.is_dir() or (os.name=="posix" and root.stat().st_mode & 0o077):
                    raise ValueError("requires existing private profile")
                ctx=p.chromium.launch_persistent_context(str(root),headless=True,chromium_sandbox=True,**options)
            else:
                browser=p.chromium.launch(headless=True,chromium_sandbox=True,**options)
                ctx=browser.new_context()
            try:
                page=ctx.new_page()
                if check_only:
                    ready=open_form(page) is not None
                    return {"official_form_ready":ready,"submitted":False,"stage":"READY" if ready else "AUTH_REQUIRED"}
                pending=None
                result=submit(page,job)
            finally:
                ctx.close()
                if browser:browser.close()
        return result
    except Exception as exc:
        if check_only:return {"official_form_ready":False,"submitted":False,"stage":type(exc).__name__}
        if pending is None:raise
        return dict(pending,observed_text=type(exc).__name__+" before opening report form")

if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=("check","submit"))
    parser.add_argument("--profile",help="optional dedicated private browser profile; default is a fresh anonymous session")
    parser.add_argument("--executable")
    args=parser.parse_args()
    job=json.load(sys.stdin) if args.action=="submit" else dict(ip="",form=URL)
    print(json.dumps(run(job,args.profile,args.executable,check_only=args.action=="check")))
