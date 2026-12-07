"""Optional Chromium UI smoke test: python -m tests.browser_smoke (or python tests/browser_smoke.py)."""
import os, subprocess, sys, tempfile, time
from pathlib import Path
from urllib.request import urlopen
from playwright.sync_api import sync_playwright, expect

root=Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory() as tmp:
    env=dict(os.environ,PS_DB=str(Path(tmp)/'audit.sqlite'),PS_PROVIDER='demo',PS_API_KEY='browser-test-key')
    server=subprocess.Popen([sys.executable,'-m','uvicorn','promptshield.api:app','--host','127.0.0.1','--port','8765'],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            try:
                with urlopen('http://127.0.0.1:8765/health',timeout=.5): break
            except OSError: time.sleep(.1)
        else: raise RuntimeError('Server failed to start')
        with sync_playwright() as p:
            kwargs={'headless':True}
            if os.getenv('CHROMIUM_PATH'): kwargs['executable_path']=os.environ['CHROMIUM_PATH']
            browser=p.chromium.launch(**kwargs)
            page=browser.new_page(viewport={'width':1280,'height':800})
            errors=[]
            page.on('pageerror',lambda e:errors.append(str(e)))
            page.goto('http://127.0.0.1:8765/')
            expect(page.locator('#notice')).to_contain_text('Invalid gateway API key')
            page.locator('#settings').click(); page.locator('#key').fill('browser-test-key'); page.locator('#save-key').click()
            expect(page.locator('#provider')).to_contain_text('DEMO')
            page.locator('[data-page=playground]').click(); page.locator('#safe-example').click(); page.locator('#scan').click()
            expect(page.locator('#result')).to_contain_text('user / allow')
            page.locator('#risk-example').click(); page.locator('#scan').click()
            expect(page.locator('#result')).to_contain_text('user / block')
            page.locator('#mode').select_option('chat'); page.locator('#safe-example').click(); page.locator('#scan').click()
            expect(page.locator('#result')).to_contain_text('allowed · complete')
            page.route('**/api/chat',lambda route:route.fulfill(status=503,content_type='text/plain',body='unavailable'))
            page.locator('#scan').click(); expect(page.locator('#result')).to_contain_text('Inspection failed')
            expect(page.locator('#result')).not_to_contain_text('allowed · complete')
            page.unroute('**/api/chat')
            page.locator('[data-page=benchmark]').click(); page.locator('#run-benchmark').click(); expect(page.locator('#bench-result')).to_contain_text('50 fixtures')
            page.route('**/api/benchmark',lambda route:route.fulfill(status=503,body='unavailable'))
            page.locator('#run-benchmark').click(); expect(page.locator('#bench-result')).to_contain_text('Benchmark failed')
            page.unroute('**/api/benchmark')
            page.locator('[data-page=audit]').click(); expect(page.locator('#events')).to_contain_text('block')
            page.set_viewport_size({'width':390,'height':844}); page.locator('[data-page=overview]').click(); expect(page.locator('#overview')).to_be_visible()
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Mobile horizontal overflow'
            assert not errors, errors
            browser.close()
        print('PASS: authenticated dashboard, safe/block scan, chat, failed request states, benchmark, audit, mobile overview')
    finally:
        server.terminate(); server.wait(timeout=10)
