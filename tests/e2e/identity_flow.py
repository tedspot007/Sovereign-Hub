"""Browser end to end: Initiation page registers a WebCrypto key on a live Hub; the
Registry signs in with the downloaded .pem, issues an invite, and purges a member."""
from pathlib import Path
import asyncio, os, tempfile, threading, sys, json
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from http.server import ThreadingHTTPServer
from backend.api.service import Config, SovereignService
from backend.vault.mandates import mandate_profiles
from scripts.dev_server import make_handler
from playwright.async_api import async_playwright

d = Path(tempfile.mkdtemp()); svc = SovereignService(Config(data_dir=d))
for m in mandate_profiles()["universal"]: svc.vault.commit(m, "G")
tok, _ = svc.members.bootstrap_invite(4, "founder", 3600)
srv = ThreadingHTTPServer(("127.0.0.1", 8711), make_handler(svc)); threading.Thread(target=srv.serve_forever, daemon=True).start()
B = "http://localhost:8711"

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=os.environ.get("CHROME") or None, args=["--no-sandbox"])
        ctx = await b.new_context(accept_downloads=True, viewport={"width": 1280, "height": 900}); pg = await ctx.new_page()
        errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.route("**/cdn.jsdelivr.net/**", lambda r: r.abort())
        # 1. Initiation
        await pg.goto(B + "/initiate"); await pg.fill("#token", tok); await pg.click("#f1 button"); await pg.wait_for_selector("#s2.on")
        print("level shown:", await pg.inner_text("#lv-badge"), await pg.inner_text("#lv-name"))
        await pg.fill("#name", "Ada Okafor"); await pg.check("#oath"); await pg.click("#f2 button"); await pg.wait_for_selector("#s3.on")
        async with pg.expect_download() as dl: await pg.click("#forge")
        pem_path = d / "ada.pem"; await (await dl.value).save_as(pem_path)
        await pg.check("#saved"); await pg.click("#register"); await pg.wait_for_selector("#s4.on")
        sid = await pg.inner_text("#done-id"); print("registered:", sid, "| server sees:", list(svc.members.state().members))
        assert "PRIVATE KEY" in pem_path.read_text()
        assert "PRIVATE" not in json.dumps([e.payload for e in svc.members.chain.entries()])
        # 2. Registry sign-in with the downloaded file
        await pg.goto(B + "/registry"); await pg.fill("#si-id", sid); await pg.set_input_files("#si-file", str(pem_path))
        await pg.click("#si-form button"); await pg.wait_for_selector("#who:not([hidden])")
        print("signed in as:", (await pg.inner_text("#who")).replace("\n", " "))
        # 3. invite an L2, register them via API, then purge from the UI
        await pg.select_option("#iv-level", "2"); await pg.fill("#iv-note", "analyst"); await pg.click("#iv-form button")
        await pg.wait_for_selector("#iv-out .token"); inv = await pg.inner_text("#iv-out .token"); print("invite issued:", inv[:16] + "…")
        from tests.test_identity import Person
        dee = Person("Dee Marsh"); print("dee registers:", dee.register(svc, inv)[0])
        await pg.reload(); await pg.wait_for_selector("text=Dee Marsh")
        card = pg.locator("article", has_text="Dee Marsh")
        await card.locator("button", has_text="Purge").click()
        await card.locator("input").nth(1).fill(dee.id[-4:]); await card.locator("button", has_text="Revoke access now").click()
        await pg.wait_for_selector("article.revoked >> text=Dee Marsh")
        print("purged:", dee.id in svc.members.state().revoked())
        # 4. the Command Center picks up the same key session
        await pg.goto(B + "/command-center"); await pg.wait_for_timeout(800)
        print("command center vault pill:", await pg.inner_text("#pill-vault"), "| errors:", errs)
        await pg.screenshot(path="/tmp/e2e-cc.png")
        await b.close()
asyncio.run(main()); srv.shutdown()
