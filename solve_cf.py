"""
Solve Cloudflare challenge for YGG using nodriver (undetected Chrome).
Extracts cf_clearance cookie and prints it.
"""
import asyncio
import nodriver as uc
import sys
import json


async def solve_cloudflare(url="https://www.yggtorrent.org/", timeout=60):
    print(f"Launching Chrome to solve Cloudflare for {url}")

    browser = await uc.start(
        headless=False,  # Cloudflare often blocks headless
        browser_args=[
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-popup-blocking",
            "--window-size=1280,800",
        ],
    )

    try:
        page = await browser.get(url)

        # Wait for Cloudflare to resolve
        print("Waiting for Cloudflare challenge to resolve...")
        for i in range(timeout):
            await asyncio.sleep(1)

            # Check cookies
            cookies = await browser.cookies.get_all()
            cf_cookie = None
            all_cookies = {}
            for c in cookies:
                if "yggtorrent" in c.domain:
                    all_cookies[c.name] = c.value
                    if c.name == "cf_clearance":
                        cf_cookie = c.value

            if cf_cookie:
                print(f"\nCloudflare solved after {i+1}s!")
                print(f"cf_clearance = {cf_cookie}")
                print(f"\nAll YGG cookies:")
                for k, v in all_cookies.items():
                    print(f"  {k} = {v}")

                # Save to file for use by proxy
                result = {
                    "cf_clearance": cf_cookie,
                    "all_cookies": all_cookies,
                    "url": url,
                }
                with open("C:\\TrackerProxy\\cf_clearance.json", "w") as f:
                    json.dump(result, f, indent=2)
                print(f"\nSaved to C:\\TrackerProxy\\cf_clearance.json")
                return cf_cookie

            # Check if we're past the challenge
            try:
                title = await page.evaluate("document.title")
                current_url = await page.evaluate("window.location.href")
                if i % 5 == 0:
                    print(f"  [{i}s] title='{title}' url={current_url}")
            except Exception:
                pass

        print(f"\nTimeout after {timeout}s - Cloudflare challenge not solved")
        print("Available cookies:")
        cookies = await browser.cookies.get_all()
        for c in cookies:
            if "yggtorrent" in c.domain:
                print(f"  {c.name} = {c.value}")
        return None

    finally:
        browser.stop()


if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "https://www.yggtorrent.org/"
    result = asyncio.run(solve_cloudflare(url))
    if result:
        print(f"\nSUCCESS: cf_clearance obtained")
        sys.exit(0)
    else:
        print(f"\nFAILED: could not solve Cloudflare challenge")
        sys.exit(1)
