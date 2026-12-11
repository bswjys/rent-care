#!/usr/bin/env python3
"""집수리노트 · 월세집 보수·퇴거 증명 PWA · 자동 검증

    LD_LIBRARY_PATH=/workspace/.browserlibs/lib python3 test_app.py

검증
  · PWA 자원 · 빈 화면 · noindex/robots · 입력 16px · 모달 배경 스크롤 잠금
  · 기록 추가(사진 2장 압축 저장) → 새로고침 후 IndexedDB 유지
  · 구분/공간/정산 필터 · 정렬 · 수정 · 삭제 · 상세 · 라이트박스 · 사진 저장
  · 카톡 공유(navigator.share 파일 포함) / 미지원 폴백(복사+사진 저장)
  · 서류·거래 기록 등록·공유·요약
  · 퇴거 증명서: 기본은 서류 제외, '서류·거래 포함' 시 포함 · 인쇄 CSS · 전체 복사
  · JSON 내보내기/가져오기(합치기·덮어쓰기) · 샘플 기록
  · 비밀번호 잠금: 설정 → 새로고침 잠금 화면 → 오답 → 해제 → 변경 → 해제
  · 잠금 시 IndexedDB payload AES-GCM(v1) 확인, 평문 제목/사진 없음, 비번 미저장
  · 390/1280 가로 넘침 0 · 콘솔 오류 0
  · 스크린샷 downloads/rent_care/
"""
import asyncio
import json
import os
import socket
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from PIL import Image, ImageDraw
from playwright.async_api import async_playwright

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BASE))
SHOTS = os.path.join(ROOT, "downloads", "rent_care")
FIX = os.path.join(BASE, ".dev", "fixtures")
os.makedirs(SHOTS, exist_ok=True)
os.makedirs(FIX, exist_ok=True)
BACKUP = os.path.join(BASE, ".dev", "backup.json")

PASS, FAIL, WARN, ERRORS = [], [], [], []


def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print(f"  ✓ {name}")
    else:
        FAIL.append(f"{name} — {detail}")
        print(f"  ✗ {name} — {detail}")


def warn(name, detail=""):
    WARN.append(f"{name} — {detail}")
    print(f"  ! {name} — {detail}")


# ── 사진 픽스처 ────────────────────────────────
def make_photo(path, w, h, color, label):
    img = Image.new("RGB", (w, h), color)
    d = ImageDraw.Draw(img)
    d.rectangle([20, 20, w - 20, h - 20], outline=(255, 255, 255), width=10)
    d.text((40, 40), label, fill=(255, 255, 255))
    img.save(path, "JPEG", quality=90)
    return path


PHOTO_WIDE = make_photo(os.path.join(FIX, "wide.jpg"), 1800, 1350, (60, 90, 130), "wide")
PHOTO_TALL = make_photo(os.path.join(FIX, "tall.jpg"), 900, 1600, (90, 130, 90), "tall")
PHOTO_DOC = make_photo(os.path.join(FIX, "doc.jpg"), 1600, 1200, (140, 110, 70), "doc")
PHOTO_D = make_photo(os.path.join(FIX, "d.jpg"), 1200, 900, (120, 60, 60), "d")


# ── 서버 ───────────────────────────────────────
class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def start_server():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    handler = lambda *a, **kw: Quiet(*a, directory=BASE, **kw)  # noqa: E731
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return port


# ── 페이지 도우미 ──────────────────────────────
async def goto(page, port):
    await page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="domcontentloaded")
    await page.wait_for_function("document.documentElement.dataset.ready === '1'", timeout=15000)
    await page.wait_for_timeout(250)


def card(page, title):
    return page.locator(".rec", has_text=title).first


async def clean(page):
    await page.evaluate("window.scrollTo(0,0); const t=document.getElementById('toast'); if(t){t.hidden=true;t.classList.remove('show');}")
    await page.wait_for_timeout(250)


async def wait_modal(page, sel, hidden=False):
    await page.wait_for_selector(sel, state="hidden" if hidden else "visible", timeout=8000)
    await page.wait_for_timeout(200)


async def add_record(page, *, kind="repair", space=None, date=None, title="", detail="",
                     cost=None, status=None, vendor="", memo="", photos=(), shot=None,
                     shot_photos=None, tag_second=None, caption_second=None):
    await page.click("#addBtn")
    await wait_modal(page, "#recordModal:not([hidden])")
    if kind != "repair":
        await page.click(f'#formKind .seg-btn[data-kind="{kind}"]')
        await page.wait_for_timeout(80)
    if space:
        await page.select_option("#recSpace", space)
    if date:
        await page.fill("#recDate", date)
    await page.fill("#recName", title)
    if detail:
        await page.fill("#recDetail", detail)
    if cost is not None:
        await page.fill("#recCost", str(cost))
    if status:
        await page.select_option("#recStatus", status)
    if vendor:
        await page.fill("#recVendor", vendor)
    if memo:
        await page.fill("#recMemo", memo)
    if photos:
        await page.set_input_files("#photoInput", list(photos))
        await page.wait_for_function(
            "n => document.querySelectorAll('#draftPhotos .ph-row').length >= n", arg=len(photos)
        )
        await page.wait_for_selector("#photoBusy", state="hidden", timeout=15000)
        if tag_second and len(photos) > 1:
            await page.click(f'#draftPhotos .ph-row:nth-child(2) [data-tag="{tag_second}"]')
        if caption_second and len(photos) > 1:
            await page.fill('#draftPhotos .ph-row:nth-child(2) .ph-caption', caption_second)
    if shot_photos:
        await page.evaluate("const t=document.getElementById('toast'); if(t){t.hidden=true;t.classList.remove('show');} const b=document.querySelector('#recordModal .sheet-body'); b.scrollTop=b.scrollHeight;")
        await page.wait_for_timeout(300)
        await page.screenshot(path=shot_photos)
        await page.evaluate("document.querySelector('#recordModal .sheet-body').scrollTop=0")
    if shot:
        await page.evaluate("const t=document.getElementById('toast'); if(t){t.hidden=true;t.classList.remove('show');}")
        await page.wait_for_timeout(250)
        await page.screenshot(path=shot)
    await page.click("#recSave")
    await wait_modal(page, "#recordModal", hidden=True)


async def reset_filters(page):
    await page.click('#kindSeg .seg-btn[data-kind="all"]')
    await page.select_option("#statusFilter", "all")
    await page.wait_for_timeout(120)


async def db_dump(page):
    return await page.evaluate("""async () => {
      const db = await new Promise((res, rej) => {
        const r = indexedDB.open('rent-care-db');
        r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
      });
      const all = (s) => new Promise((res, rej) => {
        const r = db.transaction(s).objectStore(s).getAll();
        r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
      });
      const [records, photos, thumbs, meta] = await Promise.all([
        all('records'), all('photos'), all('thumbs'), all('meta')
      ]);
      return {
        records: records.map(r => ({id: r.id, payload: r.payload, raw: JSON.stringify(r)})),
        photos: photos.map(p => ({id: p.id, recId: p.recId, payload: p.payload, raw: JSON.stringify(p)})),
        thumbs: thumbs.map(t => ({id: t.id, recId: t.recId, payload: t.payload})),
        meta: meta.map(m => ({key: m.key, value: m.value, payload: m.payload, raw: JSON.stringify(m)}))
      };
    }""")


async def open_lock_modal(page):
    await page.click("#moreBtn")
    await wait_modal(page, "#moreModal:not([hidden])")
    await page.click("#menuLock")
    await wait_modal(page, "#lockModal:not([hidden])")


async def unlock_with(page, pw):
    await page.fill("#lockInput", pw)
    await page.click("#lockSubmit")
    await page.wait_for_timeout(600)


async def main():
    port = start_server()
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        ctx = await browser.new_context(
            viewport={"width": 390, "height": 844}, device_scale_factor=2,
            locale="ko-KR", accept_downloads=True,
            permissions=["clipboard-read", "clipboard-write"],
        )
        page = await ctx.new_page()
        page.on("console", lambda m: ERRORS.append(f"[{m.type}] {m.text}") if m.type == "error" else None)
        page.on("pageerror", lambda e: ERRORS.append(f"[pageerror] {e}"))

        print("\n== 1. 첫 화면 · PWA · 보안 메타 ==")
        await goto(page, port)
        check("제목", "집수리노트" in (await page.title()))
        check("빈 상태 안내", await page.is_visible("#empty"))
        check("요약 0원", (await page.inner_text("#sumClaim")).strip() == "0원")
        check("요약 전체 0", (await page.inner_text("#sumCount")).strip() == "0")
        check("앱 본문 보임", await page.is_visible("#app"))
        check("잠금 화면 숨김", not await page.is_visible("#lockScreen"))
        viewport = await page.get_attribute('meta[name="viewport"]', "content")
        check("뷰포트 고정(확대 금지)", "maximum-scale=1.0" in viewport and "user-scalable=no" in viewport, viewport)
        robots = await page.get_attribute('meta[name="robots"]', "content")
        check("noindex 메타", "noindex" in (robots or ""), robots)
        txt = await page.evaluate("fetch('./robots.txt').then(r => r.text())")
        check("robots.txt Disallow", "Disallow: /" in txt, txt)
        for asset in ["manifest.webmanifest", "sw.js", "icon-192.png", "icon-512.png"]:
            code = await page.evaluate(f"fetch('./{asset}').then(r => r.status)")
            check(f"자원 {asset}", code == 200, code)
        ic = await page.evaluate("navigator.serviceWorker.getRegistrations().then(r => r.length)")
        check("서비스워커 등록", ic >= 1, ic)

        print("\n== 2. 사진 포함 기록 추가 ==")
        await add_record(
            page, kind="repair", space="bath", date="2026-11-20",
            title="세면대 아래 배관 누수",
            detail="세면대 물을 틀면 아래 배관 연결부에서 물이 샙니다. 업체가 방문해 연결부를 교체했습니다.",
            cost=120000, status="claim", vendor="테스트설비 031-000-0000",
            photos=[PHOTO_WIDE, PHOTO_TALL],
            tag_second="after", caption_second="교체 후 모습",
            shot=os.path.join(SHOTS, "02_record_modal_390.png"),
            shot_photos=os.path.join(SHOTS, "02b_record_photos_390.png"),
        )
        check("기록 1건", await page.locator(".rec").count() == 1)
        check("카드 제목", await card(page, "세면대 아래 배관 누수").count() == 1)
        check("사진 2장 배지", "사진 2" in (await card(page, "세면대 아래 배관 누수").inner_text()))
        check("청구 예정 금액", (await page.inner_text("#sumClaim")).strip() == "120,000원")
        check("사진 썸네일", await page.locator(".rec .rec-photo img").count() == 2)
        check("첫 사진 태그 '수리 전'", "수리 전" in (await page.locator(".rec .rec-photo .ptag").first.inner_text()))

        print("\n== 3. 입주 하자·서류·거래 기록 ==")
        await add_record(page, kind="movein", space="window", date="2025-03-02",
                         title="창틀 곰팡이 자국", detail="입주 당시부터 창틀 실리콘에 곰팡이 자국이 있었습니다.",
                         status="record")
        check("입주 하자 1건", (await page.inner_text("#sumMovein")).strip() == "1")

        await page.click("#addBtn")
        await wait_modal(page, "#recordModal:not([hidden])")
        await page.click('#formKind .seg-btn[data-kind="doc"]')
        await page.wait_for_timeout(100)
        opts = await page.locator("#recSpace option").all_inner_texts()
        check("서류 종류 선택지", "임대차계약서" in opts and "등기부등본" in opts and "보증금·월세 이체" in opts, opts)
        check("서류 기본 정산=기록만", await page.input_value("#recStatus") == "record")
        await page.select_option("#recSpace", "contract")
        await page.fill("#recDate", "2025-03-01")
        await page.fill("#recName", "임대차계약서 사본")
        await page.fill("#recDetail", "보증금 1,000만원 / 월세 50만원, 기간 2025.3.1~2027.2.28")
        await page.fill("#recCost", "10000000")
        await page.set_input_files("#photoInput", PHOTO_DOC)
        await page.wait_for_function("() => document.querySelectorAll('#draftPhotos .ph-row').length >= 1")
        await page.wait_for_selector("#photoBusy", state="hidden", timeout=15000)
        check("서류 사진엔 전/후 태그 없음", await page.locator("#draftPhotos .tag-chips").count() == 0)
        await page.click("#recSave")
        await wait_modal(page, "#recordModal", hidden=True)
        check("서류·거래 1건", (await page.inner_text("#sumDocs")).strip() == "1")
        check("목록 3건", await page.locator(".rec").count() == 3)
        check("서류 카드", await card(page, "임대차계약서 사본").count() == 1)

        print("\n== 4. 새로고침 후 IndexedDB 유지 ==")
        await page.reload(wait_until="domcontentloaded")
        await page.wait_for_function("document.documentElement.dataset.ready === '1'", timeout=15000)
        await page.wait_for_timeout(400)
        check("새로고침 후 3건", await page.locator(".rec").count() == 3)
        check("새로고침 후 사진 유지", await page.locator(".rec .rec-photo img").count() == 3)
        ptag_texts = await page.locator(".rec .rec-photo .ptag").all_inner_texts()
        check("수리 전/후 태그 유지", ptag_texts[:2] == ["수리 전", "수리 후"], ptag_texts)
        dump = await db_dump(page)
        check("DB 기록 3건", len(dump["records"]) == 3, len(dump["records"]))
        check("DB 사진 3장", len(dump["photos"]) == 3, len(dump["photos"]))
        plain_rec = next((r for r in dump["records"] if r["payload"]["v"] == 0
                          and r["payload"].get("data", {}).get("title") == "세면대 아래 배관 누수"), None)
        check("잠금 전 평문 저장(v0)", plain_rec is not None)
        ph = next((x for x in dump["photos"] if x["payload"]["v"] == 0), None)
        check("사진 JPEG 압축 저장", bool(ph) and ph["payload"]["data"]["dataUrl"].startswith("data:image/jpeg"),
              (ph or {}).get("payload", {}).get("data", {}).get("dataUrl", "")[:30])
        check("썸네일 별도 저장", len(dump["thumbs"]) == 3)
        w = await page.evaluate("""async () => {
          const db = await new Promise(r => { const q = indexedDB.open('rent-care-db'); q.onsuccess = () => r(q.result); });
          const rows = await new Promise(r => { const q = db.transaction('photos').objectStore('photos').getAll(); q.onsuccess = () => r(q.result); });
          const rec = await new Promise(r => { const q = db.transaction('records').objectStore('records').getAll(); q.onsuccess = () => r(q.result); });
          const id = rec.find(x => x.payload.data && x.payload.data.title === '세면대 아래 배관 누수').id;
          const p = rows.filter(x => x.recId === id);
          const imgs = await Promise.all(p.map(x => new Promise(res => { const i = new Image(); i.onload = () => res({w: i.naturalWidth, h: i.naturalHeight, len: x.payload.data.dataUrl.length}); i.src = x.payload.data.dataUrl; })));
          return imgs;
        }""")
        check("사진 최대 폭 1400px 이하", all(i["w"] <= 1400 for i in w), w)
        check("사진 용량 절감(원본 대비)", all(i["len"] < 900000 for i in w), w)

        print("\n== 5. 필터 · 정렬 ==")
        await page.click('#kindSeg .seg-btn[data-kind="movein"]')
        await page.wait_for_timeout(120)
        check("입주 하자 필터 1건", await page.locator(".rec").count() == 1)
        await page.click('#spaceChips .chip[data-space="bath"]')
        await page.wait_for_timeout(120)
        check("공간 교차 필터 0건 안내", await page.is_visible(".empty-filter"))
        await page.click("#resetFilter")
        await page.wait_for_timeout(150)
        check("필터 초기화 3건", await page.locator(".rec").count() == 3)
        await page.click('#kindSeg .seg-btn[data-kind="doc"]')
        await page.wait_for_timeout(120)
        doc_chips = await page.locator("#spaceChips .chip").all_inner_texts()
        check("서류 탭 공간칩 교체", "임대차계약서" in doc_chips and "욕실" not in doc_chips, doc_chips)
        check("서류 탭 1건", await page.locator(".rec").count() == 1)
        await reset_filters(page)
        await page.select_option("#statusFilter", "settled")
        await page.wait_for_timeout(120)
        check("정산완료 필터 0건", await page.locator(".rec").count() == 0)
        await page.select_option("#statusFilter", "all")
        await page.wait_for_timeout(120)
        await page.click("#sortBtn")
        await page.wait_for_timeout(120)
        first_date = await page.locator(".rec .rec-date").first.inner_text()
        check("오래된순 정렬", first_date.strip() == "2025.03.01", first_date)
        await page.click("#sortBtn")
        await page.wait_for_timeout(120)

        print("\n== 6. 상세 · 라이트박스 ==")
        await card(page, "세면대 아래 배관 누수").locator(".rec-open").click()
        await wait_modal(page, "#detailModal:not([hidden])")
        check("상세 제목", "세면대 아래 배관 누수" in (await page.inner_text("#detailBody")))
        check("상세 사진 2장", await page.locator("#detailBody .detail-photo").count() == 2)
        check("상세 정산 배지", "집주인 청구" in (await page.inner_text("#detailBody")))
        await clean(page)
        await page.screenshot(path=os.path.join(SHOTS, "03_detail_390.png"))
        await page.locator("#detailBody .detail-photo").first.click()
        await page.wait_for_selector("#lightbox:not([hidden])")
        check("라이트박스 열림", await page.is_visible("#lightbox"))
        check("라이트박스 태그", (await page.inner_text("#lbTag")).strip() == "수리 전")
        await page.wait_for_function("document.querySelector('#lbSave').disabled === false", timeout=8000)
        check("라이트박스 원본 로드", await page.get_attribute("#lbImg", "src") != "")
        await page.click("#lbNext")
        await page.wait_for_timeout(200)
        check("라이트박스 다음 사진", (await page.inner_text("#lbTag")).strip() == "수리 후")
        check("라이트박스 사진 설명", (await page.inner_text("#lbCaption")).strip() == "교체 후 모습")
        await page.click("#lbClose")
        await page.wait_for_selector("#lightbox", state="hidden")
        check("라이트박스 닫힘", not await page.is_visible("#lightbox"))
        body_overflow = await page.evaluate("getComputedStyle(document.body).overflow")
        check("모달 열린 동안 배경 스크롤 잠금", body_overflow == "hidden", body_overflow)

        print("\n== 7. 수정 ==")
        await page.click("#detailEdit")
        await wait_modal(page, "#recordModal:not([hidden])")
        await page.wait_for_timeout(300)
        check("수정 모달에 기존 값", await page.input_value("#recName") == "세면대 아래 배관 누수")
        check("수정 모달 사진 2장", await page.locator("#draftPhotos .ph-row").count() == 2)
        await page.fill("#recName", "세면대 배관 교체(완료)")
        await page.fill("#recCost", "130000")
        await page.select_option("#recStatus", "negotiating")
        await page.click("#recSave")
        await wait_modal(page, "#recordModal", hidden=True)
        check("수정 반영", "세면대 배관 교체(완료)" in (await page.inner_text("#list")))
        check("수정 후 청구 예정 130,000원", (await page.inner_text("#sumClaim")).strip() == "130,000원")
        check("협의중 배지", "협의중" in (await card(page, "세면대 배관 교체").inner_text()))
        check("수정 후 사진 유지", await page.locator(".rec .rec-photo img").count() == 3)

        print("\n== 8. 카톡 공유 (navigator.share 모의) ==")
        await page.evaluate("""() => {
          window.__shares = [];
          Object.defineProperty(navigator, 'share', {configurable: true, value: async (d) => {
            window.__shares.push({title: d.title, text: d.text, files: (d.files || []).map(f => ({name: f.name, type: f.type, size: f.size}))});
          }});
          Object.defineProperty(navigator, 'canShare', {configurable: true, value: () => true});
        }""")
        await card(page, "세면대 배관 교체").locator("[data-share]").click()
        await page.wait_for_function("window.__shares && window.__shares.length === 1", timeout=10000)
        share = await page.evaluate("window.__shares[0]")
        check("공유 호출됨", share is not None)
        check("공유 제목", "세면대 배관 교체" in (share["title"] or ""), share["title"])
        check("공유 문구 인사", "안녕하세요" in share["text"])
        check("공유 문구 위치", "욕실" in share["text"])
        check("공유 문구 금액", "130,000원" in share["text"])
        check("공유 문구 상태", "협의중" in share["text"])
        check("공유 문구 확인 요청", "확인 부탁드립니다" in share["text"])
        check("공유 사진 파일 2장", len(share["files"]) == 2, share["files"])
        check("공유 파일 JPEG", all(f["type"] == "image/jpeg" and f["name"].endswith(".jpg") for f in share["files"]), share["files"])
        await page.wait_for_timeout(400)
        check("보냄 표시", "보냄" in (await card(page, "세면대 배관 교체").inner_text()))

        print("\n== 9. 공유 폴백(복사 + 사진 저장) ==")
        await page.evaluate("() => { Object.defineProperty(navigator, 'share', {configurable: true, value: undefined}); }")
        await card(page, "임대차계약서 사본").locator("[data-share]").click()
        await wait_modal(page, "#shareModal:not([hidden])", hidden=False)
        share_text = await page.input_value("#shareText")
        check("폴백 문구 서류", "임대차 관련 서류" in share_text and "임대차계약서" in share_text, share_text[:120])
        check("폴백 금액", "10,000,000원" in share_text)
        clip = await page.evaluate("navigator.clipboard.readText()")
        check("클립보드 복사", clip == share_text, clip[:60])
        check("폴백 사진 저장 버튼", await page.locator("#sharePhotos [data-save-photo]").count() == 1)
        async with page.expect_download(timeout=10000) as dl_info:
            await page.click('#sharePhotos [data-save-photo="0"]')
        dl = await dl_info.value
        check("사진 개별 저장 다운로드", dl.suggested_filename.endswith(".jpg"), dl.suggested_filename)
        await page.click('#shareModal .close-btn')
        await page.wait_for_selector("#shareModal", state="hidden")

        print("\n== 10. 퇴거 증명서 ==")
        await page.click("#reportBtn")
        await wait_modal(page, "#reportModal:not([hidden])")
        await page.wait_for_selector("#reportSheet .rp-item", timeout=10000)
        check("증명서 제목", "보수·하자 증명서" in (await page.inner_text("#reportSheet")))
        check("기본 상세 2건(서류 제외)", await page.locator("#reportSheet .rp-item").count() == 2)
        check("기본 서류 섹션 없음", "부동산 서류" not in (await page.inner_text("#reportSheet")))
        check("증명서 사진", await page.locator("#reportSheet .rp-photos img").count() == 2)
        check("증명서 집주인 부담", "130,000원" in (await page.inner_text("#reportSheet")))
        await page.check("#reportDocs")
        await page.wait_for_timeout(500)
        check("서류 포함 시 섹션", "부동산 서류" in (await page.inner_text("#reportSheet")))
        check("서류 포함 표", "임대차계약서" in (await page.inner_text("#reportSheet")))
        await clean(page)
        await page.evaluate("document.querySelector('#reportModal .report-scroll').scrollTop=0")
        await page.screenshot(path=os.path.join(SHOTS, "04_report_390.png"))
        await page.evaluate("window.__printed = false; window.print = () => { window.__printed = true; }")
        await page.click("#reportPrint")
        check("인쇄 호출", await page.evaluate("window.__printed === true"))
        await page.emulate_media(media="print")
        app_disp = await page.evaluate("getComputedStyle(document.querySelector('#app')).display")
        sheet_disp = await page.evaluate("getComputedStyle(document.querySelector('#reportSheet')).display")
        check("인쇄 시 앱 본문 숨김", app_disp == "none", app_disp)
        check("인쇄 시 증명서 표시", sheet_disp != "none", sheet_disp)
        await page.emulate_media(media="screen")
        await page.evaluate("navigator.clipboard.writeText('')")
        await page.click("#reportCopy")
        await page.wait_for_timeout(400)
        clip2 = await page.evaluate("navigator.clipboard.readText()")
        check("증명서 전체 복사", "보수 · 하자 증명서" in clip2 and "부동산 서류" in clip2, clip2[:80])
        await page.click('#reportModal .close-btn')
        await page.wait_for_selector("#reportModal", state="hidden")

        print("\n== 11. 백업 JSON · 가져오기 ==")
        await page.click("#moreBtn")
        await wait_modal(page, "#moreModal:not([hidden])")
        await page.click("#menuBackup")
        await wait_modal(page, "#backupModal:not([hidden])")
        async with page.expect_download(timeout=15000) as dl_info:
            await page.click("#exportBtn")
        dl = await dl_info.value
        await dl.save_as(BACKUP)
        with open(BACKUP, encoding="utf-8") as f:
            backup = json.load(f)
        check("백업 app 표시", backup.get("app") == "rent-care")
        check("백업 기록 3건", len(backup.get("records", [])) == 3, len(backup.get("records", [])))
        check("백업 사진 3장", len(backup.get("photos", [])) == 3, len(backup.get("photos", [])))
        check("백업 사진 base64", all(p.get("dataUrl", "").startswith("data:image/jpeg") for p in backup.get("photos", [])))
        await page.click('#backupModal .close-btn')
        await page.wait_for_selector("#backupModal", state="hidden")

        await add_record(page, kind="repair", space="kitchen", date="2026-12-01",
                         title="가져오기 테스트 기록", detail="백업에 없는 기록", status="record")
        check("추가 후 4건", await page.locator(".rec").count() == 4)
        await page.click("#moreBtn")
        await wait_modal(page, "#moreModal:not([hidden])")
        await page.click("#menuBackup")
        await wait_modal(page, "#backupModal:not([hidden])")
        await page.set_input_files("#importInput", BACKUP)
        await wait_modal(page, "#importModal:not([hidden])")
        check("가져오기 안내", "찾았어요" in (await page.inner_text("#importLead")))
        await page.click("#importMerge")
        await page.wait_for_selector("#importModal", state="hidden")
        await page.wait_for_timeout(900)
        check("합치기 중복 없음 4건", await page.locator(".rec").count() == 4)
        await page.click("#backupModal .close-btn")
        await page.wait_for_selector("#backupModal", state="hidden")
        await page.click("#moreBtn")
        await wait_modal(page, "#moreModal:not([hidden])")
        await page.click("#menuBackup")
        await wait_modal(page, "#backupModal:not([hidden])")
        await page.set_input_files("#importInput", BACKUP)
        await wait_modal(page, "#importModal:not([hidden])")
        await page.click("#importOverwrite")
        await page.wait_for_selector("#importModal", state="hidden")
        await page.wait_for_timeout(1200)
        check("덮어쓰기 후 3건", await page.locator(".rec").count() == 3, await page.locator(".rec").count())
        check("덮어쓰기로 테스트 기록 사라짐", await card(page, "가져오기 테스트 기록").count() == 0)
        await page.click('#backupModal .close-btn')
        await page.wait_for_selector("#backupModal", state="hidden")
        await clean(page)
        seg_info = await page.evaluate("""() => {const el=document.querySelector('#kindSeg'); const last=el.querySelector('.seg-btn:last-child').getBoundingClientRect(); const box=el.getBoundingClientRect(); return {n:el.querySelectorAll('.seg-btn').length, inside:last.right <= box.right + 1};}""")
        check("구분 탭 5개 모두 보임", seg_info["n"] == 5 and seg_info["inside"], seg_info)
        await page.screenshot(path=os.path.join(SHOTS, "01_home_390.png"))

        print("\n== 12. 삭제 · 샘플 ==")
        await card(page, "창틀 곰팡이 자국").locator(".rec-open").click()
        await wait_modal(page, "#detailModal:not([hidden])")
        await page.click("#detailDelete")
        await wait_modal(page, "#confirmModal:not([hidden])")
        await page.click("#confirmOk")
        await page.wait_for_selector("#confirmModal", state="hidden")
        await page.wait_for_timeout(400)
        check("삭제 후 2건", await page.locator(".rec").count() == 2, await page.locator(".rec").count())
        check("삭제한 기록 없음", await card(page, "창틀 곰팡이 자국").count() == 0)

        await page.click("#moreBtn")
        await wait_modal(page, "#moreModal:not([hidden])")
        await page.click("#menuSample")
        await page.wait_for_timeout(1200)
        check("샘플 기록 추가", await card(page, "샘플 · 세면대 아래 배관 누수").count() == 1)
        check("샘플 배지", "샘플" in (await card(page, "샘플 · 세면대 아래 배관 누수").inner_text()))
        await page.click("#moreBtn")
        await wait_modal(page, "#moreModal:not([hidden])")
        await page.click("#menuSample")
        await page.wait_for_timeout(800)
        check("샘플 삭제", await card(page, "샘플 · 세면대 아래 배관 누수").count() == 0)
        check("샘플 삭제 후 2건", await page.locator(".rec").count() == 2)

        print("\n== 13. 앱 잠금 · 암호화 ==")
        await open_lock_modal(page)
        await page.fill("#lockNew", "1234")
        await page.fill("#lockNew2", "1234")
        await page.click("#lockEnable")
        await page.wait_for_selector("#lockModal", state="hidden", timeout=15000)
        await page.wait_for_timeout(600)
        dump = await db_dump(page)
        sec = next((m for m in dump["meta"] if m["key"] == "security"), None)
        check("잠금 설정 저장", sec is not None and sec["value"]["enabled"] is True)
        check("랜덤 솔트", sec is not None and len(sec["value"].get("salt", "")) >= 20, (sec or {}).get("value", {}).get("salt", "")[:12])
        check("PBKDF2 반복 250k", sec is not None and sec["value"].get("iterations") == 250000)
        check("비밀번호 평문 미저장", sec is not None and "1234" not in sec["raw"])
        check("기록 AES-GCM(v1)", all(r["payload"]["v"] == 1 for r in dump["records"]))
        check("기록 평문 제목 없음", all("세면대" not in r["raw"] for r in dump["records"]))
        check("사진 AES-GCM(v1)", all(p["payload"]["v"] == 1 for p in dump["photos"]))
        check("사진 평문 dataURL 없음", all("data:image" not in p["raw"] for p in dump["photos"]))
        check("썸네일 암호화", all(t["payload"]["v"] == 1 for t in dump["thumbs"]))
        check("앱은 계속 사용 가능", await page.is_visible("#app") and not await page.is_visible("#lockScreen"))

        await page.reload(wait_until="domcontentloaded")
        await page.wait_for_function("document.documentElement.dataset.ready === '1'", timeout=15000)
        await page.wait_for_timeout(500)
        check("새로고침 시 잠금 화면", await page.is_visible("#lockScreen"))
        check("잠금 중 앱 숨김", not await page.is_visible("#app"))
        body_text = await page.inner_text("body")
        check("잠금 중 기록 텍스트 없음", "세면대" not in body_text)
        await clean(page)
        await page.screenshot(path=os.path.join(SHOTS, "05_lock_390.png"))

        await unlock_with(page, "9999")
        check("틀린 비밀번호 오류", await page.is_visible("#lockError") and "맞지 않아요" in (await page.inner_text("#lockError")))
        check("틀린 뒤에도 잠금", await page.is_visible("#lockScreen"))
        await page.fill("#lockInput", "")
        await unlock_with(page, "1234")
        await page.wait_for_selector("#app:not([hidden])", timeout=15000)
        check("올바른 비밀번호로 해제", await page.is_visible("#app") and not await page.is_visible("#lockScreen"))
        check("해제 후 기록 2건", await page.locator(".rec").count() == 2)
        check("해제 후 사진 표시", await page.locator(".rec .rec-photo img").count() == 3, await page.locator(".rec .rec-photo img").count())

        print("\n== 14. 지금 잠그기 · 비밀번호 변경 · 해제 ==")
        await open_lock_modal(page)
        check("잠금 관리 화면", await page.is_visible("#lockManage") and not await page.is_visible("#lockSetup"))
        await page.fill("#lockCur", "1234")
        await page.click("#lockNow")
        await page.wait_for_selector("#lockScreen:not([hidden])", timeout=10000)
        check("지금 잠그기", await page.is_visible("#lockScreen") and not await page.is_visible("#app"))
        await unlock_with(page, "1234")
        await page.wait_for_selector("#app:not([hidden])", timeout=15000)

        await open_lock_modal(page)
        await page.fill("#lockCur", "1234")
        await page.fill("#lockNewA", "5678")
        await page.fill("#lockNewB", "5678")
        await page.click("#lockChange")
        await page.wait_for_selector("#lockModal", state="hidden", timeout=20000)
        await page.wait_for_timeout(400)
        await page.reload(wait_until="domcontentloaded")
        await page.wait_for_function("document.documentElement.dataset.ready === '1'", timeout=15000)
        await page.wait_for_timeout(400)
        await unlock_with(page, "1234")
        check("변경 전 비밀번호 거부", await page.is_visible("#lockScreen") and await page.is_visible("#lockError"))
        await page.fill("#lockInput", "")
        await unlock_with(page, "5678")
        await page.wait_for_selector("#app:not([hidden])", timeout=15000)
        check("변경한 비밀번호로 해제", await page.is_visible("#app"))

        await open_lock_modal(page)
        await page.fill("#lockCur", "5678")
        await page.click("#lockDisable")
        await page.wait_for_selector("#lockModal", state="hidden", timeout=20000)
        await page.wait_for_timeout(500)
        await page.reload(wait_until="domcontentloaded")
        await page.wait_for_function("document.documentElement.dataset.ready === '1'", timeout=15000)
        await page.wait_for_timeout(400)
        check("잠금 해제 후 잠금 화면 없음", not await page.is_visible("#lockScreen") and await page.is_visible("#app"))
        check("잠금 해제 후 기록 2건", await page.locator(".rec").count() == 2)
        dump = await db_dump(page)
        check("잠금 해제 시 평문 복원", all(r["payload"]["v"] == 0 for r in dump["records"]))
        check("보안 메타 삭제", not any(m["key"] == "security" for m in dump["meta"]))
        check("복원된 제목 확인", any(r["payload"].get("data", {}).get("title", "").startswith("세면대") for r in dump["records"]))

        print("\n== 15. 데스크톱(1280) ==")
        ctx2 = await browser.new_context(viewport={"width": 1280, "height": 900}, locale="ko-KR")
        page2 = await ctx2.new_page()
        page2.on("pageerror", lambda e: ERRORS.append(f"[desktop pageerror] {e}"))
        await goto(page2, port)
        check("데스크톱 본문 보임", await page2.is_visible("#app"))
        overflow = await page2.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        check("데스크톱 가로 넘침 0", overflow <= 1, overflow)
        app_w = await page2.evaluate("document.querySelector('.app').getBoundingClientRect().width")
        check("데스크톱 앱 폭 520 이하", app_w <= 521, app_w)
        await page2.click("#addBtn")
        await wait_modal(page2, "#recordModal:not([hidden])")
        font_sizes = await page2.evaluate("""() => ['#recName', '#recDetail', '#recCost', '#recSpace', '#recDate'].map(sel => {
            const el = document.querySelector(sel);
            return [sel, parseFloat(getComputedStyle(el).fontSize)];
        })""")
        check("입력 칸 16px 이상", all(size >= 16 for _, size in font_sizes), font_sizes)
        await page2.click('#recordModal .close-btn')
        await ctx2.close()

        await browser.close()

    print("\n== 콘솔 ==")
    real_errors = [e for e in ERRORS if "favicon" not in e.lower()]
    check("JS 콘솔 오류 0", len(real_errors) == 0, real_errors[:5])

    print(f"\n결과: 통과 {len(PASS)} · 실패 {len(FAIL)} · 경고 {len(WARN)}")
    if FAIL:
        print("실패 목록:")
        for f in FAIL:
            print(" -", f)
    if WARN:
        print("경고:")
        for w in WARN:
            print(" -", w)
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
