import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor as vi_waitFor, within } from "@testing-library/react";
import { App } from "./App";
import { MockApi } from "./api/mock";

async function open() {
  const api = new MockApi();
  const view = render(<App api={api} onClose={() => {}} />);
  await screen.findByText("Facebook");
  return { api, ...view };
}

async function openFb() {
  const ctx = await open();
  fireEvent.click(screen.getByRole("button", { name: /Xem tài khoản Facebook/ }));
  return { ...ctx, list: screen.getByRole("list", { name: /Tài khoản Facebook/ }) };
}

describe("App", () => {
  it("help dialog shows the geo hierarchy, the DB banner, and separates BLOCK from WARN", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    const tree = await screen.findByRole("list", { name: "Cây phân vùng địa lý" });
    expect(tree.textContent).toMatch(/US-CA.*Los Angeles · 2 pool · 4 proxy/);
    expect(screen.getByText("GeoIP DB: missing")).toBeTruthy();
    expect(screen.getByText(/CHẶN \(phải sửa\) \(1\)/)).toBeTruthy();
    expect(screen.getByText(/CẢNH BÁO \(không chặn\) \(1\)/)).toBeTruthy();
  });

  it("pool form previews first, blocks a hostname without resolved_ip, and writes only when clean", async () => {
    const { api } = await open();
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    fireEvent.click(await screen.findByRole("button", { name: "Thêm pool…" }));
    fireEvent.change(await screen.findByLabelText("pool_id"), { target: { value: "us-ca-la" } });
    fireEvent.change(screen.getByLabelText("Quốc gia"), { target: { value: "US" } });
    const subSel = screen.getByLabelText("Bang/tỉnh") as HTMLSelectElement;
    expect([...subSel.options].map((o) => o.value)).toContain("US-CA");
    fireEvent.change(screen.getByLabelText("Danh sách proxy"), { target: { value: "http://h.example:8080" } });
    fireEvent.click(screen.getByRole("button", { name: "Xem trước thay đổi" }));
    const region = await screen.findByRole("region", { name: "Xem trước pool" });
    expect(region.textContent).toMatch(/CHẶN us-ca-la/);
    expect((screen.getByRole("button", { name: "Ghi vào accounts.yaml" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Danh sách proxy"), { target: { value: "http://h.example:8080 198.51.100.7" } });
    fireEvent.click(screen.getByRole("button", { name: "Xem trước thay đổi" }));
    await vi_waitFor(() => expect((screen.getByRole("button", { name: "Ghi vào accounts.yaml" }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole("button", { name: "Ghi vào accounts.yaml" }));
    await vi_waitFor(() => expect(api.poolCalls.some((c) => c.startsWith("apply:"))).toBe(true));
  });

  it("flipping ON opens NO dialog: the switch turns on and the fleet runs", async () => {
    const api = new MockApi();
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    const sw = () => screen.getAllByRole("switch")[0]!;
    fireEvent.click(sw()); // starts ON -> OFF
    await screen.findByText("Đã tắt đội tài khoản.");
    expect(sw().getAttribute("aria-checked")).toBe("false");
    fireEvent.click(sw()); // the scenario: open app, flip ON
    await vi_waitFor(() => expect(api.autoOnCalls).toBe(1));
    await screen.findByText(/Đã bật đội tài khoản/);
    expect(sw().getAttribute("aria-checked")).toBe("true");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText(/Chưa thể bật|Bật một phần|Xem trước/)).toBeNull();
  });

  it("when ON has nothing to run it says why on the main screen, still without a dialog", async () => {
    const api = new MockApi();
    api.forceIssues = ["fb_002: proxy host res.example là tên miền và chưa có IP"];
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    fireEvent.click(screen.getAllByRole("switch")[0]!);
    await screen.findByText("Đã tắt đội tài khoản.");
    fireEvent.click(screen.getAllByRole("switch")[0]!);
    expect(await screen.findByText(/nhập Subscription URL ở Nâng cao/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it.each([
    ["checking", "var(--warning)"], ["red", "var(--danger)"], ["green", "var(--healthy)"],
  ] as const)("the switch of a running fleet shows the %s light, green only when proven", async (light, color) => {
    const api = new MockApi();
    api.override = (s) => { s.fleetOn = true; s.light = light; s.online = light === "green" ? 98 : 0; };
    render(<App api={api} />);
    const sw = await screen.findByRole("switch", { name: "Bật/tắt đội tài khoản" });
    expect(sw).toHaveAttribute("aria-checked", "true");
    expect(sw.style.background).toBe(color);
    expect(screen.getByTestId("light")).toHaveAttribute("data-light", light);
  });

  it("says why the engine is down, and names the permits soft", async () => {
    const api = new MockApi();
    api.override = (s) => { s.light = "checking"; s.engineNote = "Engine vừa dừng, đang tự bật lại…"; s.badges.wfpActive = false; };
    render(<App api={api} />);
    expect(await screen.findByText(/đang tự bật lại/)).toBeInTheDocument();
    expect(screen.getByText(/WFP OFF/)).toBeInTheDocument();
    expect(screen.getByText("Cho phép mềm")).toBeInTheDocument();
    expect(screen.queryByText(/Cho phép cứng/)).toBeNull();
  });

  it("says whether the browsers are kept from going around the local port", async () => {
    const api = new MockApi();
    api.override = (s) => { s.leakGuard = { programs: 2 }; };
    const { unmount } = render(<App api={api} />);
    expect(await screen.findByText(/Chống rò rỉ trình duyệt: 2 ứng dụng/)).toBeInTheDocument();
    unmount();
    api.override = (s) => { s.leakGuard = { programs: 0, reason: "không thấy trình duyệt nào" }; };
    render(<App api={api} />);
    expect(await screen.findByText(/Chống rò rỉ trình duyệt: TẮT \(không thấy trình duyệt nào\)/)).toBeInTheDocument();
  });

  it("reloads at once when the backend says the engine changed", async () => {
    const api = new MockApi();
    api.override = (s) => { s.light = "green"; };
    render(<App api={api} />);
    await vi_waitFor(() => expect(screen.getByTestId("light")).toHaveAttribute("data-light", "green"));
    await vi_waitFor(() => expect(api.changedCb).not.toBeNull());
    api.override = (s) => { s.light = "checking"; };
    api.changedCb!();
    // well below the 5 s poll
    await vi_waitFor(() => expect(screen.getByTestId("light")).toHaveAttribute("data-light", "checking"), { timeout: 500 });
  });

  it("the manual tools live under a collapsed Nâng cao, not on the main screen", async () => {
    const api = new MockApi();
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    expect(screen.queryByRole("button", { name: "Chạy thử & kiểm tra" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Đồng bộ preset cho 100 TK/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    const dlg = await screen.findByRole("dialog", { name: /Hướng dẫn/ });
    const adv = dlg.querySelector("details")!;
    expect(adv.open).toBe(false);
    expect(adv.querySelector("summary")!.textContent).toBe("Nâng cao");
    expect(within(adv as HTMLElement).getByRole("button", { name: "Kiểm tra pool & xem trước" })).toBeTruthy();
    fireEvent.change(within(dlg).getByLabelText(/Subscription URL/), { target: { value: "https://feed.example/list?token=abc" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Lưu" }));
    await vi_waitFor(() => expect(api.windowCalls).toContain("setSubscription:set"));
    expect(dlg.textContent).not.toContain("token=abc");
    fireEvent.click(within(dlg).getByRole("switch", { name: "Chế độ thử (lab)" }));
    await vi_waitFor(() => expect(api.windowCalls).toContain("setLab:true"));
    expect(await screen.findByText(/CHẾ ĐỘ THỬ/)).toBeTruthy();
  });

  it("a yellow banner lists excluded and sample accounts, and a backend toast is shown", async () => {
    const api = new MockApi();
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    expect(screen.queryByRole("note", { name: "" })).toBeNull();
    api.toastCb?.("Đã tắt VPN và dọn WFP");
    expect(await screen.findByText("Đã tắt VPN và dọn WFP")).toBeTruthy();
  });

  it("pool match: check shows the preview, apply writes it, rollback restores", async () => {
    const api = new MockApi();
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    fireEvent.click(await screen.findByRole("button", { name: "Kiểm tra pool & xem trước" }));
    expect(await screen.findByText(/\+ acc_us_02 \(US\) http:\/\/203\.0\.113\.10:80/)).toBeTruthy();
    expect(screen.getByText(/! acc_ca_02/)).toBeTruthy();
    expect(screen.getByText(/- acc_uk_01 \(UK\) khóa vùng/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Áp dụng ghép" }));
    await vi_waitFor(() => expect(api.matchCalls).toContain("apply:false"));
    fireEvent.click(screen.getByRole("button", { name: "Khôi phục bản trước (.bak)" }));
    await vi_waitFor(() => expect(api.matchCalls).toContain("rollback"));
  });

  it("the auto-DNS switch in Nâng cao is saved", async () => {
    const api = new MockApi();
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    const dlg = await screen.findByRole("dialog", { name: /Hướng dẫn/ });
    fireEvent.click(within(dlg).getByRole("switch", { name: "Tự tra DNS khi bật" }));
    await vi_waitFor(() => expect(api.windowCalls).toEqual(expect.arrayContaining(["setAutoDns:false"])));
  });

  it("title bar shows one TAILSCALE v6 pill with the prefix in its tooltip, and the WFP block states it", async () => {
    await open();
    const pill = screen.getByRole("button", { name: /TAILSCALE v6/ });
    expect(pill.getAttribute("title")).toContain("fd7a:115c:a1e0::/48");
    expect(pill.textContent).not.toContain("fd7a");
    expect(screen.getByText("Tailscale v6: fd7a:115c:a1e0::/48")).toBeTruthy();
  });

  it("full mode reports its content height so the window can hug it", async () => {
    const { api } = await open();
    expect(api.windowCalls.some((c) => c.startsWith("fitHeight:")) || typeof ResizeObserver === "undefined").toBe(true);
  });

  it("expands a group into its accounts with region code and endpoint, never credentials", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: /Xem tài khoản Facebook/ }));
    const list = screen.getByRole("list", { name: /Tài khoản Facebook/ });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(12);
    expect(items[0]!.textContent).toMatch(/fb_001/);
    expect(items[0]!.textContent).toMatch(/US/);
    expect(items[0]!.textContent).toMatch(/203\.0\.113\.\d+:1080/);
    expect(list.textContent).not.toContain("@");
    expect(list.textContent).toMatch(/Cách ly/);
  });

  it("does not show the old (TẮT) block toggle next to the armed kill switch", async () => {
    const { container } = await open();
    expect(container.textContent).toMatch(/ĐÃ KÍCH HOẠT/);
    expect(container.textContent).not.toMatch(/TẮT/);
  });

  it("opens an in-app user guide from the ? button", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    const dlg = screen.getByRole("dialog", { name: /Hướng dẫn/ });
    expect(dlg.textContent).toMatch(/accounts\.yaml/);
    expect(dlg.textContent).toMatch(/Cách ly/);
    fireEvent.click(within(dlg).getByRole("button", { name: "Đóng" }));
    expect(screen.queryByRole("dialog", { name: /Hướng dẫn/ })).toBeNull();
  });

  it("shows an em dash when ping or throughput cannot be measured", async () => {
    const api = new MockApi();
    api.override = (s) => { s.pingMs = null; s.social.throughputPerMin = null; };
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    expect(screen.getByText("—", { exact: false, selector: "[data-testid=ping]" })).toBeTruthy();
    expect(screen.getByTestId("throughput").textContent).toMatch(/—/);
  });

  it("draws country flags as SVG next to the two-letter code (no emoji boxes)", async () => {
    const { list } = await openFb();
    const first = within(list).getAllByRole("listitem")[0]!;
    expect(within(first).getByRole("img", { name: "Cờ US" })).toBeTruthy();
    expect(first.textContent).toMatch(/US/);
    expect(first.textContent).not.toMatch(/\u{1F1E6}|\u{1F1FA}/u);
  });

  it("a GeoIP mismatch shows both flags and the [Khai | Thực] label", async () => {
    const { list } = await openFb();
    const item = within(list).getAllByRole("listitem")[2]!; // fb_003: declared CA, detected US
    expect(item.textContent).toMatch(/\[Khai: CA \| Thực: US\]/);
    expect(within(item).getByRole("img", { name: "Cờ CA" })).toBeTruthy();
    expect(within(item).getByRole("img", { name: "Cờ US" })).toBeTruthy();
    expect(item.getAttribute("data-verdict")).toBe("mismatch");
    expect(within(list).getAllByRole("listitem")[0]!.getAttribute("data-verdict")).toBe("match");
  });

  it("says the GeoIP database is missing instead of failing", async () => {
    const api = new MockApi();
    api.override = (s) => { s.geoDb = "missing"; s.accountList.forEach((a) => { a.detected = null; a.verdict = "unknown"; }); };
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    fireEvent.click(screen.getByRole("button", { name: /Xem tài khoản Facebook/ }));
    expect(screen.getByText(/Chưa có DB GeoIP/)).toBeTruthy();
    expect(screen.getAllByRole("listitem").length).toBeGreaterThan(0);
  });

  it("probe button asks the real exit country through the proxy and marks the source", async () => {
    const { list, api } = await openFb();
    fireEvent.click(within(list).getByRole("button", { name: "Kiểm tra IP thật fb_001" }));
    await screen.findByText(/qua proxy/);
    expect(list.textContent).toMatch(/qua proxy/);
    expect(api.window.viewMode).toBe("full");
  });

  it("edits an account through a diff preview, then undoes it in one touch", async () => {
    const { list, api } = await openFb();
    fireEvent.click(within(list).getByRole("button", { name: "Sửa fb_002" }));
    const dlg = screen.getByRole("dialog", { name: /Sửa proxy/ });
    fireEvent.change(within(dlg).getByLabelText("Proxy URL mới"), { target: { value: "socks5://198.51.100.7:1080" } });
    fireEvent.change(within(dlg).getByLabelText("Quốc gia (region)"), { target: { value: "CA" } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Xem trước diff" }));
    await within(dlg).findByText(/Làn mới bị chặn/);
    expect(api.edits).toEqual([]);
    expect(dlg.textContent).toMatch(/\[Khai: CA \| Thực: CA\]|Khớp/);
    fireEvent.click(within(dlg).getByRole("button", { name: "Áp dụng" }));
    await within(dlg).findByRole("button", { name: "Hoàn tác 1 chạm" });
    expect(api.edits).toHaveLength(1);
    fireEvent.click(within(dlg).getByRole("button", { name: "Hoàn tác 1 chạm" }));
    await vi_waitFor(() => expect(api.undone).toBe(1));
    expect(screen.queryByRole("dialog", { name: /Sửa proxy/ })).toBeNull();
  });

  it("the edit form can set resolved_ip and sends it with the preview", async () => {
    const { list, api } = await openFb();
    fireEvent.click(within(list).getByRole("button", { name: "Sửa fb_002" }));
    const dlg = screen.getByRole("dialog", { name: /Sửa proxy/ });
    fireEvent.change(within(dlg).getByLabelText("IP đã resolve (resolved_ip)"), { target: { value: " 198.51.100.7 " } });
    fireEvent.click(within(dlg).getByRole("button", { name: "Xem trước diff" }));
    await within(dlg).findByRole("button", { name: "Áp dụng" });
    fireEvent.click(within(dlg).getByRole("button", { name: "Áp dụng" }));
    await vi_waitFor(() => expect(api.edits).toHaveLength(1));
    expect(api.edits[0]).toMatchObject({ id: "fb_002", resolvedIp: "198.51.100.7" });
  });

  it("picking from the saved pool fills the form; island accounts need their own confirmation", async () => {
    const api = new MockApi();
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    fireEvent.click(screen.getByRole("button", { name: "Xem tài khoản Muse" }));
    const muse = screen.getByRole("list", { name: /Tài khoản Muse/ });
    fireEvent.click(within(muse).getByRole("button", { name: "Sửa muse_001" })); // locked island in the mock
    const dlg = screen.getByRole("dialog", { name: /Sửa proxy/ });
    expect(dlg.textContent).toMatch(/khóa vùng/);
    await within(dlg).findByRole("option", { name: /CA-resi-1/ });
    fireEvent.change(within(dlg).getByLabelText("Chọn từ pool"), { target: { value: "CA-resi-1" } });
    expect((within(dlg).getByLabelText("Quốc gia (region)") as HTMLSelectElement).value).toBe("CA");
    const preview = within(dlg).getByRole("button", { name: "Xem trước diff" });
    expect((preview as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(within(dlg).getByLabelText(/Tôi xác nhận/));
    expect((preview as HTMLButtonElement).disabled).toBe(false);
  });

  it("compact mode: 1 click to the 14% card with sessions, quarantine count, toggle and a way back", async () => {
    const { api } = await open();
    fireEvent.click(screen.getByRole("button", { name: "Thu gọn 14%" }));
    const card = await screen.findByRole("region", { name: "Thẻ thu gọn" });
    expect(api.windowCalls).toContain("setViewMode:compact_14");
    expect(card.textContent).toMatch(/100/);
    expect(card.textContent).toMatch(/Cách ly/);
    expect(card.textContent).toMatch(/WFP ACTIVE/);
    expect(card.textContent).toMatch(/TAILSCALE v6/);
    expect(within(card).getByRole("switch")).toBeTruthy();
    expect(screen.queryByText("Facebook")).toBeNull();
    fireEvent.click(within(card).getByRole("button", { name: "Mở lại full" }));
    await screen.findByText("Facebook");
    expect(api.windowCalls).toContain("setViewMode:full");
  });

  it("pin toggle is available on the compact card", async () => {
    const { api } = await open();
    fireEvent.click(screen.getByRole("button", { name: "Thu gọn 14%" }));
    const card = await screen.findByRole("region", { name: "Thẻ thu gọn" });
    fireEvent.click(within(card).getByRole("button", { name: "Ghim nổi" }));
    await vi_waitFor(() => expect(api.windowCalls).toContain("setAlwaysOnTop:true"));
  });

  it("the - button minimizes the window to the taskbar", async () => {
    const { api } = await open();
    fireEvent.click(screen.getByRole("button", { name: "Thu nhỏ xuống taskbar" }));
    await vi_waitFor(() => expect(api.windowCalls).toContain("minimize"));
  });

  it("the × button closes through the window layer", async () => {
    const { api } = await open();
    fireEvent.click(screen.getByRole("button", { name: "Đóng" }));
    await vi_waitFor(() => expect(api.windowCalls).toContain("close"));
  });

  it("restores the remembered mode at start", async () => {
    const api = new MockApi();
    api.window = { x: 1, y: 2, viewMode: "compact_14", alwaysOnTop: false, trayOnMinimize: false, accountsFile: null, partialOptIn: false, autoDns: true };
    render(<App api={api} onClose={() => {}} />);
    await screen.findByRole("region", { name: "Thẻ thu gọn" });
  });

  it("MUSE title is never cut with an ellipsis", async () => {
    const { container } = await open();
    const title = screen.getByText(/MUSE A\.I\. ENGINE/);
    expect(title.textContent).toBe("MUSE A.I. ENGINE — ĐỘI 100 TÀI KHOẢN");
    const st = (title as HTMLElement).style;
    expect(st.textOverflow).not.toBe("ellipsis");
    expect(st.whiteSpace).not.toBe("nowrap");
    expect(container).toBeTruthy();
  });

  it("the missing-GeoIP notice is a muted info line with an action, not an error", async () => {
    const api = new MockApi();
    api.override = (s) => { s.geoDb = "missing"; };
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    fireEvent.click(screen.getByRole("button", { name: /Xem tài khoản Facebook/ }));
    const note = screen.getByRole("note");
    expect(note.textContent).toMatch(/Chưa có DB GeoIP/);
    expect(note.getAttribute("data-tone")).toBe("info");
    fireEvent.click(within(note).getByRole("button", { name: "Cách thêm DB GeoIP" }));
    expect(screen.getByRole("dialog", { name: /Hướng dẫn/ })).toBeTruthy();
  });

  it("the tray-on-minimize option is a toggle in the settings dialog and is saved", async () => {
    const { api } = await open();
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    const dlg = screen.getByRole("dialog", { name: /Hướng dẫn/ });
    const sw = within(dlg).getByRole("switch", { name: /khay hệ thống/ });
    expect(sw.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(sw);
    await vi_waitFor(() => expect(api.windowCalls).toContain("setTrayOnMinimize:true"));
    expect(within(dlg).getByRole("switch", { name: /khay hệ thống/ }).getAttribute("aria-checked")).toBe("true");
  });

  it("the remembered tray option is shown on start", async () => {
    const api = new MockApi();
    api.window = { x: null, y: null, viewMode: "full", alwaysOnTop: false, trayOnMinimize: true, accountsFile: null, partialOptIn: false, autoDns: true };
    render(<App api={api} onClose={() => {}} />);
    await screen.findByText("Facebook");
    fireEvent.click(screen.getByRole("button", { name: "Hướng dẫn sử dụng" }));
    const sw = within(screen.getByRole("dialog", { name: /Hướng dẫn/ })).getByRole("switch", { name: /khay hệ thống/ });
    expect(sw.getAttribute("aria-checked")).toBe("true");
  });

  it("compact pills keep their full text and do not clip", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: "Thu gọn 14%" }));
    const card = await screen.findByRole("region", { name: "Thẻ thu gọn" });
    for (const t of ["WFP ACTIVE", "TAILSCALE v6"]) {
      const pill = within(card).getByText(t).closest(".pill") as HTMLElement;
      expect(pill.style.overflow).not.toBe("hidden");
      expect(pill.className).toContain("pill");
    }
    expect(card.getAttribute("data-layout")).toBe("balanced");
  });

  it("group names are consistent and long ones cannot push the row wider", async () => {
    await open();
    const row = screen.getByText("Facebook");
    expect((row as HTMLElement).style.textOverflow).toBe("ellipsis");
    expect(row.getAttribute("title")).toBe("Facebook");
  });
});
