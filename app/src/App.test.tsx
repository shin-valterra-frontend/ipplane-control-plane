import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { App } from "./App";
import { MockApi } from "./api/mock";

async function open() {
  const api = new MockApi();
  const view = render(<App api={api} onClose={() => {}} />);
  await screen.findByText("Facebook");
  return { api, ...view };
}

describe("App", () => {
  it("expands a group into its accounts with region code and endpoint, never credentials", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: /Xem tài khoản Facebook/ }));
    const list = screen.getByRole("list", { name: /Tài khoản Facebook/ });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(12);
    expect(items[0]!.textContent).toMatch(/fb_001/);
    expect(items[0]!.textContent).toMatch(/\[US\]/);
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
});
