/**
 * The sidebar renders through the i18n catalogue in every shipped locale.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

vi.mock("next/navigation", () => ({
  usePathname: () => "/dashboard",
}));

vi.mock("next/link", () => ({
  default: ({
    children,
    href,
    className,
  }: {
    children: React.ReactNode;
    href: string;
    className?: string;
  }) => (
    <a href={href} className={className}>
      {children}
    </a>
  ),
}));

import { LOCALE_STORAGE_KEY, LOCALES, localeCoverage, type LocaleCode } from "@/lib/i18n";
import { LocaleProvider } from "@/components/i18n/LocaleProvider";
import { Sidebar } from "./Sidebar";

function renderIn(locale: LocaleCode) {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  return render(
    <LocaleProvider>
      <Sidebar />
    </LocaleProvider>
  );
}

function navText(): string {
  return screen.getByRole("navigation", { name: "Main navigation" }).textContent ?? "";
}

beforeEach(() => {
  window.localStorage.clear();
});

afterEach(() => {
  cleanup();
});

describe("the sidebar in French", () => {
  it("renders its sections and entries in French", () => {
    renderIn("fr");

    expect(screen.getByText("Tableau de bord")).toBeInTheDocument();
    expect(screen.getByText("Opérations contre les menaces")).toBeInTheDocument();
    expect(screen.getByText("Renseignement")).toBeInTheDocument();
    expect(screen.getByText("Plateforme")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Paramètres/ })).toHaveAttribute("href", "/settings");
    // The English it replaced is gone, not shown beside it.
    expect(screen.queryByText("Dashboard")).toBeNull();
    expect(screen.queryByText("Threat Operations")).toBeNull();
  });

  it("leaves the page left-to-right and marked as French", () => {
    renderIn("fr");

    expect(document.documentElement.getAttribute("lang")).toBe("fr");
    expect(document.documentElement.getAttribute("dir")).toBe("ltr");
  });
});

describe("every sidebar entry has a string in every locale", () => {
  // A missing key renders the key itself, so a raw `nav.` or `navSection.`
  // on screen is an entry added without its catalogue string.
  for (const locale of Object.keys(LOCALES) as LocaleCode[]) {
    it(`renders no raw key in ${locale}`, () => {
      renderIn(locale);
      expect(navText()).not.toMatch(/\bnav(Section)?\.[a-zA-Z]/);
    });
  }
});

describe("the French catalogue", () => {
  it("translates every key the base catalogue has", () => {
    const { total, translated } = localeCoverage("fr");
    expect(total).toBeGreaterThan(0);
    expect(translated).toBe(total);
  });
});
