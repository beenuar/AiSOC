import { afterEach, describe, expect, it } from "vitest";

import { getPublicSiteUrl } from "./site";

const saved = { site: process.env.NEXT_PUBLIC_SITE_URL, pub: process.env.AISOC_PUBLIC_URL };

afterEach(() => {
  if (saved.site === undefined) delete process.env.NEXT_PUBLIC_SITE_URL;
  else process.env.NEXT_PUBLIC_SITE_URL = saved.site;
  if (saved.pub === undefined) delete process.env.AISOC_PUBLIC_URL;
  else process.env.AISOC_PUBLIC_URL = saved.pub;
});

describe("getPublicSiteUrl", () => {
  it("uses the install address when no site URL was built in", () => {
    delete process.env.NEXT_PUBLIC_SITE_URL;
    process.env.AISOC_PUBLIC_URL = "https://10.20.0.5/, https://aisoc.corp.internal";
    expect(getPublicSiteUrl()).toBe("https://10.20.0.5");
  });

  it("prefers an explicit site URL", () => {
    process.env.NEXT_PUBLIC_SITE_URL = "https://soc.corp.example/";
    process.env.AISOC_PUBLIC_URL = "https://10.20.0.5";
    expect(getPublicSiteUrl()).toBe("https://soc.corp.example");
  });

  it("falls back to the local console, never another deployment", () => {
    delete process.env.NEXT_PUBLIC_SITE_URL;
    delete process.env.AISOC_PUBLIC_URL;
    expect(getPublicSiteUrl()).toBe("http://localhost:3000");
  });
});
