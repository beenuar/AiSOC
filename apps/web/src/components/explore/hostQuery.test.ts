import { describe, expect, it } from "vitest";
import { hostQuery } from "./ExploreView";

describe("hostQuery", () => {
  it("opens Explore on one host's events", () => {
    expect(hostQuery("?host=WS-01")).toContain("WHERE lower(src_hostname) = lower('WS-01')");
  });

  it("cannot be ended early by a quote in a host name taken from a log", () => {
    const sql = hostQuery(`?host=${encodeURIComponent("x') OR 1=1 --")}`) as string;
    expect(sql).toContain("lower('x\\') OR 1=1 --')");
    expect(hostQuery(`?host=${encodeURIComponent("a\\")}`)).toContain("lower('a\\\\')");
  });

  it("does nothing without a host, or with one too long to be a host", () => {
    expect(hostQuery("")).toBeNull();
    expect(hostQuery(`?host=${"a".repeat(300)}`)).toBeNull();
  });
});
